"""Orchestration: run modules against evidence and record results in a case.

Used by both the CLI and the web dashboard so they behave identically.
"""

from __future__ import annotations

import os

from . import browser, carving, hashing, logs, metadata, signatures, stego, timeline
from .case import Case
from .utils import iter_files

DISK_IMAGE_EXT = {".dd", ".img", ".raw", ".001", ".bin", ".dmg", ".iso"}
LOG_NAMES = {"auth.log", "secure", "auth.log.1", "secure.1"}


def _merge(case: Case, module: str, new: list[dict], key: str = "path") -> list[dict]:
    """Merge new results into a module's findings, replacing items with the same key,
    so running a module on a second folder adds to the case instead of overwriting it."""
    norm = lambda v: os.path.abspath(v) if key == "path" and isinstance(v, str) else v  # noqa: E731
    for r in new:
        if key in r:
            r[key] = norm(r[key])
    fresh = {r.get(key) for r in new}
    old = [r for r in case.data["findings"].get(module, {}).get("results", []) if r.get(key) not in fresh]
    merged = old + new
    case.add_findings(module, merged)
    return merged


def run_hashing(case: Case, path: str, hashset_path: str | None = None, register: bool = True) -> list[dict]:
    records = hashing.hash_path(path)
    if register:
        known = {e["path"] for e in case.data["evidence"]}
        for r in records:
            if "error" not in r and os.path.abspath(r["path"]) not in known:
                case.add_evidence(r["path"], {k: r[k] for k in ("md5", "sha1", "sha256")})
    _merge(case, "hashing", records)
    if hashset_path:
        hits = hashing.match_hashset(records, hashing.load_hashset(hashset_path))
        _merge(case, "hashset_matches", hits)
    return records


def run_signatures(case: Case, path: str) -> list[dict]:
    res = signatures.scan(path)
    _merge(case, "signatures", res)
    return res


def run_metadata(case: Case, path: str) -> list[dict]:
    res = metadata.scan(path)
    merged = _merge(case, "metadata", res)
    gps = metadata.gps_locations(merged)
    if gps:
        case.add_findings("gps", gps)
    return res


def run_stego(case: Case, path: str) -> list[dict]:
    res = stego.scan(path)
    scanned = {os.path.abspath(p) for p in iter_files(path)}
    old = [r for r in case.data["findings"].get("stego", {}).get("results", []) if r["path"] not in scanned]
    for r in res:
        r["path"] = os.path.abspath(r["path"])
    case.add_findings("stego", old + res)
    return res


def run_carving(case: Case, image: str, types=None) -> list[dict]:
    out_dir = os.path.join(case.dir, "carved", os.path.basename(image))
    res = carving.carve(image, out_dir, types)
    previous = case.data["findings"].get("carving", {}).get("results", [])
    previous = [r for r in previous if not r["output"].startswith(out_dir)]
    case.add_findings("carving", previous + res)
    return res


def run_browser(case: Case, db_path: str) -> dict:
    res = browser.analyse(db_path)
    previous = [r for r in case.data["findings"].get("browser", {}).get("results", [])
                if r["database"] != res["database"]]
    case.add_findings("browser", previous + [res])
    return res


def run_logs(case: Case, log_path: str, year: int | None = None, threshold: int = 5) -> dict:
    events = logs.parse(log_path, year)
    res = {"file": log_path, "summary": logs.analyse(events, threshold), "events": events}
    previous = [r for r in case.data["findings"].get("logs", {}).get("results", [])
                if r["file"] != log_path]
    case.add_findings("logs", previous + [res])
    return res


def run_timeline(case: Case, path: str | None, start=None, end=None) -> list[dict]:
    extra = []
    for db in case.data["findings"].get("browser", {}).get("results", []):
        extra += browser.to_events(db)
    for lg in case.data["findings"].get("logs", {}).get("results", []):
        extra += logs.to_events(lg["events"])
    # File events for everything registered in the case, plus the given path
    files = {e["path"] for e in case.data["evidence"] if os.path.isfile(e["path"])}
    if path:
        files |= {os.path.abspath(p) for p in iter_files(path)}
    for f in sorted(files):
        extra += timeline.filesystem_events(f)
    events = timeline.build(None, extra, start, end)
    case.add_findings("timeline", events)
    timeline.to_csv(events, os.path.join(case.dir, "timeline.csv"))
    return events


def classify(path: str) -> str | None:
    """Decide which specialist module (if any) a file should go to."""
    name = os.path.basename(path).lower()
    ext = os.path.splitext(name)[1]
    if ext in DISK_IMAGE_EXT:
        return "carving"
    if ext == ".evtx" or name in LOG_NAMES or name.startswith(("auth.log", "secure")):
        return "logs"
    try:
        with open(path, "rb") as f:
            if f.read(16) == b"SQLite format 3\x00" and browser.detect_browser(path):
                return "browser"
    except OSError:
        pass
    return None


def full_scan(case: Case, evidence: str, hashset_path: str | None = None,
              year: int | None = None, threshold: int = 5, progress=print) -> dict:
    """Run every applicable module over an evidence file or folder."""
    case.log("full_scan_started", {"evidence": os.path.abspath(evidence)})
    summary = {}
    progress("[1/7] Hashing evidence …")
    summary["files"] = len(run_hashing(case, evidence, hashset_path))
    if hashset_path:
        summary["hashset_matches"] = len(case.data["findings"].get("hashset_matches", {}).get("results", []))
    progress("[2/7] Checking file signatures …")
    sig = run_signatures(case, evidence)
    summary["signature_issues"] = sum(1 for r in sig if r.get("status") != "ok")
    progress("[3/7] Extracting metadata …")
    run_metadata(case, evidence)
    summary["gps_photos"] = len(case.data["findings"].get("gps", {}).get("results", []))
    progress("[4/7] Looking for hidden data …")
    summary["stego_findings"] = len(run_stego(case, evidence))

    special = {"carving": [], "logs": [], "browser": []}
    for p in iter_files(evidence):
        kind = classify(p)
        if kind:
            special[kind].append(p)
    progress(f"[5/7] Carving {len(special['carving'])} disk image(s) …")
    summary["carved"] = sum(len(run_carving(case, p)) for p in special["carving"])
    progress(f"[6/7] Analysing {len(special['browser'])} browser DB(s) and {len(special['logs'])} log(s) …")
    for p in special["browser"]:
        run_browser(case, p)
    alerts = 0
    for p in special["logs"]:
        try:
            alerts += len(run_logs(case, p, year, threshold)["summary"]["alerts"])
        except Exception as e:  # e.g. python-evtx missing
            progress(f"      ! skipped {p}: {e}")
    summary["browser_dbs"] = len(special["browser"])
    summary["log_alerts"] = alerts
    progress("[7/7] Building timeline …")
    summary["timeline_events"] = len(run_timeline(case, evidence))
    case.log("full_scan_finished", summary)
    return summary
