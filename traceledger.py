#!/usr/bin/env python3
"""TraceLedger – Digital Forensics Investigation Toolkit (command-line interface).

Examples
--------
  python traceledger.py case new  --case cases/C001 --id C001 --investigator "A. Kumar"   (asks for a password)
  python traceledger.py case info --case cases/C001                                      (asks for the password)
  python traceledger.py case delete --case cases/C001                                    (password + typed confirmation)
  python traceledger.py scan      --case cases/C001 samples/evidence
  python traceledger.py hash      --case cases/C001 samples/evidence --hashset samples/known_bad.txt
  python traceledger.py verify    samples/evidence/disk.img --hash <sha256>
  python traceledger.py signatures samples/evidence --suspicious
  python traceledger.py metadata  samples/evidence/photo_gps.jpg
  python traceledger.py carve     --case cases/C001 samples/evidence/disk.img
  python traceledger.py browser   --case cases/C001 samples/evidence/History
  python traceledger.py logs      --case cases/C001 samples/evidence/auth.log --year 2026
  python traceledger.py stego     samples/evidence
  python traceledger.py timeline  --case cases/C001 samples/evidence --start 2026-01-01
  python traceledger.py report    --case cases/C001 --format both
  python traceledger.py audit     --case cases/C001

Every case is password protected. Pass --password on the command line, or
leave it out and you will be prompted (the prompt needs an interactive terminal).

Without --case, a command just prints its results (nothing is recorded).
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import tempfile

from forensics import (__version__, browser, carving, hashing, logs, metadata,
                       pipeline, report, signatures, stego, timeline)
from forensics.case import MIN_PASSWORD_LENGTH, AccessDenied, Case

# ---------------------------------------------------------------- output helpers
USE_COLOUR = sys.stdout.isatty() and os.name != "nt" or os.environ.get("FORCE_COLOR")


def c(text, code):
    return f"\033[{code}m{text}\033[0m" if USE_COLOUR else str(text)


def red(t): return c(t, "31;1")
def yellow(t): return c(t, "33")
def green(t): return c(t, "32")
def bold(t): return c(t, "1")


def table(rows, cols, widths=None):
    if not rows:
        print("  (none)")
        return
    widths = widths or [max(len(col), *(len(str(r.get(col, ""))) for r in rows)) for col in cols]
    widths = [min(w, 70) for w in widths]
    print("  " + "  ".join(bold(col.ljust(w)) for col, w in zip(cols, widths)))
    print("  " + "  ".join("-" * w for w in widths))
    for r in rows:
        cells = []
        for col, w in zip(cols, widths):
            v = str(r.get(col, "") if r.get(col) is not None else "")
            cells.append((v[: w - 1] + "…") if len(v) > w else v.ljust(w))
        print("  " + "  ".join(cells))


def open_case(args) -> Case:
    """Open the case named by --case, asking for its password if needed."""
    pw = getattr(args, "password", None)
    try:
        return Case.open(args.case, pw)
    except AccessDenied:
        if pw is None and sys.stdin.isatty():
            return Case.open(args.case, getpass.getpass("Case password: "))
        raise


def new_password() -> str:
    """Ask for a new case password twice, unless it was given on the command line."""
    if not sys.stdin.isatty():
        raise ValueError("a case password is required: pass --password (no terminal to ask on)")
    try:
        pw = getpass.getpass(f"Choose a case password (min {MIN_PASSWORD_LENGTH} characters): ")
        if pw != getpass.getpass("Repeat the password: "):
            raise ValueError("passwords do not match")
    except EOFError:
        raise ValueError("no password entered")
    return pw


def get_case(args) -> Case | None:
    return open_case(args) if getattr(args, "case", None) else None


def dump_json(args, data) -> bool:
    if getattr(args, "json", False):
        print(json.dumps(data, indent=2, default=str))
        return True
    return False


# ---------------------------------------------------------------- commands
def cmd_case(args):
    if args.action == "new":
        pw = args.password or new_password()
        case = Case.create(args.case, args.id, args.investigator, args.description or "", args.org or "", pw)
        print(green(f"Case {args.id} created in {case.dir} (password protected)"))
    elif args.action == "delete":
        case = open_case(args)
        cid = case.data["case_id"]
        if not args.yes:
            if not sys.stdin.isatty():
                sys.exit("refusing to delete without --yes")
            typed = input(f"Type the case ID '{cid}' to confirm permanent deletion: ")
            if typed.strip() != cid:
                sys.exit("case ID did not match; nothing was deleted")
        case.delete()
        print(green(f"Case {cid} and its audit log were permanently deleted."))
        print("A record of the deletion was written to deletions.log in the cases folder.")
    else:
        case = open_case(args)
        d = case.data
        print(bold(f"Case {d['case_id']}") + f"  investigator: {d['investigator']}  opened: {d['created']}")
        print(f"  evidence items: {len(d['evidence'])}")
        print(f"  modules run:    {', '.join(d['findings']) or 'none'}")
        ok, msg = case.verify_audit()
        print(f"  audit log:      {green(msg) if ok else red(msg)}")


def cmd_hash(args):
    case = get_case(args)
    if case:
        recs = pipeline.run_hashing(case, args.path, args.hashset)
        hits = case.data["findings"].get("hashset_matches", {}).get("results", [])
    else:
        recs = hashing.hash_path(args.path)
        hits = hashing.match_hashset(recs, hashing.load_hashset(args.hashset)) if args.hashset else []
    if dump_json(args, {"hashes": recs, "hashset_matches": hits}):
        return
    for r in recs:
        print(bold(r["path"]) + f"  ({r.get('size', '?')} bytes)")
        for a in ("md5", "sha1", "sha256"):
            if a in r:
                print(f"    {a.upper():7}{r[a]}")
    if args.hashset:
        print(bold(f"\nHash-set matches: {len(hits)}"))
        for h in hits:
            print(red(f"  ! {h['path']}  -> {h['label']} ({h['matched_algorithm']})"))


def cmd_verify(args):
    r = hashing.verify_file(args.path, args.hash)
    case = get_case(args)
    if case:
        case.log("integrity_verified", r)
    if dump_json(args, r):
        return
    print(f"{r['algorithm'].upper()} expected {r['expected']}\n{' ' * len(r['algorithm'])} actual   {r['actual']}")
    print(green("MATCH – evidence integrity confirmed") if r["match"] else red("MISMATCH – evidence has been altered!"))
    sys.exit(0 if r["match"] else 2)


def cmd_signatures(args):
    case = get_case(args)
    res = pipeline.run_signatures(case, args.path) if case else signatures.scan(args.path)
    if args.suspicious:
        res = [r for r in res if r.get("status") != "ok"]
    if dump_json(args, res):
        return
    for r in res:
        st = r.get("status", "error")
        tag = red(st) if "MISMATCH" in st else yellow(st) if st != "ok" else green(st)
        print(f"  [{tag}] {r['path']}  →  {r.get('detected_type')}  {r.get('note', '')}")
    print(f"\n{len(res)} file(s) listed.")


def cmd_metadata(args):
    case = get_case(args)
    res = pipeline.run_metadata(case, args.path) if case else metadata.scan(args.path)
    if dump_json(args, res):
        return
    for r in res:
        print(bold(r["path"]))
        fs = r["filesystem"]
        print(f"    size {fs['size']}  modified {fs['modified']}  accessed {fs['accessed']}  {fs['permissions']}")
        for section in ("exif", "pdf", "office"):
            if section in r:
                for k, v in r[section].items():
                    if k == "GPS":
                        print(red(f"    GPS: {v['latitude']}, {v['longitude']}  {v['map']}"))
                    elif v not in ([], None, ""):
                        print(f"    {k}: {v}")


def cmd_carve(args):
    case = get_case(args)
    if case:
        res = pipeline.run_carving(case, args.image, args.types)
    else:
        out = args.out or tempfile.mkdtemp(prefix="traceledger_carved_")
        res = carving.carve(args.image, out, args.types)
    if dump_json(args, res):
        return
    table(res, ["type", "offset_hex", "size", "valid", "output"])
    print(f"\n{len(res)} file(s) recovered.")


def cmd_browser(args):
    case = get_case(args)
    res = pipeline.run_browser(case, args.db) if case else browser.analyse(args.db)
    if dump_json(args, res):
        return
    print(bold(f"{res['browser']} database: {len(res['history'])} visits, {len(res['downloads'])} downloads"))
    print(bold("\nSearch terms"))
    table(res["searches"], ["timestamp", "term"])
    print(bold("\nDownloads"))
    table(res["downloads"], ["timestamp", "path", "source_url"])
    print(bold("\nTop domains"))
    table(res["top_domains"], ["domain", "visits"])
    print(bold(f"\nHistory (last {min(args.limit, len(res['history']))})"))
    table(res["history"][-args.limit:], ["timestamp", "url", "title"])


def cmd_logs(args):
    case = get_case(args)
    if case:
        res = pipeline.run_logs(case, args.log, args.year, args.threshold)
    else:
        ev = logs.parse(args.log, args.year)
        res = {"file": args.log, "summary": logs.analyse(ev, args.threshold), "events": ev}
    if dump_json(args, res["summary"]):
        return
    s = res["summary"]
    print(bold(f"{s['total_events']} security events"))
    for k, v in s["counts"].items():
        print(f"    {k:20} {v}")
    print(bold("\nFailed logins by IP"))
    table([{"ip": k, "failures": v} for k, v in s["failed_by_ip"].items()], ["ip", "failures"])
    print(bold(f"\nAlerts ({len(s['alerts'])})"))
    for a in s["alerts"]:
        col = red if a["severity"] in ("CRITICAL", "HIGH") else yellow
        print(col(f"  [{a['severity']}] {a['type']}: {a['detail']}"))


def cmd_stego(args):
    case = get_case(args)
    res = pipeline.run_stego(case, args.path) if case else stego.scan(args.path)
    if dump_json(args, res):
        return
    if not res:
        print(green("No hidden data indicators found."))
    for r in res:
        if "hidden_bytes" in r:
            sigs = ", ".join(s["type"] for s in r["embedded_signatures"]) or "unknown data"
            print(red(f"  ! {r['path']}: {r['hidden_bytes']} bytes appended after EOF ({sigs})"))
        elif "verdict" in r:
            print(yellow(f"  ? {r['path']}: {r['verdict']} (score {r['score']})"))
        else:
            print(f"  ? {r['path']}: {r.get('finding')} {r.get('error', '')}")


def cmd_timeline(args):
    case = get_case(args)
    if case:
        ev = pipeline.run_timeline(case, args.path, args.start, args.end)
        print(green(f"Timeline CSV written to {os.path.join(case.dir, 'timeline.csv')}"))
    else:
        ev = timeline.build(args.path, None, args.start, args.end)
    if args.csv:
        timeline.to_csv(ev, args.csv)
        print(green(f"Timeline CSV written to {args.csv}"))
    if dump_json(args, ev):
        return
    table(ev[-args.limit:], ["timestamp", "source", "type", "description"])
    print(f"\n{len(ev)} events (showing last {min(args.limit, len(ev))}).")


def cmd_scan(args):
    case = open_case(args)
    s = pipeline.full_scan(case, args.path, args.hashset, args.year, args.threshold)
    print(bold("\nScan complete"))
    for k, v in s.items():
        print(f"    {k.replace('_', ' '):18} {v}")
    print(f"\nNext: python traceledger.py report --case {args.case}")


def cmd_report(args):
    case = open_case(args)
    if args.format in ("html", "both"):
        print(green("HTML report: " + report.build_html(case)))
    if args.format in ("pdf", "both"):
        print(green("PDF report:  " + report.build_pdf(case)))


def cmd_audit(args):
    case = open_case(args)
    for e in case.audit_entries():
        print(f"  {e['timestamp']}  {e['examiner']:<15} {e['action']:<20} {json.dumps(e['details'], default=str)[:90]}")
    ok, msg = case.verify_audit()
    print("\n" + (green("✔ " + msg) if ok else red("✘ TAMPERING DETECTED: " + msg)))
    sys.exit(0 if ok else 2)


# ---------------------------------------------------------------- parser
def build_parser():
    p = argparse.ArgumentParser(prog="traceledger", description="Digital Forensics Investigation Toolkit",
                                formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    p.add_argument("--version", action="version", version=f"TraceLedger {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def add(name, fn, help_, case_required=False):
        sp = sub.add_parser(name, help=help_)
        sp.add_argument("--case", required=case_required, help="case folder (records results + audit trail)")
        sp.add_argument("--password", help="case password (you are prompted if omitted)")
        sp.add_argument("--json", action="store_true", help="print raw JSON")
        sp.set_defaults(fn=fn)
        return sp

    sp = add("case", cmd_case, "create, show or delete a case", case_required=True)
    sp.add_argument("action", choices=["new", "info", "delete"])
    sp.add_argument("--id", help="case ID (for new)")
    sp.add_argument("--investigator", help="examiner name (for new)")
    sp.add_argument("--description")
    sp.add_argument("--org")
    sp.add_argument("--yes", action="store_true", help="delete without the typed confirmation")

    sp = add("scan", cmd_scan, "run every module over an evidence folder", case_required=True)
    sp.add_argument("path")
    sp.add_argument("--hashset", help="file of known hashes to flag")
    sp.add_argument("--year", type=int, help="year for syslog timestamps")
    sp.add_argument("--threshold", type=int, default=5, help="failed logins that count as brute force")

    sp = add("hash", cmd_hash, "hash files (MD5/SHA1/SHA256) and register as evidence")
    sp.add_argument("path")
    sp.add_argument("--hashset", help="known-good/bad hash list to match against")

    sp = add("verify", cmd_verify, "verify a file against an expected hash")
    sp.add_argument("path")
    sp.add_argument("--hash", required=True)

    sp = add("signatures", cmd_signatures, "detect files whose extension lies about their type")
    sp.add_argument("path")
    sp.add_argument("--suspicious", action="store_true", help="only show problems")

    sp = add("metadata", cmd_metadata, "extract EXIF/GPS, PDF and Office metadata")
    sp.add_argument("path")

    sp = add("carve", cmd_carve, "recover deleted files from a raw disk image")
    sp.add_argument("image")
    sp.add_argument("--out", help="output folder (without --case)")
    sp.add_argument("--types", nargs="+", help="JPEG PNG GIF PDF ZIP")

    sp = add("browser", cmd_browser, "analyse Chrome/Edge History or Firefox places.sqlite")
    sp.add_argument("db")
    sp.add_argument("--limit", type=int, default=25)

    sp = add("logs", cmd_logs, "analyse Linux auth.log or Windows Security .evtx")
    sp.add_argument("log")
    sp.add_argument("--year", type=int)
    sp.add_argument("--threshold", type=int, default=5)

    sp = add("stego", cmd_stego, "find appended data and LSB steganography")
    sp.add_argument("path")

    sp = add("timeline", cmd_timeline, "build a MACB timeline (merges browser/log events in a case)")
    sp.add_argument("path", nargs="?")
    sp.add_argument("--start", help="ISO date/time")
    sp.add_argument("--end", help="ISO date/time")
    sp.add_argument("--csv", help="also write CSV here")
    sp.add_argument("--limit", type=int, default=40)

    sp = add("report", cmd_report, "generate the forensic report", case_required=True)
    sp.add_argument("--format", choices=["html", "pdf", "both"], default="both")

    add("audit", cmd_audit, "show and verify the chain-of-custody audit log", case_required=True)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.cmd == "case" and args.action == "new" and not (args.id and args.investigator):
        sys.exit("case new needs --id and --investigator")
    if args.cmd == "timeline" and not args.path and not args.case:
        sys.exit("timeline needs a path or --case")
    try:
        args.fn(args)
    except AccessDenied as e:
        sys.exit(red(f"access denied: {e}"))
    except (FileNotFoundError, FileExistsError, ValueError, RuntimeError) as e:
        sys.exit(red(f"error: {e}"))


if __name__ == "__main__":
    main()
