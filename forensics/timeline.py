"""Timeline analysis: put file-system and artefact events in chronological order.

Uses MACB times (Modified, Accessed, Changed/metadata, Born/created) from
the filesystem, and can merge in events from browser history and logs, so
the examiner can reconstruct "what happened when".
"""

from __future__ import annotations

import csv
import os

from .utils import iter_files, parse_iso, ts_to_iso


def filesystem_events(root: str) -> list[dict]:
    events = []
    for path in iter_files(root):
        try:
            st = os.stat(path, follow_symlinks=False)
        except OSError:
            continue
        stamps = {
            "M": st.st_mtime,
            "A": st.st_atime,
            "C": st.st_ctime,
        }
        birth = getattr(st, "st_birthtime", None)
        if birth:
            stamps["B"] = birth
        # Group identical times into one MACB row (classic forensic format)
        by_time: dict[str, str] = {}
        for code, ts in stamps.items():
            iso = ts_to_iso(ts)
            if iso:
                by_time[iso] = by_time.get(iso, "") + code
        for iso, codes in by_time.items():
            macb = "".join(c if c in codes else "." for c in "MACB")
            events.append({
                "timestamp": iso,
                "source": "filesystem",
                "type": macb,
                "description": path,
                "size": st.st_size,
            })
    return events


def build(root: str | None = None, extra_events: list[dict] | None = None,
          start: str | None = None, end: str | None = None) -> list[dict]:
    events = filesystem_events(root) if root else []
    if extra_events:
        events.extend(e for e in extra_events if e.get("timestamp"))
    s = parse_iso(start) if start else None
    e = parse_iso(end) if end else None
    if s or e:
        def keep(ev):
            t = parse_iso(ev["timestamp"])
            return (not s or t >= s) and (not e or t <= e)
        events = [ev for ev in events if keep(ev)]
    events.sort(key=lambda ev: parse_iso(ev["timestamp"]))
    return events


def to_csv(events: list[dict], path: str) -> str:
    fields = ["timestamp", "source", "type", "description", "size"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        w.writerows(events)
    return path


def activity_by_hour(events: list[dict]) -> dict[str, int]:
    """Count events per hour of day — useful to spot activity at unusual hours."""
    counts = {f"{h:02d}": 0 for h in range(24)}
    for ev in events:
        counts[parse_iso(ev["timestamp"]).strftime("%H")] += 1
    return counts
