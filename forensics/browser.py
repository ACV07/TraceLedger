"""Browser forensics: history, downloads and search terms from Chrome/Edge/Firefox.

Databases are opened strictly read-only (``mode=ro&immutable=1``) so the
evidence file is never modified, which is essential for admissibility.
"""

from __future__ import annotations

import os
import sqlite3
from urllib.parse import urlparse, parse_qs

from .utils import ts_to_iso, webkit_to_iso

SEARCH_PARAMS = {
    "google.": "q", "bing.com": "q", "duckduckgo.com": "q", "yahoo.": "p",
    "youtube.com": "search_query", "yandex.": "text", "baidu.com": "wd",
}


def _connect_ro(path: str) -> sqlite3.Connection:
    uri = f"file:{os.path.abspath(path)}?mode=ro&immutable=1"
    con = sqlite3.connect(uri, uri=True)
    con.row_factory = sqlite3.Row
    return con


def _tables(con) -> set[str]:
    return {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def detect_browser(path: str) -> str | None:
    try:
        with _connect_ro(path) as con:
            t = _tables(con)
    except sqlite3.DatabaseError:
        return None
    if {"urls", "visits"} <= t:
        return "chromium"
    if {"moz_places", "moz_historyvisits"} <= t:
        return "firefox"
    return None


def search_term(url: str) -> str | None:
    try:
        p = urlparse(url)
    except ValueError:
        return None
    host = p.netloc.lower()
    for domain, param in SEARCH_PARAMS.items():
        if domain in host:
            vals = parse_qs(p.query).get(param)
            if vals:
                return vals[0]
    return None


def _chromium(con) -> dict:
    history = []
    for r in con.execute("""
        SELECT u.url, u.title, v.visit_time, u.visit_count
        FROM visits v JOIN urls u ON u.id = v.url
        ORDER BY v.visit_time"""):
        history.append({
            "timestamp": webkit_to_iso(r["visit_time"]),
            "url": r["url"], "title": r["title"], "visit_count": r["visit_count"],
        })
    downloads = []
    if "downloads" in _tables(con):
        cols = {c[1] for c in con.execute("PRAGMA table_info(downloads)")}
        url_col = "tab_url" if "tab_url" in cols else "NULL"
        for r in con.execute(f"""SELECT target_path, start_time, total_bytes, {url_col} AS src
                                FROM downloads ORDER BY start_time"""):
            downloads.append({
                "timestamp": webkit_to_iso(r["start_time"]),
                "path": r["target_path"], "bytes": r["total_bytes"], "source_url": r["src"],
            })
    return {"history": history, "downloads": downloads}


def _firefox(con) -> dict:
    history = []
    for r in con.execute("""
        SELECT p.url, p.title, v.visit_date, p.visit_count
        FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id
        ORDER BY v.visit_date"""):
        history.append({
            "timestamp": ts_to_iso(r["visit_date"] / 1_000_000 if r["visit_date"] else None),
            "url": r["url"], "title": r["title"], "visit_count": r["visit_count"],
        })
    downloads = []
    if "moz_annos" in _tables(con):
        try:
            for r in con.execute("""
                SELECT p.url, a.content, a.dateAdded FROM moz_annos a
                JOIN moz_places p ON p.id = a.place_id
                JOIN moz_anno_attributes n ON n.id = a.anno_attribute_id
                WHERE n.name = 'downloads/destinationFileURI'"""):
                downloads.append({
                    "timestamp": ts_to_iso(r["dateAdded"] / 1_000_000),
                    "path": r["content"], "bytes": None, "source_url": r["url"],
                })
        except sqlite3.DatabaseError:
            pass
    return {"history": history, "downloads": downloads}


def analyse(path: str) -> dict:
    kind = detect_browser(path)
    if not kind:
        raise ValueError(f"{path} is not a recognised Chrome/Edge 'History' or Firefox 'places.sqlite' database")
    with _connect_ro(path) as con:
        data = _chromium(con) if kind == "chromium" else _firefox(con)

    domains: dict[str, int] = {}
    searches = []
    for h in data["history"]:
        host = urlparse(h["url"]).netloc
        domains[host] = domains.get(host, 0) + 1
        term = search_term(h["url"])
        if term:
            searches.append({"timestamp": h["timestamp"], "term": term, "url": h["url"]})
    top = sorted(domains.items(), key=lambda kv: kv[1], reverse=True)[:15]
    return {
        "database": path,
        "browser": kind,
        "history": data["history"],
        "downloads": data["downloads"],
        "searches": searches,
        "top_domains": [{"domain": d, "visits": n} for d, n in top],
    }


def to_events(result: dict) -> list[dict]:
    """Convert browser artefacts into timeline events."""
    ev = [{"timestamp": h["timestamp"], "source": "browser", "type": "visit",
           "description": f"{h['url']} ({h['title'] or ''})"} for h in result["history"]]
    ev += [{"timestamp": d["timestamp"], "source": "browser", "type": "download",
            "description": f"{d['path']} from {d['source_url']}"} for d in result["downloads"]]
    return [e for e in ev if e["timestamp"]]
