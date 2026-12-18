"""Log analysis: Linux auth/secure logs and Windows Security event logs (EVTX).

Detects failed and successful logins, invalid users, privilege escalation
(sudo), and brute-force attempts (many failures from one IP), and flags
the classic "brute-force followed by a successful login" compromise pattern.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from datetime import datetime, timezone

SYSLOG_TS = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<proc>[^:\[]+)(?:\[\d+\])?:\s(?P<msg>.*)$")
ISO_TS = re.compile(r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:?\d{2}|Z)?)\s+(?P<host>\S+)\s+(?P<proc>[^:\[]+)(?:\[\d+\])?:\s(?P<msg>.*)$")

PATTERNS = [
    ("failed_login", re.compile(r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")),
    ("successful_login", re.compile(r"Accepted (?P<method>password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")),
    ("invalid_user", re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")),
    ("sudo", re.compile(r"^\s*(?P<user>\S+) : .*COMMAND=(?P<command>.*)$")),
    ("su", re.compile(r"session opened for user (?P<target>\S+?)(?:\(uid=\d+\))? by (?P<user>\S+?)(?:\(uid=\d+\))?$")),
    ("user_added", re.compile(r"new user: name=(?P<user>[^,]+)")),
    ("password_changed", re.compile(r"password changed for (?P<user>\S+)")),
]

EVTX_EVENTS = {
    4624: "successful_login", 4625: "failed_login", 4634: "logoff",
    4648: "explicit_credential_logon", 4672: "special_privileges",
    4688: "process_created", 4720: "user_added", 4722: "user_enabled",
    4724: "password_reset", 4728: "added_to_admin_group", 4732: "added_to_admin_group",
    4740: "account_locked", 1102: "audit_log_cleared", 7045: "service_installed",
}
HIGH_SEVERITY = {"audit_log_cleared", "user_added", "added_to_admin_group", "service_installed"}


def _syslog_time(ts: str, year: int) -> str:
    dt = datetime.strptime(f"{year} {' '.join(ts.split())}", "%Y %b %d %H:%M:%S")
    return dt.replace(tzinfo=timezone.utc).isoformat()


def parse_auth_log(path: str, year: int | None = None) -> list[dict]:
    """Parse a Linux auth.log / secure file.

    Traditional syslog lines have no year; pass ``year`` (default: current).
    Times are reported as written in the log (normally the host's local time).
    """
    year = year or datetime.now().year
    events = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for lineno, line in enumerate(f, 1):
            line = line.rstrip("\n")
            m = SYSLOG_TS.match(line)
            if m:
                try:
                    ts = _syslog_time(m["ts"], year)
                except ValueError:
                    continue
            else:
                m = ISO_TS.match(line)
                if not m:
                    continue
                ts = m["ts"]
            msg, proc = m["msg"], m["proc"].strip()
            for kind, rx in PATTERNS:
                if kind == "sudo" and proc != "sudo":
                    continue
                hit = rx.search(msg)
                if hit:
                    events.append({"timestamp": ts, "event": kind, "line": lineno,
                                   "host": m["host"], **hit.groupdict(), "raw": line})
                    break
    return events


def parse_evtx(path: str) -> list[dict]:
    try:
        import Evtx.Evtx as evtx
    except ImportError as e:
        raise RuntimeError("Install python-evtx to read .evtx files: pip install python-evtx") from e
    import xml.etree.ElementTree as ET
    ns = {"e": "http://schemas.microsoft.com/win/2004/08/events/event"}
    events = []
    with evtx.Evtx(path) as log:
        for rec in log.records():
            try:
                root = ET.fromstring(rec.xml())
            except ET.ParseError:
                continue
            sysel = root.find("e:System", ns)
            eid_el = sysel.find("e:EventID", ns) if sysel is not None else None
            if eid_el is None or not (eid_el.text or "").isdigit():
                continue
            eid = int(eid_el.text)
            kind = EVTX_EVENTS.get(eid)
            if not kind:
                continue
            tc = sysel.find("e:TimeCreated", ns)
            data = {d.get("Name"): (d.text or "") for d in root.iter(f"{{{ns['e']}}}Data") if d.get("Name")}
            events.append({
                "timestamp": tc.get("SystemTime") if tc is not None else None,
                "event": kind, "event_id": eid,
                "user": data.get("TargetUserName") or data.get("SubjectUserName"),
                "ip": data.get("IpAddress") if data.get("IpAddress") not in (None, "-", "") else None,
                "logon_type": data.get("LogonType"),
                "process": data.get("NewProcessName"),
                "computer": (sysel.findtext("e:Computer", default="", namespaces=ns)),
            })
    return events


def parse(path: str, year: int | None = None) -> list[dict]:
    with open(path, "rb") as f:
        magic = f.read(8)
    if magic == b"ElfFile\x00":
        return parse_evtx(path)
    return parse_auth_log(path, year)


def analyse(events: list[dict], threshold: int = 5) -> dict:
    """Summarise events and raise alerts."""
    counts = Counter(e["event"] for e in events)
    fails_by_ip: Counter = Counter()
    users_by_ip: dict[str, set] = defaultdict(set)
    for e in events:
        if e["event"] in ("failed_login", "invalid_user") and e.get("ip"):
            if e["event"] == "failed_login":
                fails_by_ip[e["ip"]] += 1
            users_by_ip[e["ip"]].add(e.get("user"))

    alerts = []
    brute = {ip for ip, n in fails_by_ip.items() if n >= threshold}
    for ip in sorted(brute, key=lambda i: -fails_by_ip[i]):
        alerts.append({
            "severity": "HIGH", "type": "brute_force", "ip": ip,
            "detail": f"{fails_by_ip[ip]} failed logins targeting {len(users_by_ip[ip])} account(s): "
                      f"{', '.join(sorted(u for u in users_by_ip[ip] if u)[:10])}",
        })
    for e in events:
        if e["event"] == "successful_login" and e.get("ip") in brute:
            alerts.append({
                "severity": "CRITICAL", "type": "possible_compromise", "ip": e["ip"],
                "detail": f"successful login as '{e.get('user')}' from brute-forcing IP at {e['timestamp']}",
            })
        elif e["event"] in HIGH_SEVERITY:
            alerts.append({
                "severity": "HIGH", "type": e["event"], "ip": e.get("ip"),
                "detail": f"{e['event'].replace('_', ' ')}: {e.get('user') or ''} at {e['timestamp']}",
            })
        elif e["event"] == "sudo" and re.search(r"(/etc/shadow|passwd|useradd|chmod 777|nc |ncat|wget|curl)",
                                                e.get("command", "")):
            alerts.append({
                "severity": "MEDIUM", "type": "suspicious_sudo", "ip": None,
                "detail": f"{e.get('user')} ran: {e.get('command')}",
            })
    return {
        "total_events": len(events),
        "counts": dict(counts),
        "failed_by_ip": dict(fails_by_ip.most_common(20)),
        "alerts": alerts,
    }


def to_events(events: list[dict]) -> list[dict]:
    out = []
    for e in events:
        if not e.get("timestamp"):
            continue
        detail = " ".join(f"{k}={e[k]}" for k in ("user", "ip", "command") if e.get(k))
        out.append({"timestamp": e["timestamp"], "source": "log", "type": e["event"], "description": detail})
    return out
