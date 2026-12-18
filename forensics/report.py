"""Forensic report generation (self-contained HTML, and PDF via ReportLab)."""

from __future__ import annotations

import html
import json
import os

from . import __version__
from .case import Case
from .utils import human_size, now_utc

MODULE_TITLES = {
    "hashing": "Evidence Hashes",
    "hashset_matches": "Known-File (Hash Set) Matches",
    "signatures": "File Signature Analysis",
    "metadata": "Metadata Extraction",
    "gps": "GPS Locations from Photos",
    "carving": "Recovered (Carved) Files",
    "timeline": "Timeline of Events",
    "browser": "Browser Forensics",
    "logs": "Log Analysis",
    "stego": "Hidden Data / Steganography",
}
ORDER = list(MODULE_TITLES)
MAX_ROWS = 300


def _e(v) -> str:
    if v is None:
        return ""
    if isinstance(v, (dict, list)):
        v = json.dumps(v, default=str)
    return html.escape(str(v))


def _table(rows: list[dict], cols: list[str] | None = None, max_rows: int = MAX_ROWS) -> str:
    if not rows:
        return "<p class='muted'>No items.</p>"
    cols = cols or list(dict.fromkeys(k for r in rows[:50] for k in r))
    head = "".join(f"<th>{_e(c)}</th>" for c in cols)
    body = []
    for r in rows[:max_rows]:
        status = str(r.get("status", r.get("severity", r.get("verdict", "")))).upper()
        cls = ""
        if any(s in status for s in ("MISMATCH", "CRITICAL", "HIGH", "LIKELY")):
            cls = " class='bad'"
        elif any(s in status for s in ("NO-SIGNATURE", "MEDIUM", "SUSPICIOUS")):
            cls = " class='warn'"
        body.append(f"<tr{cls}>" + "".join(f"<td>{_e(r.get(c))}</td>" for c in cols) + "</tr>")
    more = f"<p class='muted'>… {len(rows) - max_rows} more rows in case.json</p>" if len(rows) > max_rows else ""
    return f"<div class='scroll'><table><thead><tr>{head}</tr></thead><tbody>{''.join(body)}</tbody></table></div>{more}"


def _section_html(module: str, results) -> str:
    if module == "signatures":
        bad = [r for r in results if r.get("status") != "ok"]
        return (f"<p>{len(results)} files checked, <b>{len(bad)}</b> suspicious.</p>"
                + _table(bad or results[:50], ["path", "extension", "detected_type", "status", "note"]))
    if module == "hashing":
        return _table(results, ["path", "size", "md5", "sha1", "sha256"])
    if module == "metadata":
        rows = []
        for r in results:
            extra = r.get("exif") or r.get("pdf") or r.get("office")
            if extra:
                rows.append({"path": r["path"], "metadata": {k: v for k, v in extra.items() if k != "embedded_files"}})
        return _table(rows, ["path", "metadata"]) if rows else "<p class='muted'>No embedded metadata found.</p>"
    if module == "gps":
        return _table(results, ["path", "device", "latitude", "longitude", "map"])
    if module == "carving":
        return _table(results, ["type", "offset_hex", "size", "valid", "sha256", "output"])
    if module == "timeline":
        return f"<p>{len(results)} events.</p>" + _table(results, ["timestamp", "source", "type", "description"])
    if module == "browser":
        parts = []
        for db in results if isinstance(results, list) else [results]:
            parts.append(f"<h3>{_e(db['database'])} ({_e(db['browser'])})</h3>")
            parts.append(f"<p>{len(db['history'])} visits, {len(db['downloads'])} downloads, "
                         f"{len(db['searches'])} searches.</p>")
            parts.append("<h4>Search terms</h4>" + _table(db["searches"], ["timestamp", "term"]))
            parts.append("<h4>Downloads</h4>" + _table(db["downloads"], ["timestamp", "path", "bytes", "source_url"]))
            parts.append("<h4>Top domains</h4>" + _table(db["top_domains"], ["domain", "visits"]))
            parts.append("<h4>History</h4>" + _table(db["history"], ["timestamp", "url", "title"]))
        return "".join(parts)
    if module == "logs":
        parts = []
        for lg in results if isinstance(results, list) else [results]:
            s = lg["summary"]
            parts.append(f"<h3>{_e(lg['file'])}</h3><p>{s['total_events']} security events: "
                         + ", ".join(f"{_e(k)}={v}" for k, v in s["counts"].items()) + "</p>")
            parts.append("<h4>Alerts</h4>" + _table(s["alerts"], ["severity", "type", "ip", "detail"]))
            parts.append("<h4>Failed logins by IP</h4>"
                         + _table([{"ip": k, "failures": v} for k, v in s["failed_by_ip"].items()]))
        return "".join(parts)
    if module == "stego":
        rows = [{"path": r["path"], "finding": r.get("finding"),
                 "verdict": r.get("verdict", "HIGH" if r.get("hidden_bytes") else ""),
                 "details": {k: r[k] for k in ("hidden_bytes", "embedded_signatures", "score", "preview") if k in r}}
                for r in results]
        return _table(rows, ["path", "finding", "verdict", "details"])
    if isinstance(results, list):
        return _table(results)
    return f"<pre>{_e(json.dumps(results, indent=2, default=str))}</pre>"


def _summary(findings: dict) -> list[str]:
    s = []
    if "signatures" in findings:
        bad = [r for r in findings["signatures"]["results"] if r.get("status") != "ok"]
        if bad:
            s.append(f"{len(bad)} file(s) have a signature/extension mismatch (possible disguised files).")
    if findings.get("hashset_matches", {}).get("results"):
        s.append(f"{len(findings['hashset_matches']['results'])} file(s) match the known-file hash set.")
    if findings.get("gps", {}).get("results"):
        s.append(f"{len(findings['gps']['results'])} photo(s) contain GPS coordinates.")
    if "carving" in findings:
        c = findings["carving"]["results"]
        s.append(f"{len(c)} file(s) recovered by carving ({sum(1 for r in c if r.get('valid'))} validated).")
    if "logs" in findings:
        for lg in findings["logs"]["results"]:
            crit = [a for a in lg["summary"]["alerts"] if a["severity"] in ("CRITICAL", "HIGH")]
            if crit:
                s.append(f"{len(crit)} high/critical alert(s) in {os.path.basename(lg['file'])}.")
    if findings.get("stego", {}).get("results"):
        s.append(f"{len(findings['stego']['results'])} file(s) show signs of hidden data.")
    if "browser" in findings:
        for db in findings["browser"]["results"]:
            s.append(f"Browser history: {len(db['history'])} visits, {len(db['searches'])} searches, "
                     f"{len(db['downloads'])} downloads.")
    return s or ["No significant findings."]


CSS = """
body{font-family:Segoe UI,Helvetica,Arial,sans-serif;margin:0;color:#1d2433;background:#f5f6f8}
header{background:#14213d;color:#fff;padding:28px 40px}
header h1{margin:0 0 6px;font-size:26px}
header p{margin:2px 0;opacity:.85}
main{padding:24px 40px;max-width:1300px}
section{background:#fff;border:1px solid #dde1e7;border-radius:8px;padding:18px 22px;margin:18px 0}
h2{margin-top:0;color:#14213d;border-bottom:2px solid #fca311;padding-bottom:6px;font-size:19px}
h3{font-size:16px;margin:18px 0 6px} h4{font-size:14px;margin:14px 0 4px;color:#444}
table{border-collapse:collapse;width:100%;font-size:12.5px}
th,td{border:1px solid #e3e6ea;padding:5px 8px;text-align:left;vertical-align:top;word-break:break-all}
th{background:#eef1f5;position:sticky;top:0;word-break:normal;white-space:nowrap}
tr.bad td{background:#fde8e8} tr.warn td{background:#fff6dd}
.scroll{max-height:480px;overflow:auto}
.muted{color:#777;font-style:italic}
.kv td:first-child{font-weight:600;width:200px;background:#fafbfc}
td:first-child{word-break:normal;white-space:nowrap}
.ok{color:#137333;font-weight:600} .fail{color:#b3261e;font-weight:600}
ul.summary li{margin:4px 0}
footer{color:#888;font-size:12px;padding:10px 40px 40px}
@media print{.scroll{max-height:none;overflow:visible} section{break-inside:avoid-page}}
"""


def build_html(case: Case, out_path: str | None = None) -> str:
    d = case.data
    ok, msg = case.verify_audit()
    out_path = out_path or os.path.join(case.dir, f"report_{d['case_id']}.html")
    findings = d.get("findings", {})

    ev_rows = [{"id": e["id"], "name": e["name"], "size": human_size(e["size"]) if e["size"] else "",
                "sha256": e["hashes"].get("sha256"), "md5": e["hashes"].get("md5"),
                "acquired": e["acquired"], "by": e["acquired_by"]} for e in d["evidence"]]
    sections = []
    for module in ORDER + [m for m in findings if m not in ORDER]:
        if module in findings:
            f = findings[module]
            sections.append(f"<section><h2>{_e(MODULE_TITLES.get(module, module))}</h2>"
                            f"<p class='muted'>Generated {_e(f['generated'])}</p>"
                            f"{_section_html(module, f['results'])}</section>")
    audit = case.audit_entries()
    audit_rows = [{"timestamp": a["timestamp"], "examiner": a["examiner"], "action": a["action"],
                   "details": a["details"], "entry_hash": a["entry_hash"][:16] + "…"} for a in audit]

    doc = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>Forensic Report – {_e(d['case_id'])}</title><style>{CSS}</style></head><body>
<header><h1>Digital Forensic Investigation Report</h1>
<p>Case <b>{_e(d['case_id'])}</b> · Examiner {_e(d['investigator'])}{(' · ' + _e(d['organisation'])) if d.get('organisation') else ''}</p>
<p>Report generated {_e(now_utc())} by TraceLedger v{__version__}</p></header><main>
<section><h2>Case Information</h2><table class="kv">
<tr><td>Case ID</td><td>{_e(d['case_id'])}</td></tr>
<tr><td>Investigator</td><td>{_e(d['investigator'])}</td></tr>
<tr><td>Description</td><td>{_e(d.get('description'))}</td></tr>
<tr><td>Case opened</td><td>{_e(d['created'])}</td></tr>
<tr><td>Workstation</td><td>{_e(d.get('host'))}</td></tr>
<tr><td>Audit log integrity</td><td class="{'ok' if ok else 'fail'}">{'✔ ' if ok else '✘ '}{_e(msg)}</td></tr>
</table></section>
<section><h2>Executive Summary</h2><ul class="summary">{''.join(f'<li>{_e(x)}</li>' for x in _summary(findings))}</ul></section>
<section><h2>Evidence Register</h2>{_table(ev_rows)}</section>
{''.join(sections)}
<section><h2>Chain of Custody / Audit Log</h2>{_table(audit_rows)}</section>
</main><footer>Hashes computed with MD5, SHA-1 and SHA-256. Evidence databases were opened read-only.
This report was generated automatically; findings should be reviewed and validated by a qualified examiner.</footer>
</body></html>"""
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(doc)
    case.log("report_generated", {"format": "html", "path": out_path})
    return out_path


def build_pdf(case: Case, out_path: str | None = None) -> str:
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4, landscape
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import mm
        from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, Table,
                                        TableStyle, PageBreak)
    except ImportError as e:
        raise RuntimeError("Install reportlab for PDF reports: pip install reportlab") from e

    d = case.data
    out_path = out_path or os.path.join(case.dir, f"report_{d['case_id']}.pdf")
    ok, msg = case.verify_audit()
    styles = getSampleStyleSheet()
    cell = ParagraphStyle("cell", parent=styles["BodyText"], fontSize=7, leading=8.5, wordWrap="CJK")
    head = ParagraphStyle("head", parent=cell, textColor=colors.white, fontName="Helvetica-Bold")
    h1, h2 = styles["Title"], styles["Heading2"]
    body = styles["BodyText"]
    page_w = landscape(A4)[0] - 30 * mm

    def P(v, st=cell):
        return Paragraph(_e(v if not isinstance(v, (dict, list)) else json.dumps(v, default=str))[:1500], st)

    def table(rows, cols, widths=None, limit=150):
        if not rows:
            return Paragraph("<i>No items.</i>", body)
        data = [[P(c, head) for c in cols]] + [[P(r.get(c)) for c in cols] for r in rows[:limit]]
        widths = widths or [page_w / len(cols)] * len(cols)
        t = Table(data, colWidths=widths, repeatRows=1)
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#14213d")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#c8ccd2")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f3f5f8")]),
        ]))
        return t

    story = [Paragraph("Digital Forensic Investigation Report", h1),
             Paragraph(f"Case <b>{_e(d['case_id'])}</b> — Examiner {_e(d['investigator'])} — generated {_e(now_utc())}", body),
             Spacer(1, 8)]
    info = [{"field": k, "value": v} for k, v in [
        ("Case ID", d["case_id"]), ("Investigator", d["investigator"]),
        ("Description", d.get("description")), ("Opened", d["created"]),
        ("Audit log", ("INTACT: " if ok else "TAMPERED: ") + msg)]]
    story += [table(info, ["field", "value"], [50 * mm, page_w - 50 * mm]), Spacer(1, 10),
              Paragraph("Executive Summary", h2)]
    story += [Paragraph("• " + _e(x), body) for x in _summary(d.get("findings", {}))]
    story += [Paragraph("Evidence Register", h2),
              table([{"id": e["id"], "name": e["name"], "size": e["size"],
                      "sha256": e["hashes"].get("sha256"), "acquired": e["acquired"]} for e in d["evidence"]],
                    ["id", "name", "size", "sha256", "acquired"],
                    [15 * mm, 60 * mm, 22 * mm, page_w - 147 * mm, 50 * mm])]

    f = d.get("findings", {})
    simple = {
        "signatures": (lambda r: [x for x in r if x.get("status") != "ok"], ["path", "detected_type", "status", "note"]),
        "hashset_matches": (lambda r: r, ["path", "label", "matched_algorithm", "sha256"]),
        "gps": (lambda r: r, ["path", "device", "latitude", "longitude"]),
        "carving": (lambda r: r, ["type", "offset_hex", "size", "valid", "sha256"]),
        "stego": (lambda r: r, ["path", "finding", "verdict", "hidden_bytes"]),
        "timeline": (lambda r: r, ["timestamp", "source", "type", "description"]),
    }
    for module in ORDER:
        if module not in f:
            continue
        res = f[module]["results"]
        story.append(Paragraph(MODULE_TITLES[module], h2))
        if module in simple:
            fn, cols = simple[module]
            story.append(table(fn(res), cols))
        elif module == "browser":
            for db in res:
                story.append(Paragraph(f"{_e(db['database'])} ({db['browser']})", styles["Heading3"]))
                story.append(table(db["searches"], ["timestamp", "term"]))
                story.append(Spacer(1, 4))
                story.append(table(db["downloads"], ["timestamp", "path", "source_url"]))
                story.append(Spacer(1, 4))
                story.append(table(db["history"], ["timestamp", "url", "title"], limit=100))
        elif module == "logs":
            for lg in res:
                story.append(Paragraph(_e(lg["file"]), styles["Heading3"]))
                story.append(table(lg["summary"]["alerts"], ["severity", "type", "ip", "detail"]))
        elif module == "metadata":
            rows = [{"path": r["path"], "metadata": r.get("exif") or r.get("pdf") or r.get("office")}
                    for r in res if r.get("exif") or r.get("pdf") or r.get("office")]
            story.append(table(rows, ["path", "metadata"], [80 * mm, page_w - 80 * mm]))
        elif module == "hashing":
            story.append(table(res, ["path", "md5", "sha256"]))
        story.append(Spacer(1, 8))

    story += [PageBreak(), Paragraph("Chain of Custody / Audit Log", h2),
              table([{"timestamp": a["timestamp"], "examiner": a["examiner"], "action": a["action"],
                      "details": a["details"], "hash": a["entry_hash"][:20]} for a in case.audit_entries()],
                    ["timestamp", "examiner", "action", "details", "hash"],
                    [38 * mm, 30 * mm, 32 * mm, page_w - 140 * mm, 40 * mm], limit=500)]

    def footer(canvas, doc_):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.drawString(15 * mm, 8 * mm, f"Case {d['case_id']} — TraceLedger v{__version__} — CONFIDENTIAL")
        canvas.drawRightString(landscape(A4)[0] - 15 * mm, 8 * mm, f"Page {doc_.page}")
        canvas.restoreState()

    SimpleDocTemplate(out_path, pagesize=landscape(A4), leftMargin=15 * mm, rightMargin=15 * mm,
                      topMargin=14 * mm, bottomMargin=14 * mm,
                      title=f"Forensic Report {d['case_id']}", author=d["investigator"]
                      ).build(story, onFirstPage=footer, onLaterPages=footer)
    case.log("report_generated", {"format": "pdf", "path": out_path})
    return out_path
