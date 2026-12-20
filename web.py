#!/usr/bin/env python3
"""TraceLedger web dashboard (Flask).

Run:  python web.py            then open http://127.0.0.1:5000
      python web.py --port 8080 --cases ./cases

The dashboard is meant to run on the examiner's own workstation and binds
to 127.0.0.1 by default. Evidence paths you enter are paths on that machine.

Access: every case is password protected. A browser unlocks a case by
entering its password once; the server then remembers that case for the
browser session. The password itself is never stored in the session.
Restarting the dashboard clears all unlocked cases.
"""

from __future__ import annotations

import argparse
import importlib.util
import io
import os
import re
import subprocess
import sys
import time
import traceback
from contextlib import redirect_stdout

from authlib.integrations.flask_client import OAuth
from flask import (Flask, abort, flash, redirect, render_template_string,
                   request, send_file, session, url_for)
from markupsafe import Markup
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.utils import secure_filename

from forensics import __version__, mailcode, pipeline, report
from forensics.case import CASE_FILE, MIN_PASSWORD_LENGTH, AccessDenied, Case
from forensics.report import MODULE_TITLES, _section_html, _summary


def _load_dotenv() -> None:
    """Load key=value pairs from a local .env file without overriding existing env vars."""
    env_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    if not os.path.isfile(env_path):
        return
    with open(env_path, encoding="utf-8") as f:
        for raw in f:
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


_load_dotenv()

app = Flask(__name__)
if os.environ.get("VERCEL"):
    app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)
app.secret_key = os.environ.get("TRACELEDGER_SECRET", os.urandom(16).hex())
_default_cases = "/tmp/cases" if os.environ.get("VERCEL") else "cases"
app.config["CASES_ROOT"] = os.path.abspath(
    os.environ.get("TRACELEDGER_CASES", _default_cases)
)
app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 ** 3  # 2 GB uploads
CASE_ID_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
FAILED_LOGIN_DELAY = 1.0  # seconds; slows down password guessing

# Google sign-in. Registered only when GOOGLE_CLIENT_ID is set.
app.config["GOOGLE_CLIENT_ID"] = os.environ.get("GOOGLE_CLIENT_ID", "").strip()
app.config["GOOGLE_CLIENT_SECRET"] = os.environ.get("GOOGLE_CLIENT_SECRET", "").strip()
oauth = OAuth(app)
if app.config["GOOGLE_CLIENT_ID"]:
    oauth.register(
        name="google",
        client_id=app.config["GOOGLE_CLIENT_ID"],
        client_secret=app.config["GOOGLE_CLIENT_SECRET"],
        server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
        client_kwargs={"scope": "openid email profile"},
    )
PUBLIC_ENDPOINTS = {"sign_in", "google_login", "auth_callback", "static"}

BASE = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>TraceLedger{% if title %} – {{ title }}{% endif %}</title>
<style>
:root{--navy:#14213d;--amber:#fca311;--bg:#f4f5f7;--line:#dde1e7}
*{box-sizing:border-box}body{margin:0;font-family:Segoe UI,Helvetica,Arial,sans-serif;background:var(--bg);color:#1d2433}
nav{background:var(--navy);color:#fff;padding:14px 28px;display:flex;align-items:center;gap:18px}
nav a{color:#fff;text-decoration:none}nav .brand{font-weight:700;font-size:18px}
nav .brand span{color:var(--amber)}main{padding:22px 28px;max-width:1350px;margin:auto}
.card{background:#fff;border:1px solid var(--line);border-radius:10px;padding:18px 20px;margin-bottom:18px}
.card.danger{border-color:#f3b8b8}
h1{font-size:22px;margin:0 0 14px}h2{font-size:17px;margin:0 0 12px;color:var(--navy)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:18px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.stat{background:#fff;border:1px solid var(--line);border-left:4px solid var(--amber);border-radius:8px;padding:12px}
.stat b{font-size:22px;display:block}
input,select,textarea{width:100%;padding:8px 10px;border:1px solid #c7ccd4;border-radius:6px;font:inherit;margin:4px 0 10px}
button,.btn{background:var(--navy);color:#fff;border:0;border-radius:6px;padding:8px 14px;cursor:pointer;font:inherit;text-decoration:none;display:inline-block}
button.alt,.btn.alt{background:var(--amber);color:#14213d}
button.danger{background:#b3261e}
table{border-collapse:collapse;width:100%;font-size:13px}
th,td{border:1px solid #e3e6ea;padding:6px 8px;text-align:left;vertical-align:top;word-break:break-all}
th{background:#eef1f5;position:sticky;top:0;word-break:normal;white-space:nowrap}tr.bad td{background:#fde8e8}tr.warn td{background:#fff6dd}
.scroll{max-height:520px;overflow:auto}.muted{color:#777;font-style:italic}
.flash{padding:10px 14px;border-radius:6px;margin-bottom:14px;background:#e7f4ea;border:1px solid #b7dfc0;white-space:pre-wrap;font-family:monospace;font-size:13px}
.flash.error{background:#fde8e8;border-color:#f3b8b8}
.ok{color:#137333;font-weight:600}.fail{color:#b3261e;font-weight:600}
.pill{display:inline-block;background:#eef1f5;border-radius:999px;padding:3px 10px;margin:2px;font-size:12px;text-decoration:none;color:#14213d}
label{font-size:13px;font-weight:600}
.narrow{max-width:460px}
/* Clean ledger theme */
body{background:#f8fafc;font-family:"IBM Plex Sans",Segoe UI,Helvetica,Arial,sans-serif;color:#14213d}
nav{background:#fff;color:#14213d;border-bottom:1px solid #e2e8f0;padding:14px 32px}
nav a{color:#14213d}
nav .brand{font-family:Manrope,system-ui,sans-serif;font-weight:800;font-size:19px}
nav .brand span{color:#fca311}
main{max-width:1280px}
.card{background:#fff;border:1px solid #e2e8f0;border-radius:12px;box-shadow:0 1px 2px rgba(20,33,61,.04)}
.card.danger{border-color:#f3b8b8}
h1,h2{font-family:Manrope,system-ui,sans-serif;font-weight:800;color:#14213d}
h2{font-size:17px}
button,.btn{background:#14213d;border-radius:8px}
button.alt,.btn.alt{background:#fca311;color:#14213d}
.stat{background:#fff;border:1px solid #e2e8f0;border-left:4px solid #fca311;border-radius:10px}
.stat b{font-family:Manrope,system-ui,sans-serif;font-weight:800}
th{background:#f1f5f9;color:#475569}
th,td{border-color:#e2e8f0}
.pill{background:#f1f5f9;color:#14213d}
input,select,textarea{border-color:#cbd5e1;border-radius:8px}
input:focus,select:focus,textarea:focus{outline:2px solid #fca311;outline-offset:1px}
</style>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Manrope:wght@700;800&family=IBM+Plex+Sans:wght@400;500;600&display=swap" rel="stylesheet">
</head><body>
<nav><a class="brand" href="{{ url_for('index') }}">Trace<span>Ledger</span></a>
<span style="opacity:.7">v{{ version }}</span>
{% if session.get('user') %}<span style="margin-left:auto;font-size:13px;opacity:.85">{{ session['user'] }}</span>
<form method="post" action="{{ url_for('sign_out') }}" style="margin:0"><button class="alt" style="padding:4px 10px">Sign out</button></form>{% endif %}
</nav>
<main>
{% with msgs = get_flashed_messages(with_categories=true) %}{% for cat, m in msgs %}
<div class="flash {{ cat }}">{{ m }}</div>{% endfor %}{% endwith %}
{{ body }}
</main></body></html>"""

INDEX = """
<div class="grid">
<div class="card"><h2>Cases</h2>
{% if cases %}<table><tr><th>Case</th><th>Investigator</th><th>Opened</th><th>Evidence</th></tr>
{% for c in cases %}<tr><td><a href="{{ url_for('case_view', cid=c.case_id) }}">{{ c.case_id }}</a>
{% if c.locked %}<span class="muted">(password required)</span>{% endif %}</td>
<td>{{ c.investigator or '' }}</td><td>{{ c.created or '' }}</td><td>{{ '' if c.evidence_count is none else c.evidence_count }}</td></tr>{% endfor %}</table>
{% else %}<p class="muted">No cases yet.</p>{% endif %}</div>
<div class="card"><h2>New case</h2>
<form method="post" action="{{ url_for('case_new') }}" autocomplete="off">
<label>Case ID</label><input name="case_id" required pattern="[A-Za-z0-9_.-]+" placeholder="CASE-2026-001" autocomplete="off">
<label>Investigator</label><input name="investigator" required autocomplete="off">
<label>Organisation</label><input name="org" autocomplete="off">
<label>Description</label><textarea name="description" rows="3" autocomplete="off"></textarea>
<label>Case password (at least {{ min_pw }} characters)</label><input type="password" name="password" required minlength="{{ min_pw }}" autocomplete="new-password">
<label>Repeat the password</label><input type="password" name="password2" required minlength="{{ min_pw }}" autocomplete="new-password">
<p class="muted" style="margin:0 0 10px">Anyone opening this case in the dashboard needs this password. If you lose it, the case cannot be opened.</p>
<button>Create case</button></form></div></div>"""

SIGNIN = """
<div class="signin">
<div class="signin-card">
<svg width="34" height="34" viewBox="0 0 24 24" fill="none" stroke="#fca311" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/></svg>
<h1>Welcome to TraceLedger</h1>
{% if configured %}
<p class="lead">Sign in to open your cases.</p>
<a class="google-btn" href="{{ url_for('google_login') }}">
<svg width="18" height="18" viewBox="0 0 48 48" aria-hidden="true"><path fill="#EA4335" d="M24 9.5c3.5 0 6.6 1.2 9 3.5l6.7-6.7C35.7 2.4 30.2 0 24 0 14.6 0 6.5 5.4 2.6 13.3l7.8 6C12.3 13.5 17.7 9.5 24 9.5z"/><path fill="#4285F4" d="M46.5 24.5c0-1.6-.1-3.1-.4-4.5H24v9h12.7c-.6 3-2.3 5.5-4.8 7.2l7.5 5.8c4.4-4 7.1-10 7.1-17.5z"/><path fill="#FBBC05" d="M10.4 28.7c-.5-1.4-.8-2.9-.8-4.7s.3-3.3.8-4.7l-7.8-6C.9 16.5 0 20.1 0 24s.9 7.5 2.6 10.7l7.8-6z"/><path fill="#34A853" d="M24 48c6.5 0 11.9-2.1 15.9-5.8l-7.5-5.8c-2.1 1.4-4.8 2.3-8.4 2.3-6.3 0-11.7-4.2-13.6-9.8l-7.8 6C6.5 42.6 14.6 48 24 48z"/></svg>
Sign in with Google</a>
<ul class="points">
<li>You see only the cases you created with this Google account.</li>
<li>Each case is also protected by its own password.</li>
<li>Deleting a case needs a code sent to your email.</li>
</ul>
<p class="note">Your case files stay on this computer.</p>
{% else %}
<p class="fail">Google sign-in is not configured on this server.</p>
<p class="muted">Set the GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET environment variables, then restart the dashboard.</p>
{% endif %}
</div>
</div>
<style>
.signin{display:flex;justify-content:center;padding:36px 12px}
.signin-card{background:#fff;border:1px solid var(--line);border-radius:14px;padding:36px 32px 28px;max-width:440px;width:100%;text-align:center;box-shadow:0 8px 28px rgba(20,33,61,.08)}
.signin h1{font-size:24px;margin:14px 0 8px}
.lead{color:#555;margin:0 0 24px;font-size:15px}
.google-btn{display:inline-flex;align-items:center;gap:12px;background:#fff;color:#1d2433;border:1px solid #c7ccd4;border-radius:8px;padding:11px 22px;font-weight:600;font-size:15px;text-decoration:none;box-shadow:0 1px 2px rgba(0,0,0,.06)}
.google-btn:hover{background:#f7f8fa;border-color:#aab1bc}
.points{text-align:left;color:#444;font-size:14px;line-height:1.6;margin:28px 0 0;padding-left:20px}
.points li{margin-bottom:6px}
.note{color:#777;font-size:12px;margin:22px 0 0}
</style>"""

RECOVER = """
<h1>Recover case {{ cid }}</h1>
<div class="card narrow">
<p>Ask for a code to be emailed to you, then enter it below with a new case password. The evidence and findings stay the same.</p>
<form method="post" action="{{ url_for('send_code', cid=cid) }}" style="margin-bottom:14px"><input type="hidden" name="purpose" value="recover"><button class="alt">Email me a code</button></form>
<form method="post">
<label>Code from your email (6 digits)</label><input name="code" required inputmode="numeric" pattern="[0-9]{6}" autocomplete="one-time-code">
<label>New case password (at least {{ min_pw }} characters)</label><input type="password" name="password" required minlength="{{ min_pw }}" autocomplete="new-password">
<label>Repeat the new password</label><input type="password" name="password2" required minlength="{{ min_pw }}" autocomplete="new-password">
<button class="alt">Set new password</button></form>
<p class="muted" style="margin-top:12px"><a href="{{ url_for('unlock_form', cid=cid) }}">Back</a></p>
</div>"""

UNLOCK = """
<h1>Case {{ cid }} is password protected</h1>
<div class="card narrow"><form method="post">
<label>Case password</label><input type="password" name="password" required autofocus autocomplete="current-password">
<button>Unlock</button></form>
<p class="muted" style="margin-top:12px">Enter the password chosen when this case was created.</p>
<p style="margin-top:8px"><a href="{{ url_for('recover', cid=cid) }}">Forgot the password? Recover it with a code sent to your email</a></p></div>"""

CASE = """
<h1>Case {{ d.case_id }} <span class="muted" style="font-size:14px">· {{ d.investigator }} · opened {{ d.created }}</span></h1>
<div class="stats">
<div class="stat"><b>{{ d.evidence|length }}</b>evidence items</div>
<div class="stat"><b>{{ d.findings|length }}</b>modules run</div>
<div class="stat"><b class="{{ 'ok' if audit_ok else 'fail' }}">{{ '✔' if audit_ok else '✘' }}</b>{{ audit_msg }}</div>
<div class="stat"><a class="btn" href="{{ url_for('make_report', cid=d.case_id, fmt='html') }}">HTML report</a>
<a class="btn alt" href="{{ url_for('make_report', cid=d.case_id, fmt='pdf') }}">PDF report</a>
<form method="post" action="{{ url_for('lock_case', cid=d.case_id) }}" style="margin-top:8px"><button class="alt">Lock case</button></form></div>
</div><br>
<div class="grid">
<div class="card"><h2>Full scan</h2>
<form method="post" enctype="multipart/form-data" action="{{ url_for('run', cid=d.case_id) }}" autocomplete="off"><input type="hidden" name="module" value="scan">
<label>Evidence file or folder</label>
<div style="display:flex;gap:8px;align-items:center"><input id="path-scan" name="path" required placeholder="{{ 'C:/Evidence/suspect_laptop' if local_picker else 'Browse or enter evidence' }}" autocomplete="off"{% if not local_picker %} oninput="clearPicked(['scan-file','scan-folder'])"{% endif %}>
{% if local_picker %}
<button type="button" class="alt" onclick="pick(this,'path-scan','file')">Browse file…</button>
<button type="button" class="alt" onclick="pick(this,'path-scan','folder')">Browse folder…</button>
{% else %}
<input type="file" id="scan-file" name="evidence_files" multiple hidden onchange="onFilePicked(this,'path-scan','scan-folder')">
<input type="file" id="scan-folder" name="evidence_folder" webkitdirectory multiple hidden onchange="onFilePicked(this,'path-scan','scan-file')">
<button type="button" class="alt" onclick="document.getElementById('scan-file').click()">Browse file…</button>
<button type="button" class="alt" onclick="document.getElementById('scan-folder').click()">Browse folder…</button>
{% endif %}</div>
<label>Known-file hash set (optional)</label>
<div style="display:flex;gap:8px;align-items:center"><input id="path-hashset" name="hashset" placeholder="C:/Hashsets/known_bad.txt" autocomplete="off"{% if not local_picker %} oninput="clearPicked(['hashset-file'])"{% endif %}>
{% if local_picker %}
<button type="button" class="alt" onclick="pick(this,'path-hashset','file')">Browse file…</button>
{% else %}
<input type="file" id="hashset-file" name="hashset_file" hidden onchange="onFilePicked(this,'path-hashset',null)">
<button type="button" class="alt" onclick="document.getElementById('hashset-file').click()">Browse file…</button>
{% endif %}</div>
<label>Year for syslog timestamps (optional)</label><input name="year" type="number" autocomplete="off">
<button>Run all modules</button></form></div>
<div class="card"><h2>Run a single module</h2>
<form method="post" enctype="multipart/form-data" action="{{ url_for('run', cid=d.case_id) }}" autocomplete="off">
<label>Module</label><select name="module">
<option value="hash">Hash &amp; register evidence</option><option value="signatures">File signatures</option>
<option value="metadata">Metadata / EXIF / GPS</option><option value="stego">Hidden data / stego</option>
<option value="carve">Carve disk image</option><option value="browser">Browser history DB</option>
<option value="logs">Log file (auth.log / .evtx)</option><option value="timeline">Timeline</option></select>
<label>Path</label>
<div style="display:flex;gap:8px;align-items:center"><input id="path-module" name="path" required placeholder="{{ '' if local_picker else 'Browse or enter evidence' }}" autocomplete="off"{% if not local_picker %} oninput="clearPicked(['module-file','module-folder'])"{% endif %}>
{% if local_picker %}
<button type="button" class="alt" onclick="pick(this,'path-module','file')">Browse file…</button>
<button type="button" class="alt" onclick="pick(this,'path-module','folder')">Browse folder…</button>
{% else %}
<input type="file" id="module-file" name="evidence_files" multiple hidden onchange="onFilePicked(this,'path-module','module-folder')">
<input type="file" id="module-folder" name="evidence_folder" webkitdirectory multiple hidden onchange="onFilePicked(this,'path-module','module-file')">
<button type="button" class="alt" onclick="document.getElementById('module-file').click()">Browse file…</button>
<button type="button" class="alt" onclick="document.getElementById('module-folder').click()">Browse folder…</button>
{% endif %}</div>
<button>Run</button></form></div>
<div class="card"><h2>Upload evidence</h2>
<form method="post" enctype="multipart/form-data" action="{{ url_for('upload', cid=d.case_id) }}">
<label>Files are copied into the case's evidence folder and hashed on arrival</label>
<input type="file" name="files" multiple required>
<label><input type="checkbox" name="scan" value="1" style="width:auto" checked> run full scan after upload</label><br>
<button class="alt">Upload</button></form></div></div>

<div class="card"><h2>Executive summary</h2><ul>{% for s in summary %}<li>{{ s }}</li>{% endfor %}</ul>
{% for m in d.findings %}<a class="pill" href="#{{ m }}">{{ titles.get(m, m) }}</a>{% endfor %}
<a class="pill" href="{{ url_for('audit', cid=d.case_id) }}">Audit log</a></div>

{% for m, html in sections %}<div class="card" id="{{ m }}"><h2>{{ titles.get(m, m) }}</h2>{{ html }}</div>{% endfor %}

<div class="card danger"><h2>Delete this case</h2>
<p>This permanently deletes the case folder: evidence copies, findings, reports and the audit log. A record of the deletion is kept in <code>deletions.log</code> in the cases folder. It cannot be undone.</p>
<form method="post" action="{{ url_for('send_code', cid=d.case_id) }}" style="margin-bottom:14px"><input type="hidden" name="purpose" value="delete"><button class="alt">Email me a code</button></form>
<form method="post" action="{{ url_for('delete_case', cid=d.case_id) }}" class="narrow"
      onsubmit="return confirm('Permanently delete case {{ d.case_id }}? This cannot be undone.')">
<label>Case password</label><input type="password" name="password" required autocomplete="current-password">
<label>Type the case ID <b>{{ d.case_id }}</b> to confirm</label><input name="confirm_id" required autocomplete="off">
<label>Code from your email (6 digits)</label><input name="code" required inputmode="numeric" pattern="[0-9]{6}" autocomplete="one-time-code">
<button class="danger">Delete case permanently</button></form></div>
<script>
async function pick(btn, inputId, kind) {
  btn.disabled = true;
  try {
    const r = await fetch("{{ url_for('pick', cid=d.case_id) }}?kind=" + kind, {method: "POST"});
    const j = await r.json();
    if (j.path) document.getElementById(inputId).value = j.path;
    else if (j.error) alert(j.error);
  } catch (e) {
    alert("Could not open the file window: " + e);
  } finally {
    btn.disabled = false;
  }
}
function onFilePicked(input, textId, clearId) {
  if (clearId) {
    const other = document.getElementById(clearId);
    if (other) other.value = "";
  }
  const files = input.files;
  if (!files || !files.length) return;
  const rel = files[0].webkitRelativePath || "";
  let label;
  if (rel.includes("/")) {
    label = rel.split("/")[0] + " (" + files.length + " file" + (files.length === 1 ? "" : "s") + ")";
  } else if (files.length === 1) {
    label = files[0].name;
  } else {
    label = files.length + " files selected";
  }
  document.getElementById(textId).value = label;
}
function clearPicked(ids) {
  for (const id of ids) {
    const el = document.getElementById(id);
    if (el) el.value = "";
  }
}
</script>"""

AUDIT = """<h1>Chain of custody – {{ cid }}</h1>
<div class="card"><p class="{{ 'ok' if ok else 'fail' }}">{{ '✔' if ok else '✘ TAMPERING DETECTED:' }} {{ msg }}</p>
<div class="scroll"><table><tr><th>Time (UTC)</th><th>Examiner</th><th>Action</th><th>Details</th><th>Entry hash</th></tr>
{% for e in entries %}<tr><td>{{ e.timestamp }}</td><td>{{ e.examiner }}</td><td>{{ e.action }}</td>
<td>{{ e.details }}</td><td><code>{{ e.entry_hash[:20] }}…</code></td></tr>{% endfor %}</table></div>
<p><a class="btn" href="{{ url_for('case_view', cid=cid) }}">Back to case</a></p></div>"""


class NeedsUnlock(Exception):
    def __init__(self, cid: str):
        super().__init__(cid)
        self.cid = cid


@app.errorhandler(NeedsUnlock)
def _needs_unlock(e: NeedsUnlock):
    flash("This case is password protected. Enter its password to continue.", "error")
    return redirect(url_for("unlock_form", cid=e.cid))


def page(body_tpl: str, title: str = "", **ctx):
    body = render_template_string(body_tpl, **ctx)
    return render_template_string(BASE, body=Markup(body), title=title, version=__version__)


def case_dir(cid: str) -> str:
    if not CASE_ID_RE.match(cid):
        abort(400, "invalid case id")
    return os.path.join(app.config["CASES_ROOT"], cid)


def _current_user() -> str:
    return session.get("user", "")


def _current_sub() -> str:
    return session.get("sub", "")


def _owned_case_dir(cid: str) -> str:
    """Return the case folder only if the signed-in Google account owns it.

    Anything else answers 404, so other accounts cannot tell the case exists.
    """
    d = case_dir(cid)
    if not os.path.exists(os.path.join(d, CASE_FILE)):
        abort(404, "case not found")
    owner = Case.owner_of(d)
    if not owner or owner != _current_sub():
        abort(404, "case not found")
    return d


@app.before_request
def _require_sign_in():
    if request.endpoint is None or request.endpoint in PUBLIC_ENDPOINTS:
        return None
    if not session.get("sub"):
        return redirect(url_for("sign_in"))
    return None


@app.get("/sign-in")
def sign_in():
    if session.get("sub"):
        return redirect(url_for("index"))
    return page(SIGNIN, "Sign in", configured=bool(app.config["GOOGLE_CLIENT_ID"]))


@app.get("/auth/google")
def google_login():
    if not app.config["GOOGLE_CLIENT_ID"]:
        abort(503, "Google sign-in is not configured")
    return oauth.google.authorize_redirect(url_for("auth_callback", _external=True))


@app.get("/auth/callback")
def auth_callback():
    if not app.config["GOOGLE_CLIENT_ID"]:
        abort(503, "Google sign-in is not configured")
    try:
        token = oauth.google.authorize_access_token()
        info = token.get("userinfo") or oauth.google.userinfo(token=token)
    except Exception:
        print("Google sign-in error:\n" + traceback.format_exc(), flush=True)  # shown in the PowerShell window
        flash("Google sign-in failed or was cancelled. Please try again.", "error")
        return redirect(url_for("sign_in"))
    email = (info.get("email") or "").strip().lower()
    sub = str(info.get("sub") or "")
    if not sub or not email or not info.get("email_verified"):
        flash("Your Google account needs a verified email address to use TraceLedger.", "error")
        return redirect(url_for("sign_in"))
    session.clear()  # drop any earlier session, including unlocked cases
    session["sub"] = sub      # stable Google account ID, used for ownership
    session["user"] = email   # shown in the header
    return redirect(url_for("index"))


@app.post("/sign-out")
def sign_out():
    session.clear()
    return redirect(url_for("sign_in"))


def _unlocked() -> list[str]:
    return session.get("unlocked", [])


def _mark_unlocked(cid: str) -> None:
    session["unlocked"] = sorted(set(_unlocked()) | {cid})


def _mark_locked(cid: str) -> None:
    session["unlocked"] = [c for c in _unlocked() if c != cid]


def load_case(cid: str) -> Case:
    """Return the case if this browser has unlocked it; otherwise ask for its password."""
    d = _owned_case_dir(cid)
    if Case.summary(d)["locked"] and cid not in _unlocked():
        raise NeedsUnlock(cid)
    return Case.open_authorised(d)


@app.route("/")
def index():
    root = app.config["CASES_ROOT"]
    cases = []
    if os.path.isdir(root):
        for name in sorted(os.listdir(root)):
            d = os.path.join(root, name)
            if not os.path.isfile(os.path.join(d, CASE_FILE)):
                continue
            try:
                owner = Case.owner_of(d)
                summary = Case.summary(d)
            except (OSError, ValueError, KeyError):
                continue
            if not owner or owner != _current_sub():
                continue  # other accounts' cases are not listed at all
            if summary["locked"] and summary["case_id"] not in _unlocked():
                # Locked cases show only their ID, never investigator or contents
                cases.append({"case_id": summary["case_id"], "locked": True, "investigator": None,
                              "created": None, "evidence_count": None})
            else:
                data = Case.open_authorised(d).data
                cases.append({"case_id": data["case_id"], "locked": False, "investigator": data["investigator"],
                              "created": data["created"], "evidence_count": len(data["evidence"])})
    return page(INDEX, "Cases", cases=cases, min_pw=MIN_PASSWORD_LENGTH)


@app.post("/case/new")
def case_new():
    cid = request.form["case_id"].strip()
    pw, pw2 = request.form.get("password", ""), request.form.get("password2", "")
    if not CASE_ID_RE.match(cid):
        flash("Case ID may contain only letters, digits, '-', '_' and '.'", "error")
        return redirect(url_for("index"))
    if pw != pw2:
        flash("The two passwords do not match. The case was not created.", "error")
        return redirect(url_for("index"))
    try:
        Case.create(case_dir(cid), cid, request.form["investigator"].strip(),
                    request.form.get("description", ""), request.form.get("org", ""), pw,
                    owner=_current_sub())
    except FileExistsError:
        flash(f"Case {cid} already exists", "error")
        return redirect(url_for("index"))
    except ValueError as e:
        flash(str(e), "error")
        return redirect(url_for("index"))
    _mark_unlocked(cid)  # the creator has just entered the password, so the case is open here
    flash(f"Case {cid} created and password protected")
    return redirect(url_for("case_view", cid=cid))


@app.route("/case/<cid>/unlock", methods=["GET", "POST"])
def unlock_form(cid):
    d = _owned_case_dir(cid)
    if not Case.summary(d)["locked"] or cid in _unlocked():
        return redirect(url_for("case_view", cid=cid))
    if request.method == "POST":
        try:
            Case.open(d, request.form.get("password", ""))
        except AccessDenied:
            time.sleep(FAILED_LOGIN_DELAY)
            flash("Wrong password.", "error")
            return redirect(url_for("unlock_form", cid=cid))
        _mark_unlocked(cid)
        return redirect(url_for("case_view", cid=cid))
    return page(UNLOCK, "Unlock", cid=cid)


def _back_url(cid: str, purpose: str) -> str:
    return url_for("recover", cid=cid) if purpose == "recover" else url_for("case_view", cid=cid)


def _check_mail_code(cid: str, purpose: str, typed: str) -> tuple[bool, str]:
    record = session.get("mail_code")
    ok, message = mailcode.verify(record, purpose, cid, typed, time.time())
    if record is not None:
        session["mail_code"] = record  # keeps the attempt count
    if ok:
        session.pop("mail_code", None)
    return ok, message


@app.post("/case/<cid>/send-code")
def send_code(cid):
    _owned_case_dir(cid)
    purpose = "recover" if request.form.get("purpose") == "recover" else "delete"
    now = time.time()
    last = session.get("mail_code") or {}
    if last.get("cid") == cid and now - last.get("sent_at", 0) < mailcode.RESEND_SECONDS:
        flash("Wait a minute before asking for another code.", "error")
        return redirect(_back_url(cid, purpose))
    code, record = mailcode.new_record(purpose, cid, now)
    try:
        mailcode.send_code(_current_user(), code, purpose, cid)
    except mailcode.MailError as e:
        flash(str(e), "error")
        return redirect(_back_url(cid, purpose))
    session["mail_code"] = record
    flash(f"We emailed a 6-digit code to {_current_user()}. It works for 5 minutes. It may take a minute to arrive. Check your inbox and your spam or junk folder.")
    return redirect(_back_url(cid, purpose))


@app.route("/case/<cid>/recover", methods=["GET", "POST"])
def recover(cid):
    d = _owned_case_dir(cid)
    if request.method == "POST":
        pw, pw2 = request.form.get("password", ""), request.form.get("password2", "")
        if pw != pw2:
            flash("The two passwords do not match.", "error")
            return redirect(url_for("recover", cid=cid))
        if len(pw) < MIN_PASSWORD_LENGTH:
            flash(f"The new password must be at least {MIN_PASSWORD_LENGTH} characters.", "error")
            return redirect(url_for("recover", cid=cid))
        ok, message = _check_mail_code(cid, "recover", request.form.get("code", ""))
        if not ok:
            time.sleep(FAILED_LOGIN_DELAY)
            flash(message, "error")
            return redirect(url_for("recover", cid=cid))
        Case.open_authorised(d).set_password(pw)
        _mark_unlocked(cid)
        flash(f"Case {cid} has a new password.")
        return redirect(url_for("case_view", cid=cid))
    return page(RECOVER, "Recover", cid=cid, min_pw=MIN_PASSWORD_LENGTH)


@app.post("/case/<cid>/lock")
def lock_case(cid):
    _owned_case_dir(cid)
    _mark_locked(cid)
    flash(f"Case {cid} locked")
    return redirect(url_for("index"))


@app.post("/case/<cid>/delete")
def delete_case(cid):
    d = _owned_case_dir(cid)
    # Deleting always needs the password, even in an unlocked browser session
    try:
        case = Case.open(d, request.form.get("password", ""))
    except AccessDenied:
        time.sleep(FAILED_LOGIN_DELAY)
        flash("Wrong password. The case was not deleted.", "error")
        return redirect(url_for("case_view", cid=cid))
    if request.form.get("confirm_id", "").strip() != cid:
        flash("The typed case ID did not match. The case was not deleted.", "error")
        return redirect(url_for("case_view", cid=cid))
    ok, message = _check_mail_code(cid, "delete", request.form.get("code", ""))
    if not ok:
        time.sleep(FAILED_LOGIN_DELAY)
        flash(f"{message} The case was not deleted.", "error")
        return redirect(url_for("case_view", cid=cid))
    case.delete()
    _mark_locked(cid)
    flash(f"Case {cid} and its audit log were permanently deleted.")
    return redirect(url_for("index"))


@app.route("/case/<cid>")
def case_view(cid):
    case = load_case(cid)
    ok, msg = case.verify_audit()
    f = case.data["findings"]
    order = [m for m in MODULE_TITLES if m in f] + [m for m in f if m not in MODULE_TITLES]
    sections = []
    for m in order:
        try:
            sections.append((m, Markup(_section_html(m, f[m]["results"]))))
        except Exception as e:  # never let one bad section break the page
            sections.append((m, Markup(f"<p class='fail'>Could not render: {e}</p>")))
    return page(CASE, cid, d=case.data, audit_ok=ok, audit_msg=msg,
                summary=_summary(f), sections=sections, titles=MODULE_TITLES,
                local_picker=_local_picker_available())


def _resolve_case_path(case: Case, path: str) -> str:
    if path and not os.path.exists(path) and not os.path.isabs(path):
        candidate = os.path.abspath(os.path.join(case.dir, path))
        if os.path.commonpath([case.dir, candidate]) == case.dir and os.path.exists(candidate):
            return candidate
    return path


def _execute(case: Case, module: str, path: str, form, hashset_override: str | None = None) -> str:
    path = _resolve_case_path(case, path)
    if not os.path.exists(path):
        raise FileNotFoundError(f"path not found: {path}")
    year = int(form["year"]) if form.get("year") else None
    hashset = hashset_override or (form.get("hashset") or None)
    if hashset:
        hashset = _resolve_case_path(case, hashset)
    out = io.StringIO()
    with redirect_stdout(out):
        if module == "scan":
            s = pipeline.full_scan(case, path, hashset, year)
            print("Scan complete: " + ", ".join(f"{k.replace('_', ' ')}={v}" for k, v in s.items()))
        elif module == "hash":
            print(f"{len(pipeline.run_hashing(case, path, hashset))} file(s) hashed and registered")
        elif module == "signatures":
            r = pipeline.run_signatures(case, path)
            print(f"{len(r)} files checked, {sum(1 for x in r if x.get('status') != 'ok')} suspicious")
        elif module == "metadata":
            print(f"metadata extracted from {len(pipeline.run_metadata(case, path))} file(s)")
        elif module == "stego":
            print(f"{len(pipeline.run_stego(case, path))} hidden-data finding(s)")
        elif module == "carve":
            print(f"{len(pipeline.run_carving(case, path))} file(s) carved")
        elif module == "browser":
            r = pipeline.run_browser(case, path)
            print(f"{r['browser']}: {len(r['history'])} visits, {len(r['downloads'])} downloads")
        elif module == "logs":
            r = pipeline.run_logs(case, path, year)
            print(f"{r['summary']['total_events']} events, {len(r['summary']['alerts'])} alert(s)")
        elif module == "timeline":
            print(f"{len(pipeline.run_timeline(case, path))} timeline events")
        else:
            raise ValueError("unknown module")
    return out.getvalue().strip()


PICKER = """
import sys, tkinter as tk
from tkinter import filedialog
root = tk.Tk()
root.withdraw()
root.attributes("-topmost", True)
if sys.argv[1] == "folder":
    path = filedialog.askdirectory(parent=root, title="Choose a folder")
else:
    path = filedialog.askopenfilename(parent=root, title="Choose a file")
print(path or "")
"""


def _local_picker_available() -> bool:
    """Return True when the server can open a local tkinter file dialog."""
    if os.environ.get("VERCEL"):
        return False
    return importlib.util.find_spec("_tkinter") is not None


def _pick_path(kind: str) -> str:
    """Open a native file or folder window on this computer and return the chosen path.

    Runs in its own process so the window never interferes with the web server.
    Returns "" if the user cancels.
    """
    if not _local_picker_available():
        raise RuntimeError(
            "Browse is only available when running TraceLedger locally on your computer. "
            "On a hosted server, use 'Upload evidence' instead."
        )
    result = subprocess.run([sys.executable, "-c", PICKER, kind],
                            capture_output=True, text=True, timeout=300)
    if result.returncode != 0:
        err = result.stderr.strip()
        if "_tkinter" in err or "no display" in err.lower():
            raise RuntimeError(
                "Browse is only available when running TraceLedger locally with a desktop GUI. "
                "Use 'Upload evidence' instead."
            )
        raise RuntimeError("could not open the file window: " + err[-300:])
    return result.stdout.strip()


@app.post("/case/<cid>/pick")
def pick(cid):
    _owned_case_dir(cid)  # the case must exist before the picker can be used for it
    kind = "folder" if request.args.get("kind") == "folder" else "file"
    try:
        return {"path": _pick_path(kind)}
    except Exception as e:
        return {"error": str(e)}, 500


def _save_uploaded_files(case: Case, files, dest_root: str, log_upload: bool = True) -> list[str]:
    """Save uploaded FileStorage items safely inside ``dest_root`` and return saved paths."""
    root = os.path.abspath(dest_root)
    os.makedirs(root, exist_ok=True)
    saved = []
    for f in files:
        raw = (f.filename or "").replace("\\", "/")
        parts = [secure_filename(seg) for seg in raw.split("/") if seg not in ("", ".", "..")]
        parts = [p for p in parts if p]
        if not parts:
            continue
        target = os.path.abspath(os.path.join(root, *parts))
        if os.path.commonpath([root, target]) != root:
            continue
        os.makedirs(os.path.dirname(target), exist_ok=True)
        base, ext = os.path.splitext(target)
        i = 1
        while os.path.exists(target):
            target = f"{base}_{i}{ext}"
            i += 1
        f.save(target)
        saved.append(target)
        if log_upload:
            case.log("evidence_uploaded", {"file": target, "original_name": f.filename})
    return saved


@app.post("/case/<cid>/run")
def run(cid):
    case = load_case(cid)
    try:
        picked_files = [f for f in request.files.getlist("evidence_files") if f and f.filename]
        picked_folder = [f for f in request.files.getlist("evidence_folder") if f and f.filename]
        if picked_folder or len(picked_files) > 1:
            batch_dir = os.path.join(case.dir, "evidence", f"upload_{int(time.time() * 1000)}")
            saved = _save_uploaded_files(case, picked_folder or picked_files, batch_dir)
            if not saved:
                raise ValueError("no valid files were uploaded")
            path = batch_dir
        elif len(picked_files) == 1:
            saved = _save_uploaded_files(case, picked_files, os.path.join(case.dir, "evidence"))
            if not saved:
                raise ValueError("no valid file was uploaded")
            path = saved[0]
        else:
            path = request.form.get("path", "").strip()

        hashset_upload = request.files.get("hashset_file")
        hashset_override = None
        if hashset_upload and hashset_upload.filename:
            hs_saved = _save_uploaded_files(
                case, [hashset_upload], os.path.join(case.dir, "hashsets"), log_upload=False
            )
            if hs_saved:
                hashset_override = hs_saved[0]

        flash(_execute(case, request.form["module"], path, request.form, hashset_override=hashset_override))
    except Exception as e:
        app.logger.debug(traceback.format_exc())
        flash(f"Error: {e}", "error")
    return redirect(url_for("case_view", cid=cid))


@app.post("/case/<cid>/upload")
def upload(cid):
    case = load_case(cid)
    dest = os.path.join(case.dir, "evidence")
    saved = _save_uploaded_files(case, request.files.getlist("files"), dest)
    if not saved:
        flash("No files uploaded", "error")
    elif request.form.get("scan"):
        try:
            flash(f"{len(saved)} file(s) uploaded.\n" + _execute(case, "scan", dest, {}))
        except Exception as e:
            flash(f"Uploaded, but scan failed: {e}", "error")
    else:
        pipeline.run_hashing(case, dest)
        flash(f"{len(saved)} file(s) uploaded and hashed")
    return redirect(url_for("case_view", cid=cid))


@app.route("/case/<cid>/report/<fmt>")
def make_report(cid, fmt):
    case = load_case(cid)
    if fmt == "html":
        path = report.build_html(case)
        return send_file(path, mimetype="text/html")
    if fmt == "pdf":
        try:
            path = report.build_pdf(case)
        except RuntimeError as e:
            flash(str(e), "error")
            return redirect(url_for("case_view", cid=cid))
        return send_file(path, as_attachment=True, download_name=os.path.basename(path))
    abort(404)


@app.route("/case/<cid>/audit")
def audit(cid):
    case = load_case(cid)
    ok, msg = case.verify_audit()
    return page(AUDIT, "Audit", cid=cid, ok=ok, msg=msg, entries=case.audit_entries())


def main():
    ap = argparse.ArgumentParser(description="TraceLedger web dashboard")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=5000)
    ap.add_argument("--cases", default="cases", help="folder holding case directories")
    a = ap.parse_args()
    app.config["CASES_ROOT"] = os.path.abspath(a.cases)
    os.makedirs(app.config["CASES_ROOT"], exist_ok=True)
    print(f"TraceLedger dashboard on http://{a.host}:{a.port}  (cases in {app.config['CASES_ROOT']})")
    app.run(host=a.host, port=a.port, debug=False)


if __name__ == "__main__":
    main()
