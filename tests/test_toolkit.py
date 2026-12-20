"""Automated tests for TraceLedger. Run with:  python -m pytest -q"""

import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "samples"))

import make_samples  # noqa: E402
from forensics import (browser, carving, hashing, logs, metadata, pipeline,  # noqa: E402
                       report, signatures, stego, timeline)
from forensics.case import Case  # noqa: E402


@pytest.fixture(scope="session")
def evidence(tmp_path_factory):
    base = tmp_path_factory.mktemp("samples")
    out = base / "evidence"
    info = make_samples.main(str(out))
    return {"dir": str(out), "hashset": str(base / "known_bad.txt"), **info}


def ev(evidence, name):
    return os.path.join(evidence["dir"], name)


# ------------------------------------------------------------------ hashing
def test_known_hash_values(tmp_path):
    f = tmp_path / "abc.txt"
    f.write_bytes(b"abc")
    h = hashing.hash_file(str(f))
    assert h["md5"] == "900150983cd24fb0d6963f7d28e17f72"
    assert h["sha256"] == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def test_verify_detects_tampering(tmp_path):
    f = tmp_path / "e.bin"
    f.write_bytes(b"evidence")
    good = hashing.hash_file(str(f))["sha256"]
    assert hashing.verify_file(str(f), good)["match"]
    f.write_bytes(b"evidencE")
    assert not hashing.verify_file(str(f), good)["match"]


def test_hashset_match(evidence):
    recs = hashing.hash_path(evidence["dir"])
    hits = hashing.match_hashset(recs, hashing.load_hashset(evidence["hashset"]))
    assert [os.path.basename(h["path"]) for h in hits] == ["holiday_photo.jpg"]


# ------------------------------------------------------------------ signatures
def test_signature_mismatches(evidence):
    res = {os.path.basename(r["path"]): r for r in signatures.scan(evidence["dir"])}
    assert res["holiday_photo.jpg"]["status"] == "MISMATCH-HIGH"
    assert res["notes.txt"]["status"] == "MISMATCH"
    assert res["Q3_vendor_payments.docx"]["status"] == "ok"   # docx is a ZIP: legitimate
    assert res["IMG_2041.jpg"]["status"] == "ok"
    assert res["meeting_minutes.txt"]["status"] == "ok"


def test_missing_signature(tmp_path):
    f = tmp_path / "fake.png"
    f.write_bytes(b"this is not a png")
    assert signatures.analyse_file(str(f))["status"] == "NO-SIGNATURE"


# ------------------------------------------------------------------ metadata
def test_exif_gps(evidence):
    m = metadata.extract(ev(evidence, "IMG_2041.jpg"))
    assert m["exif"]["Make"] == "Apple"
    assert m["exif"]["GPS"]["latitude"] == pytest.approx(12.9716, abs=1e-3)
    assert m["exif"]["GPS"]["longitude"] == pytest.approx(77.5946, abs=1e-3)


def test_office_and_pdf_metadata(evidence):
    d = metadata.extract(ev(evidence, "Q3_vendor_payments.docx"))["office"]
    assert d["LastModifiedBy"] == "R. Mehta" and d["Company"] == "Acme Finance Pvt Ltd"
    p = metadata.extract(ev(evidence, "contract_draft.pdf"))["pdf"]
    assert p["Author"] == "R. Mehta"


# ------------------------------------------------------------------ carving
def test_carving_recovers_all_deleted_files(evidence, tmp_path):
    res = carving.carve(ev(evidence, "usb_drive.img"), str(tmp_path))
    assert sorted(r["type"] for r in res) == ["JPEG", "PDF", "PNG", "ZIP"]
    assert all(r["valid"] for r in res)


# ------------------------------------------------------------------ stego
def test_appended_zip_detected(evidence):
    r = stego.trailing_data(ev(evidence, "cat.jpg"))
    assert r and r["hidden_bytes"] > 100
    assert r["embedded_signatures"][0]["type"].startswith("ZIP")


def test_lsb_detection_and_no_false_positive(evidence):
    assert stego.lsb_chi_square(ev(evidence, "wallpaper.png"))["score"] > 0.95
    assert stego.lsb_chi_square(ev(evidence, "team_outing.png"))["score"] < 0.5
    assert stego.trailing_data(ev(evidence, "IMG_2041.jpg")) is None


# ------------------------------------------------------------------ browser
def test_browser_history(evidence):
    r = browser.analyse(ev(evidence, "History"))
    assert r["browser"] == "chromium"
    assert len(r["history"]) == 13 and len(r["downloads"]) == 2
    terms = [s["term"] for s in r["searches"]]
    assert "how to hide files inside images" in terms
    assert r["history"][0]["timestamp"] == "2026-11-14T19:00:00+00:00"


def test_browser_db_opened_read_only(evidence):
    path = ev(evidence, "History")
    before = hashing.hash_file(path)["sha256"]
    browser.analyse(path)
    assert hashing.hash_file(path)["sha256"] == before


# ------------------------------------------------------------------ logs
def test_auth_log_alerts(evidence):
    events = logs.parse(ev(evidence, "auth.log"), year=2026)
    s = logs.analyse(events)
    types = {a["type"] for a in s["alerts"]}
    assert {"brute_force", "possible_compromise", "user_added"} <= types
    assert s["failed_by_ip"]["203.0.113.45"] == 12
    # 192.0.2.77 had only 3 failures: below threshold, not brute force
    assert not any(a["type"] == "brute_force" and a["ip"] == "192.0.2.77" for a in s["alerts"])


# ------------------------------------------------------------------ timeline
def test_timeline_sorted_and_filtered(evidence):
    evs = timeline.build(evidence["dir"], start="2026-11-14T20:00:00", end="2026-11-14T23:59:59")
    assert evs and all("2026-11-14T2" in e["timestamp"] for e in evs)
    stamps = [e["timestamp"] for e in evs]
    assert stamps == sorted(stamps)


# ------------------------------------------------------------------ case + audit
def test_audit_chain_detects_tampering(tmp_path):
    case = Case.create(str(tmp_path / "c"), "T1", "Tester", password=PW)
    case.log("step", {"n": 1})
    case.log("step", {"n": 2})
    assert case.verify_audit()[0]
    lines = open(case.audit_path).read().splitlines()
    entry = json.loads(lines[1])
    entry["details"]["n"] = 99
    lines[1] = json.dumps(entry, sort_keys=True)
    open(case.audit_path, "w").write("\n".join(lines) + "\n")
    ok, msg = case.verify_audit()
    assert not ok and "modified" in msg


def test_audit_chain_detects_deletion(tmp_path):
    case = Case.create(str(tmp_path / "c"), "T2", "Tester", password=PW)
    for i in range(3):
        case.log("step", {"n": i})
    lines = open(case.audit_path).read().splitlines()
    del lines[2]
    open(case.audit_path, "w").write("\n".join(lines) + "\n")
    assert not case.verify_audit()[0]


def test_full_scan_and_reports(evidence, tmp_path):
    case = Case.create(str(tmp_path / "case"), "C001", "A. Kumar", "Operation Ghost Ledger", password=PW)
    s = pipeline.full_scan(case, evidence["dir"], evidence["hashset"], year=2026, progress=lambda *_: None)
    assert s["files"] == 12 and s["signature_issues"] == 2 and s["carved"] == 4
    assert s["gps_photos"] == 1 and s["browser_dbs"] == 1 and s["log_alerts"] >= 3
    html = report.build_html(case)
    text = open(html, encoding="utf-8").read()
    assert "holiday_photo.jpg" in text and "chain intact" in text
    pdf = report.build_pdf(case)
    assert open(pdf, "rb").read(5) == b"%PDF-"
    assert case.verify_audit()[0]


PW = "correct horse battery"


# ------------------------------------------------------------------ passwords
def test_wrong_or_missing_password_is_refused(tmp_path):
    from forensics.case import AccessDenied
    d = str(tmp_path / "locked")
    Case.create(d, "P1", "Tester", password=PW)
    assert Case.open(d, PW).data["case_id"] == "P1"
    with pytest.raises(AccessDenied):
        Case.open(d, "wrong password")
    with pytest.raises(AccessDenied):
        Case.open(d)


def test_password_is_not_stored_in_plaintext(tmp_path):
    d = str(tmp_path / "hashed")
    Case.create(d, "P2", "Tester", password=PW)
    raw = open(os.path.join(d, "case.json"), encoding="utf-8").read()
    assert PW not in raw
    assert "salt" in raw and "pbkdf2-sha256" in raw


def test_short_password_rejected(tmp_path):
    with pytest.raises(ValueError):
        Case.create(str(tmp_path / "short"), "P3", "Tester", password="abc")


def test_summary_reveals_no_details(tmp_path):
    d = str(tmp_path / "s")
    Case.create(d, "P4", "Secret Investigator", password=PW)
    s = Case.summary(d)
    assert s == {"case_id": "P4", "locked": True}


def test_delete_requires_password_and_is_logged(tmp_path):
    from forensics.case import AccessDenied
    root = tmp_path / "cases"
    d = str(root / "D1")
    case = Case.create(d, "D1", "Tester", password=PW)
    with pytest.raises(AccessDenied):
        Case.open(d, "nope")
    assert os.path.isdir(d)
    Case.open(d, PW).delete()
    assert not os.path.exists(d)
    record = json.loads(open(root / "deletions.log").read().splitlines()[-1])
    assert record["case_id"] == "D1" and "timestamp" in record


OWNER_SUB = "100000000000000000001"
OTHER_SUB = "100000000000000000002"


def _sign_in(client, sub, email):
    """Simulate a completed Google sign-in for this browser session."""
    with client.session_transaction() as s:
        s["sub"] = sub
        s["user"] = email


def _capture_mail(monkeypatch):
    """Replace real email sending: the captured codes are the ones the examiner would receive."""
    from forensics import mailcode
    sent = []
    monkeypatch.setattr(mailcode, "send_code", lambda to, code, purpose, cid: sent.append(code))
    return sent


def test_web_google_account_isolation_and_delete(evidence, tmp_path, monkeypatch):
    import web
    web.app.config.update(TESTING=True, CASES_ROOT=str(tmp_path / "cases"))
    monkeypatch.setattr(web.time, "sleep", lambda *_: None)
    sent = _capture_mail(monkeypatch)

    anon = web.app.test_client()
    r = anon.get("/")
    assert r.status_code == 302 and "/sign-in" in r.location
    assert anon.post("/case/new", data={"case_id": "W1"}).status_code == 302
    assert not (tmp_path / "cases" / "W1").exists()

    owner = web.app.test_client()
    _sign_in(owner, OWNER_SUB, "examiner.one@example.com")
    r = owner.post("/case/new", data={"case_id": "W1", "investigator": "Tester",
                                      "password": PW, "password2": PW})
    assert r.status_code == 302
    assert Case.owner_of(str(tmp_path / "cases" / "W1")) == OWNER_SUB
    r = owner.post("/case/W1/run", data={"module": "signatures", "path": evidence["dir"]}, follow_redirects=True)
    assert b"2 suspicious" in r.data

    other = web.app.test_client()
    _sign_in(other, OTHER_SUB, "someone.else@example.com")
    listing = other.get("/").data
    assert b"W1" not in listing and b"Tester" not in listing
    assert other.get("/case/W1").status_code == 404
    assert other.get("/case/W1/report/html").status_code == 404
    assert other.post("/case/W1/unlock", data={"password": PW}).status_code == 404
    assert other.post("/case/W1/run", data={"module": "signatures", "path": evidence["dir"]}).status_code == 404
    assert other.post("/case/W1/send-code", data={"purpose": "delete"}).status_code == 404
    assert other.post("/case/W1/delete", data={"password": PW, "confirm_id": "W1"}).status_code == 404
    assert (tmp_path / "cases" / "W1").exists()

    fresh = web.app.test_client()
    _sign_in(fresh, OWNER_SUB, "examiner.one@example.com")
    r = fresh.get("/case/W1", follow_redirects=True)
    assert b"password protected" in r.data and b"2 suspicious" not in r.data
    r = fresh.post("/case/W1/unlock", data={"password": "wrong wrong wrong"}, follow_redirects=True)
    assert b"Wrong password" in r.data
    r = fresh.post("/case/W1/unlock", data={"password": PW}, follow_redirects=True)
    assert b"Executive summary" in r.data and b"signature/extension mismatch" in r.data

    # Deleting: password, typed case ID, then the emailed code
    owner.post("/case/W1/send-code", data={"purpose": "delete"})
    assert sent, "a code should have been emailed"
    assert owner.post("/case/W1/delete", data={"password": "nope", "confirm_id": "W1", "code": sent[-1]},
                      follow_redirects=True).status_code == 200
    assert os.path.isdir(tmp_path / "cases" / "W1")
    owner.post("/case/W1/delete", data={"password": PW, "confirm_id": "w1 typo", "code": sent[-1]})
    assert os.path.isdir(tmp_path / "cases" / "W1")
    owner.post("/case/W1/delete", data={"password": PW, "confirm_id": "W1", "code": "000000"})
    assert os.path.isdir(tmp_path / "cases" / "W1")  # wrong code refused
    owner.post("/case/W1/delete", data={"password": PW, "confirm_id": "W1", "code": sent[-1]})
    assert not os.path.exists(tmp_path / "cases" / "W1")
    assert b'href="/case/W1"' not in owner.get("/").data
    assert b"W1" in (tmp_path / "cases" / "deletions.log").read_bytes()


def test_sign_in_page_when_not_configured(tmp_path):
    import web
    web.app.config.update(TESTING=True, CASES_ROOT=str(tmp_path / "cases"), GOOGLE_CLIENT_ID="")
    r = web.app.test_client().get("/sign-in")
    assert b"not configured" in r.data and b"Sign in with Google" not in r.data
    assert web.app.test_client().get("/auth/google").status_code == 503


def test_browse_route_only_for_owner(tmp_path, monkeypatch):
    import web
    web.app.config.update(TESTING=True, CASES_ROOT=str(tmp_path / "cases"))
    Case.create(str(tmp_path / "cases" / "B1"), "B1", "Tester", password=PW, owner=OWNER_SUB)
    monkeypatch.setattr(web, "_pick_path", lambda kind: f"C:/Evidence/{kind}")
    assert web.app.test_client().post("/case/B1/pick?kind=folder").status_code == 302
    other = web.app.test_client()
    _sign_in(other, OTHER_SUB, "someone.else@example.com")
    assert other.post("/case/B1/pick?kind=folder").status_code == 404
    owner = web.app.test_client()
    _sign_in(owner, OWNER_SUB, "examiner.one@example.com")
    assert owner.post("/case/B1/pick?kind=folder").get_json() == {"path": "C:/Evidence/folder"}


def test_email_code_expires_locks_and_works_once():
    from forensics import mailcode
    now = 1_800_000_000.0
    code, rec = mailcode.new_record("delete", "C1", now)
    wrong = f"{(int(code) + 1) % 1_000_000:06d}"
    assert not mailcode.verify(rec, "recover", "C1", code, now)[0]        # wrong purpose
    for _ in range(5):
        assert not mailcode.verify(rec, "delete", "C1", wrong, now)[0]
    ok, msg = mailcode.verify(rec, "delete", "C1", code, now)          # sixth try refused
    assert not ok and "Too many" in msg

    code, rec = mailcode.new_record("delete", "C1", now)
    assert mailcode.verify(rec, "delete", "C1", code, now)[0]
    ok, msg = mailcode.verify(rec, "delete", "C1", code, now + 1)      # same code twice
    assert not ok and "already used" in msg

    code, rec = mailcode.new_record("delete", "C1", now)
    ok, msg = mailcode.verify(rec, "delete", "C1", code, now + 301)    # after five minutes
    assert not ok and "expired" in msg


def test_recovery_resets_case_password_with_emailed_code(tmp_path, monkeypatch):
    import web
    web.app.config.update(TESTING=True, CASES_ROOT=str(tmp_path / "cases"))
    monkeypatch.setattr(web.time, "sleep", lambda *_: None)
    sent = _capture_mail(monkeypatch)
    Case.create(str(tmp_path / "cases" / "R1"), "R1", "Tester", password=PW, owner=OWNER_SUB)
    owner = web.app.test_client()
    _sign_in(owner, OWNER_SUB, "examiner.one@example.com")
    r = owner.post("/case/R1/send-code", data={"purpose": "recover"}, follow_redirects=True)
    assert b"emailed a 6-digit code" in r.data and sent
    new = "a brand new password"
    r = owner.post("/case/R1/recover", data={"code": "000000", "password": new, "password2": new},
                   follow_redirects=True)
    assert b"That code is wrong" in r.data
    r = owner.post("/case/R1/recover", data={"code": sent[-1], "password": new, "password2": "x"},
                   follow_redirects=True)
    assert b"do not match" in r.data
    r = owner.post("/case/R1/recover", data={"code": sent[-1], "password": new, "password2": new},
                   follow_redirects=True)
    assert b"has a new password" in r.data

    fresh = web.app.test_client()
    _sign_in(fresh, OWNER_SUB, "examiner.one@example.com")
    assert b"Wrong password" in fresh.post("/case/R1/unlock", data={"password": PW}, follow_redirects=True).data
    assert b"Executive summary" in fresh.post("/case/R1/unlock", data={"password": new}, follow_redirects=True).data


def test_send_code_needs_mail_settings_and_owner(tmp_path, monkeypatch):
    import web
    monkeypatch.delenv("TRACELEDGER_MAIL_USER", raising=False)
    monkeypatch.delenv("TRACELEDGER_MAIL_APP_PASSWORD", raising=False)
    web.app.config.update(TESTING=True, CASES_ROOT=str(tmp_path / "cases"))
    Case.create(str(tmp_path / "cases" / "M1"), "M1", "Tester", password=PW, owner=OWNER_SUB)
    owner = web.app.test_client()
    _sign_in(owner, OWNER_SUB, "examiner.one@example.com")
    r = owner.post("/case/M1/send-code", data={"purpose": "delete"}, follow_redirects=True)
    assert b"not set up" in r.data
    other = web.app.test_client()
    _sign_in(other, OTHER_SUB, "someone.else@example.com")
    assert other.post("/case/M1/send-code", data={"purpose": "delete"}).status_code == 404


def test_hosted_browser_picker_and_relative_evidence(tmp_path, monkeypatch):
    import io
    import web
    web.app.config.update(TESTING=True, CASES_ROOT=str(tmp_path / "cases"))
    monkeypatch.setenv("VERCEL", "1")
    c = web.app.test_client()
    _sign_in(c, OWNER_SUB, "examiner.one@example.com")
    c.post("/case/new", data={"case_id": "V1", "investigator": "Tester",
                              "password": PW, "password2": PW})
    page_html = c.get("/case/V1").get_data(as_text=True)
    assert "Browse file…" in page_html
    assert "Browse folder…" in page_html
    assert "webkitdirectory" in page_html

    err = c.post("/case/V1/pick?kind=file").get_json()["error"]
    assert "_tkinter" not in err
    assert "Upload evidence" in err

    r = c.post("/case/V1/run", data={
        "module": "hash",
        "path": "sample.txt",
        "evidence_files": (io.BytesIO(b"abc"), "sample.txt"),
    }, content_type="multipart/form-data", follow_redirects=True)
    assert b"1 file(s) hashed" in r.data

    r = c.post("/case/V1/run", data={
        "module": "scan",
        "path": "folder (2 files)",
        "evidence_folder": [
            (io.BytesIO(b"hello"), "folder/a.txt"),
            (io.BytesIO(b"world"), "folder/sub/b.txt"),
        ],
    }, content_type="multipart/form-data", follow_redirects=True)
    assert b"Scan complete" in r.data

    r = c.post("/case/V1/run", data={"module": "hash", "path": "evidence"}, follow_redirects=True)
    assert b"hashed and registered" in r.data
