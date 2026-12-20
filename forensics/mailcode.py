"""Email codes for password recovery and case deletion.

A 6-digit code is emailed to the signed-in Google account. It works for five
minutes, can be used once, and stops working after five wrong tries. Only a
salted hash of the code is kept, never the code itself.

Sending uses a Gmail account and an app password, set in environment variables:
  TRACELEDGER_MAIL_USER          the Gmail address that sends the codes
  TRACELEDGER_MAIL_APP_PASSWORD  the 16-character Google app password
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import smtplib
import ssl
from email.message import EmailMessage

CODE_SECONDS = 300
MAX_ATTEMPTS = 5
RESEND_SECONDS = 60
HASH_ITERATIONS = 200_000


class MailError(Exception):
    """A problem the examiner needs to see, such as missing email settings."""


def _digest(code: str, salt: bytes) -> str:
    return hashlib.pbkdf2_hmac("sha256", code.encode(), salt, HASH_ITERATIONS).hex()


def new_record(purpose: str, cid: str, now: float) -> tuple[str, dict]:
    """Make a new code. Returns (code to email, record to keep in the session)."""
    code = f"{secrets.randbelow(1_000_000):06d}"
    salt = secrets.token_bytes(16)
    record = {
        "purpose": purpose,
        "cid": cid,
        "salt": salt.hex(),
        "hash": _digest(code, salt),
        "expires": now + CODE_SECONDS,
        "attempts": 0,
        "used": False,
        "sent_at": now,
    }
    return code, record


def verify(record: dict | None, purpose: str, cid: str, typed: str, now: float) -> tuple[bool, str]:
    """Check a typed code, counting the attempt. Returns (ok, message)."""
    if not record or record.get("purpose") != purpose or record.get("cid") != cid:
        return False, "Ask for a new code first."
    if record.get("used"):
        return False, "That code was already used. Ask for a new one."
    if now > record["expires"]:
        return False, "That code has expired. Ask for a new one."
    if record["attempts"] >= MAX_ATTEMPTS:
        return False, "Too many wrong codes. Ask for a new one."
    record["attempts"] += 1
    typed = (typed or "").strip()
    if typed.isdigit() and len(typed) == 6 and hmac.compare_digest(
            _digest(typed, bytes.fromhex(record["salt"])), record["hash"]):
        record["used"] = True
        return True, ""
    left = MAX_ATTEMPTS - record["attempts"]
    if left:
        return False, f"That code is wrong. {left} tries left."
    return False, "That code is wrong. Ask for a new one."


def send_code(to_email: str, code: str, purpose: str, case_id: str) -> None:
    user = os.environ.get("TRACELEDGER_MAIL_USER", "").strip()
    password = os.environ.get("TRACELEDGER_MAIL_APP_PASSWORD", "").replace(" ", "").strip()
    if not user or not password:
        raise MailError("Email codes are not set up. Set TRACELEDGER_MAIL_USER and "
                        "TRACELEDGER_MAIL_APP_PASSWORD, then restart the dashboard.")
    action = "recover the password for" if purpose == "recover" else "permanently delete"
    msg = EmailMessage()
    msg["Subject"] = "Your TraceLedger code"
    msg["From"] = user
    msg["To"] = to_email
    msg.set_content(
        f"Your code to {action} case {case_id} is:\n\n    {code}\n\n"
        "It works for 5 minutes and only once. If you did not ask for this, ignore this email.\n\n"
        "Can't find this email? Check your spam or junk folder.")
    errors = []
    for attempt in (_send_ssl, _send_starttls):
        try:
            attempt(user, password, msg)
            return
        except (smtplib.SMTPException, OSError) as e:
            errors.append(f"{attempt.__name__}: {type(e).__name__}: {e}")
            print("Email attempt failed -> " + errors[-1], flush=True)  # shown in the PowerShell window
    raise MailError("Could not send the email. " + " | ".join(errors))


def _send_ssl(user: str, password: str, msg: EmailMessage) -> None:
    with smtplib.SMTP_SSL("smtp.gmail.com", 465, context=ssl.create_default_context(), timeout=20) as s:
        s.login(user, password)
        s.send_message(msg)


def _send_starttls(user: str, password: str, msg: EmailMessage) -> None:
    with smtplib.SMTP("smtp.gmail.com", 587, timeout=20) as s:
        s.starttls(context=ssl.create_default_context())
        s.login(user, password)
        s.send_message(msg)
