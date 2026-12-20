"""Case management with password protection and a tamper-evident audit log.

Every action an examiner performs is appended to ``audit.log`` as a JSON
line. Each entry stores the SHA-256 of the previous entry, so editing or
deleting any line breaks the chain and is detected by ``verify_audit``.
This supports chain-of-custody requirements.

Access control: a case is created with a password. Only a salted PBKDF2
hash of the password is stored (in ``case.json``), and every open checks it.
Opening a case without the right password raises ``AccessDenied``.

Note: this is an access gate for the toolkit, not encryption. Anyone with
direct read access to the case folder can still read its files. For data at
rest, keep case folders on an encrypted disk or volume.
"""

from __future__ import annotations

import getpass
import hashlib
import hmac
import json
import os
import platform
import secrets
import shutil

from .utils import now_utc

CASE_FILE = "case.json"
AUDIT_FILE = "audit.log"
DELETION_LOG = "deletions.log"   # kept in the cases folder, outside each case
GENESIS = "0" * 64
KDF_ITERATIONS = 600_000         # OWASP recommendation for PBKDF2-HMAC-SHA256
MIN_PASSWORD_LENGTH = 8


class AccessDenied(Exception):
    """Raised when a case is opened without the correct password."""


def _derive(password: str, salt: bytes, iterations: int) -> str:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations).hex()


def _make_access(password: str) -> dict:
    if not password or len(password) < MIN_PASSWORD_LENGTH:
        raise ValueError(f"case password must be at least {MIN_PASSWORD_LENGTH} characters")
    salt = secrets.token_bytes(16)
    return {
        "method": "pbkdf2-sha256",
        "iterations": KDF_ITERATIONS,
        "salt": salt.hex(),
        "hash": _derive(password, salt, KDF_ITERATIONS),
    }


class Case:
    def __init__(self, case_dir: str, password: str | None = None):
        self.dir = os.path.abspath(case_dir)
        self.case_path = os.path.join(self.dir, CASE_FILE)
        self.audit_path = os.path.join(self.dir, AUDIT_FILE)
        with open(self.case_path, encoding="utf-8") as f:
            self.data = json.load(f)
        if not self.check_password(password):
            raise AccessDenied("this case is password protected: wrong or missing password")

    # ------------------------------------------------------------ access
    @property
    def has_password(self) -> bool:
        return "access" in self.data

    def check_password(self, password: str | None) -> bool:
        access = self.data.get("access")
        if access is None:          # case created before passwords existed
            return True
        if not password:
            return False
        candidate = _derive(password, bytes.fromhex(access["salt"]), access["iterations"])
        return hmac.compare_digest(candidate, access["hash"])

    @staticmethod
    def owner_of(case_dir: str) -> str:
        """The Google account ID (sub) that created this case; '' if none was recorded."""
        with open(os.path.join(case_dir, CASE_FILE), encoding="utf-8") as f:
            return json.load(f).get("owner", "")

    @staticmethod
    def summary(case_dir: str) -> dict:
        """Public information only: safe to show before a password is entered."""
        with open(os.path.join(case_dir, CASE_FILE), encoding="utf-8") as f:
            d = json.load(f)
        return {"case_id": d["case_id"], "locked": "access" in d}

    # ------------------------------------------------------------ creation
    @classmethod
    def create(cls, case_dir: str, case_id: str, investigator: str,
               description: str = "", organisation: str = "", password: str = "",
               owner: str = "") -> "Case":
        os.makedirs(case_dir, exist_ok=True)
        path = os.path.join(case_dir, CASE_FILE)
        if os.path.exists(path):
            raise FileExistsError(f"A case already exists in {case_dir}")
        data = {
            "case_id": case_id,
            "investigator": investigator,
            "organisation": organisation,
            "description": description,
            "created": now_utc(),
            "host": platform.node(),
            "owner": owner,   # Google account ID allowed to see this case
            "access": _make_access(password),
            "evidence": [],
            "findings": {},
        }
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        case = cls(case_dir, password)
        case.log("case_created", {"case_id": case_id, "investigator": investigator, "owner": owner})
        return case

    @classmethod
    def open(cls, case_dir: str, password: str | None = None) -> "Case":
        if not os.path.exists(os.path.join(case_dir, CASE_FILE)):
            raise FileNotFoundError(f"No case found in {case_dir}. Create one with 'case new'.")
        return cls(case_dir, password)

    @classmethod
    def open_authorised(cls, case_dir: str) -> "Case":
        """Load a case WITHOUT checking its password.

        Only for callers that have already authorised the user themselves,
        such as the web dashboard, which checks the password once when the
        case is unlocked for that browser session.
        """
        case = cls.__new__(cls)
        case.dir = os.path.abspath(case_dir)
        case.case_path = os.path.join(case.dir, CASE_FILE)
        case.audit_path = os.path.join(case.dir, AUDIT_FILE)
        with open(case.case_path, encoding="utf-8") as f:
            case.data = json.load(f)
        return case

    def set_password(self, password: str) -> None:
        """Replace the case password. Used after a recovery code has been checked."""
        self.data["access"] = _make_access(password)
        self.save()
        self.log("password_changed", {"method": "recovery code"})

    # ------------------------------------------------------------ deletion
    def delete(self) -> None:
        """Permanently delete this case folder, including its audit log.

        A record of the deletion is appended to ``deletions.log`` in the
        cases folder, which is not removed with the case.
        """
        cases_root = os.path.dirname(self.dir)
        record = {
            "timestamp": now_utc(),
            "case_id": self.data["case_id"],
            "investigator": self.data.get("investigator"),
            "evidence_items": len(self.data.get("evidence", [])),
            "deleted_by_os_user": _os_user(),
            "case_folder": self.dir,
        }
        with open(os.path.join(cases_root, DELETION_LOG), "a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")
        shutil.rmtree(self.dir)

    # ------------------------------------------------------------ storage
    def save(self) -> None:
        tmp = self.case_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(self.data, f, indent=2, default=str)
        os.replace(tmp, self.case_path)

    def add_evidence(self, path: str, hashes: dict, description: str = "") -> dict:
        item = {
            "id": f"E{len(self.data['evidence']) + 1:03d}",
            "path": os.path.abspath(path),
            "name": os.path.basename(path),
            "size": os.path.getsize(path) if os.path.isfile(path) else None,
            "hashes": hashes,
            "description": description,
            "acquired": now_utc(),
            "acquired_by": self.data["investigator"],
        }
        self.data["evidence"].append(item)
        self.save()
        self.log("evidence_added", {"id": item["id"], "path": item["path"], "hashes": hashes})
        return item

    def add_findings(self, module: str, results) -> None:
        self.data["findings"][module] = {"generated": now_utc(), "results": results}
        self.save()
        count = len(results) if isinstance(results, (list, dict)) else 1
        self.log("module_run", {"module": module, "items": count})

    # ------------------------------------------------------------ audit log
    def _last_hash(self) -> str:
        if not os.path.exists(self.audit_path):
            return GENESIS
        last = None
        with open(self.audit_path, encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    last = line
        if last is None:
            return GENESIS
        return json.loads(last)["entry_hash"]

    def log(self, action: str, details: dict | None = None) -> dict:
        entry = {
            "timestamp": now_utc(),
            "examiner": self.data.get("investigator"),
            "os_user": _os_user(),
            "action": action,
            "details": details or {},
            "prev_hash": self._last_hash(),
        }
        entry["entry_hash"] = _entry_hash(entry)
        with open(self.audit_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, sort_keys=True, default=str) + "\n")
        return entry

    def audit_entries(self) -> list[dict]:
        if not os.path.exists(self.audit_path):
            return []
        with open(self.audit_path, encoding="utf-8") as f:
            return [json.loads(l) for l in f if l.strip()]

    def verify_audit(self) -> tuple[bool, str]:
        return verify_audit_file(self.audit_path)


def _os_user() -> str:
    try:
        return getpass.getuser()
    except Exception:
        return "unknown"


def _entry_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "entry_hash"}
    return hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()


def verify_audit_file(path: str) -> tuple[bool, str]:
    """Return (ok, message). Detects edited, deleted or reordered entries."""
    if not os.path.exists(path):
        return False, "audit log missing"
    prev = GENESIS
    n = 0
    with open(path, encoding="utf-8") as f:
        for n, line in enumerate((l for l in f if l.strip()), start=1):
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                return False, f"entry {n}: not valid JSON"
            if entry.get("prev_hash") != prev:
                return False, f"entry {n}: chain broken (an entry was removed or reordered)"
            if _entry_hash(entry) != entry.get("entry_hash"):
                return False, f"entry {n}: contents were modified"
            prev = entry["entry_hash"]
    return True, f"{n} entries verified, chain intact"
