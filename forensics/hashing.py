"""Evidence integrity: multi-algorithm hashing, verification, hash-set matching."""

from __future__ import annotations

import hashlib
import hmac
import os

from .utils import iter_files

DEFAULT_ALGOS = ("md5", "sha1", "sha256")
CHUNK = 1 << 20  # 1 MiB


def hash_file(path: str, algos=DEFAULT_ALGOS) -> dict:
    """Hash a file once, computing every algorithm in a single pass."""
    hashers = {a: hashlib.new(a) for a in algos}
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(CHUNK), b""):
            for h in hashers.values():
                h.update(block)
    return {a: h.hexdigest() for a, h in hashers.items()}


def hash_path(root: str, algos=DEFAULT_ALGOS) -> list[dict]:
    results = []
    for path in iter_files(root):
        try:
            results.append({
                "path": path,
                "size": os.path.getsize(path),
                **hash_file(path, algos),
            })
        except OSError as e:
            results.append({"path": path, "error": str(e)})
    return results


def verify_file(path: str, expected: str) -> dict:
    """Compare a file against an expected hash. Algorithm inferred from length."""
    expected = expected.strip().lower()
    algo = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}.get(len(expected))
    if not algo:
        raise ValueError("Unrecognised hash length (expected MD5/SHA1/SHA256/SHA512)")
    actual = hash_file(path, (algo,))[algo]
    return {
        "path": path,
        "algorithm": algo,
        "expected": expected,
        "actual": actual,
        "match": hmac.compare_digest(actual, expected),
    }


def load_hashset(path: str) -> dict[str, str]:
    """Load a hash set: one hash per line, optional ',label' or whitespace label.

    Lines starting with # are comments. Returns {hash: label}.
    """
    hashes = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.replace(",", " ").split(None, 1)
            hashes[parts[0].lower()] = parts[1].strip() if len(parts) > 1 else "known"
    return hashes


def match_hashset(records: list[dict], hashset: dict[str, str]) -> list[dict]:
    """Return records whose MD5/SHA1/SHA256 appears in the hash set."""
    hits = []
    for rec in records:
        for algo in ("md5", "sha1", "sha256"):
            h = rec.get(algo)
            if h and h in hashset:
                hits.append({**rec, "matched_algorithm": algo, "label": hashset[h]})
                break
    return hits
