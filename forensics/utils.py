"""Shared helpers: timestamps, size formatting, safe file iteration."""

from __future__ import annotations

import os
from datetime import datetime, timezone, timedelta
from typing import Iterator

CHROME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def now_utc() -> str:
    """Current time as an ISO-8601 UTC string (second precision)."""
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def ts_to_iso(ts: float | None) -> str | None:
    """Convert a POSIX timestamp to ISO-8601 UTC."""
    if ts is None:
        return None
    try:
        return datetime.fromtimestamp(ts, timezone.utc).replace(microsecond=0).isoformat()
    except (OverflowError, OSError, ValueError):
        return None


def webkit_to_iso(us: int | None) -> str | None:
    """Chrome/WebKit time (microseconds since 1601-01-01) to ISO-8601 UTC."""
    if not us:
        return None
    try:
        return (CHROME_EPOCH + timedelta(microseconds=int(us))).replace(microsecond=0).isoformat()
    except (OverflowError, ValueError):
        return None


def parse_iso(value: str) -> datetime:
    """Parse an ISO date/datetime; naive values are treated as UTC."""
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def human_size(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{n} B"


def iter_files(root: str) -> Iterator[str]:
    """Yield every regular file under root (or root itself if it is a file).

    Symlinks are not followed, so the walk cannot escape the evidence folder.
    """
    if os.path.isfile(root):
        yield root
        return
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            if os.path.isfile(path) and not os.path.islink(path):
                yield path
