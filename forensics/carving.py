"""File carving: recover files from raw disk images / unallocated space.

When a file is deleted, the filesystem only forgets where it is; its bytes
usually remain on disk until overwritten. Carving scans raw data for known
header/footer signatures and extracts the bytes between them, without
needing any filesystem metadata.

Limitations (worth mentioning in your report): carving assumes files are
stored contiguously, so fragmented files are recovered only partially, and
a JPEG with an embedded thumbnail may be cut short at the thumbnail's end.
"""

from __future__ import annotations

import mmap
import os

from .hashing import hash_file

# name, extension, header, footer, extra bytes after footer, max size
CARVE_RULES = [
    ("JPEG", "jpg", b"\xFF\xD8\xFF", b"\xFF\xD9", 0, 20 * 1024 * 1024),
    ("PNG", "png", b"\x89PNG\r\n\x1a\n", b"IEND\xAE\x42\x60\x82", 0, 20 * 1024 * 1024),
    ("GIF", "gif", b"GIF89a", b"\x00\x3B", 0, 10 * 1024 * 1024),
    ("PDF", "pdf", b"%PDF-", b"%%EOF", 0, 50 * 1024 * 1024),
    ("ZIP", "zip", b"PK\x03\x04", b"PK\x05\x06", 18, 50 * 1024 * 1024),
]


def _validate(path: str, kind: str) -> bool:
    """Best-effort check that a carved file is actually usable."""
    try:
        if kind in ("JPEG", "PNG", "GIF"):
            from PIL import Image
            with Image.open(path) as im:
                im.verify()
            return True
        if kind == "ZIP":
            import zipfile
            with zipfile.ZipFile(path) as z:
                return z.testzip() is None
        if kind == "PDF":
            with open(path, "rb") as f:
                return f.read(5) == b"%PDF-"
    except Exception:
        return False
    return True


def carve(image_path: str, out_dir: str, types: list[str] | None = None,
          validate: bool = True) -> list[dict]:
    """Carve files from a raw image. Returns a list of recovered file records."""
    os.makedirs(out_dir, exist_ok=True)
    wanted = {t.upper() for t in types} if types else None
    results: list[dict] = []
    size = os.path.getsize(image_path)
    if size == 0:
        return results

    with open(image_path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
        for name, ext, header, footer, extra, max_size in CARVE_RULES:
            if wanted and name not in wanted:
                continue
            pos = 0
            covered_until = -1
            while True:
                start = mm.find(header, pos)
                if start == -1:
                    break
                pos = start + 1
                if start < covered_until:  # header inside a file we already carved
                    continue
                limit = min(start + max_size, size)
                if name == "PDF":
                    # PDFs may contain several %%EOF (incremental saves); take the
                    # last one before the next PDF header.
                    nxt = mm.find(header, start + 1, limit)
                    search_end = nxt if nxt != -1 else limit
                    end = mm.rfind(footer, start, search_end)
                else:
                    end = mm.find(footer, start + len(header), limit)
                if end == -1:
                    continue
                end += len(footer) + extra
                if name == "ZIP" and end <= size:
                    comment_len = int.from_bytes(mm[end - 2:end], "little")
                    end += comment_len
                end = min(end, size)

                out_name = f"carved_{len(results) + 1:04d}_off{start:010d}.{ext}"
                out_path = os.path.join(out_dir, out_name)
                with open(out_path, "wb") as o:
                    o.write(mm[start:end])
                record = {
                    "type": name,
                    "offset": start,
                    "offset_hex": hex(start),
                    "size": end - start,
                    "output": out_path,
                    "sha256": hash_file(out_path, ("sha256",))["sha256"],
                }
                if validate:
                    record["valid"] = _validate(out_path, name)
                results.append(record)
                covered_until = end
    results.sort(key=lambda r: r["offset"])
    return results
