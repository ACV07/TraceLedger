"""Steganography / hidden-data detection.

Two techniques:

1. **Appended data** - bytes hidden after a file's logical end marker
   (JPEG ``FFD9``, PNG ``IEND``, GIF ``3B``, PDF ``%%EOF``). A common trick is
   ``copy /b photo.jpg + secret.zip out.jpg``: the picture still opens
   normally, but a ZIP is hiding inside. Embedded file signatures in the
   trailing data are identified.

2. **LSB chi-square attack** (Westfeld & Pfitzmann, 1999) on lossless images
   (PNG/BMP). Embedding a message in the least-significant bits tends to
   equalise the counts of each pair of values (2k, 2k+1). The test measures
   how "equalised" the histogram is; a high probability suggests LSB
   embedding. This is a statistical indicator, not proof.
"""

from __future__ import annotations

import math
import os

from .signatures import SIGNATURES, detect
from .utils import iter_files

END_MARKERS = {
    "JPEG image": b"\xFF\xD9",
    "PNG image": b"IEND\xAE\x42\x60\x82",
    "GIF image": b"\x00\x3B",
    "PDF document": b"%%EOF",
}


def trailing_data(path: str) -> dict | None:
    kind, _ = detect(path)
    marker = END_MARKERS.get(kind or "")
    if not marker:
        return None
    with open(path, "rb") as f:
        data = f.read()
    end = data.rfind(marker) if kind != "JPEG image" else _jpeg_end(data)
    if end == -1:
        return {"path": path, "type": kind, "finding": "end marker missing (truncated or corrupt)"}
    end += len(marker)
    extra = data[end:]
    # Ignore tiny padding (e.g. trailing newlines/nulls written by some tools)
    if len(extra.strip(b"\x00\r\n \t")) < 16:
        return None
    embedded = []
    for offset, magic, name, _ in SIGNATURES:
        idx = extra.find(magic)
        if idx != -1 and offset == 0 and len(magic) >= 3 and \
                not any(e["type"].split()[0] == name.split()[0] for e in embedded):
            embedded.append({"type": name, "offset_in_file": end + idx})
    preview = extra[:64]
    return {
        "path": path,
        "type": kind,
        "finding": "data appended after end-of-file marker",
        "logical_end": end,
        "hidden_bytes": len(extra),
        "embedded_signatures": embedded,
        "preview": preview.decode("latin-1").encode("unicode_escape").decode()[:120],
    }


def _jpeg_end(data: bytes) -> int:
    """Find the real end of a JPEG by walking its segments to the scan data,
    so an embedded EXIF thumbnail's FFD9 is not mistaken for the end."""
    i = 2
    n = len(data)
    while i + 4 <= n and data[i] == 0xFF:
        marker = data[i + 1]
        if marker == 0xD8 or 0xD0 <= marker <= 0xD7 or marker == 0x01:
            i += 2
            continue
        seg_len = int.from_bytes(data[i + 2:i + 4], "big")
        if marker == 0xDA:  # start of scan: entropy-coded data follows
            j = i + 2 + seg_len
            while True:
                j = data.find(b"\xFF", j)
                if j == -1 or j + 1 >= n:
                    return data.rfind(b"\xFF\xD9")
                nxt = data[j + 1]
                if nxt == 0xD9:
                    return j
                if nxt == 0x00 or 0xD0 <= nxt <= 0xD7 or nxt == 0xFF:
                    j += 1 if nxt == 0xFF else 2
                    continue
                # another segment (progressive JPEG) - resume segment walk
                i = j
                break
            continue
        i += 2 + seg_len
    return data.rfind(b"\xFF\xD9")


def _chi2_sf(x: float, k: int) -> float:
    """Upper-tail probability of the chi-square distribution
    (Wilson-Hilferty normal approximation, accurate for k > ~10)."""
    if k <= 0:
        return 1.0
    z = ((x / k) ** (1 / 3) - (1 - 2 / (9 * k))) / math.sqrt(2 / (9 * k))
    return 0.5 * math.erfc(z / math.sqrt(2))


def lsb_chi_square(path: str, max_pixels: int = 2_000_000) -> dict | None:
    """Chi-square attack per colour channel. Returns None for non-lossless images."""
    try:
        from PIL import Image
    except ImportError:
        return None
    kind, _ = detect(path)
    if kind not in ("PNG image", "BMP image", "TIFF image"):
        return None
    try:
        with Image.open(path) as im:
            im = im.convert("RGB")
            if im.width * im.height > max_pixels:
                scale = math.sqrt(max_pixels / (im.width * im.height))
                im = im.crop((0, 0, int(im.width * scale), int(im.height * scale)))
            channels = im.split()
            per_channel = {}
            for name, ch in zip("RGB", channels):
                hist = ch.histogram()
                chi, dof = 0.0, 0
                for k in range(0, 256, 2):
                    a, b = hist[k], hist[k + 1]
                    expected = (a + b) / 2
                    if expected > 5:
                        chi += (a - expected) ** 2 / expected
                        dof += 1
                # p = probability the pairs are this equal *by chance* under embedding.
                # High p -> histogram consistent with LSB embedding.
                p_embed = _chi2_sf(chi, dof - 1) if dof > 1 else 0.0
                per_channel[name] = round(p_embed, 4)
    except Exception as e:
        return {"path": path, "error": str(e)}
    score = max(per_channel.values()) if per_channel else 0.0
    verdict = "LIKELY LSB EMBEDDING" if score > 0.95 else "suspicious" if score > 0.5 else "no indication"
    return {
        "path": path,
        "type": kind,
        "finding": "LSB chi-square analysis",
        "embedding_probability": per_channel,
        "score": score,
        "verdict": verdict,
    }


def scan(root: str) -> list[dict]:
    findings = []
    for path in iter_files(root):
        try:
            t = trailing_data(path)
            if t:
                findings.append(t)
            l = lsb_chi_square(path)
            if l and (l.get("score", 0) > 0.5 or "error" in l):
                findings.append(l)
        except OSError:
            continue
    return findings
