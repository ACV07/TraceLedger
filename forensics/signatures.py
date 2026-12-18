"""File signature (magic number) analysis and extension-mismatch detection.

Criminals often rename files to hide them (e.g. ``photos.zip`` renamed to
``notes.txt``, or ``tool.exe`` renamed to ``holiday.jpg``). The real type
is revealed by the first bytes of the file, not its name.
"""

from __future__ import annotations

import os

from .utils import iter_files

# (offset, magic bytes, type name, valid extensions)
SIGNATURES: list[tuple[int, bytes, str, set[str]]] = [
    (0, b"\xFF\xD8\xFF", "JPEG image", {"jpg", "jpeg", "jpe", "jfif"}),
    (0, b"\x89PNG\r\n\x1a\n", "PNG image", {"png"}),
    (0, b"GIF87a", "GIF image", {"gif"}),
    (0, b"GIF89a", "GIF image", {"gif"}),
    (0, b"BM", "BMP image", {"bmp", "dib"}),
    (0, b"II*\x00", "TIFF image", {"tif", "tiff", "dng", "nef", "cr2"}),
    (0, b"MM\x00*", "TIFF image", {"tif", "tiff", "dng", "nef"}),
    (0, b"%PDF", "PDF document", {"pdf"}),
    (0, b"PK\x03\x04", "ZIP archive / Office Open XML",
     {"zip", "docx", "xlsx", "pptx", "odt", "ods", "odp", "jar", "apk", "epub", "xpi", "ipa"}),
    (0, b"PK\x05\x06", "ZIP archive (empty)", {"zip"}),
    (0, b"Rar!\x1a\x07", "RAR archive", {"rar"}),
    (0, b"7z\xBC\xAF\x27\x1C", "7-Zip archive", {"7z"}),
    (0, b"\x1F\x8B", "GZIP archive", {"gz", "tgz", "gzip"}),
    (0, b"BZh", "BZIP2 archive", {"bz2", "tbz2"}),
    (0, b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", "MS Office legacy (OLE2)",
     {"doc", "xls", "ppt", "msg", "msi", "vsd"}),
    (0, b"MZ", "Windows executable (PE)", {"exe", "dll", "sys", "scr", "com", "ocx", "cpl", "drv", "efi"}),
    (0, b"\x7FELF", "Linux executable (ELF)", {"elf", "so", "o", "bin", "out", ""}),
    (0, b"\xCA\xFE\xBA\xBE", "Java class / Mach-O fat", {"class"}),
    (0, b"SQLite format 3\x00", "SQLite database", {"sqlite", "sqlite3", "db", "db3", ""}),
    (0, b"ID3", "MP3 audio", {"mp3"}),
    (0, b"OggS", "OGG media", {"ogg", "oga", "ogv", "opus"}),
    (0, b"fLaC", "FLAC audio", {"flac"}),
    (0, b"\x1A\x45\xDF\xA3", "Matroska/WebM video", {"mkv", "webm", "mka"}),
    (0, b"ElfFile\x00", "Windows event log (EVTX)", {"evtx"}),
    (0, b"regf", "Windows registry hive", {"dat", "hive", ""}),
    (0, b"-----BEGIN", "PEM key/certificate", {"pem", "crt", "key", "cer"}),
    (0, b"{\\rtf", "Rich Text Format", {"rtf", "doc"}),
    (4, b"ftyp", "MP4/MOV video", {"mp4", "m4a", "m4v", "mov", "3gp", "heic", "heif", "avif"}),
]

RIFF_TYPES = {
    b"WAVE": ("WAV audio", {"wav"}),
    b"AVI ": ("AVI video", {"avi"}),
    b"WEBP": ("WEBP image", {"webp"}),
}

# Extensions that always carry a signature; if it is missing the file is suspect.
SIGNED_EXTENSIONS = {ext for _, _, _, exts in SIGNATURES for ext in exts if ext} | {"wav", "avi", "webp"}
SIGNED_EXTENSIONS -= {"bin", "out", "o", "db", "dat", "doc"}  # too generic


def detect(path: str) -> tuple[str | None, set[str]]:
    """Return (type name, valid extensions) from file header, or (None, set())."""
    with open(path, "rb") as f:
        head = f.read(32)
    if head[:4] == b"RIFF" and head[8:12] in RIFF_TYPES:
        return RIFF_TYPES[head[8:12]]
    for offset, magic, name, exts in SIGNATURES:
        if head[offset:offset + len(magic)] == magic:
            return name, exts
    return None, set()


def analyse_file(path: str) -> dict:
    ext = os.path.splitext(path)[1].lower().lstrip(".")
    try:
        detected, valid = detect(path)
    except OSError as e:
        return {"path": path, "error": str(e)}
    status, note = "ok", ""
    if detected:
        if ext not in valid:
            status = "MISMATCH"
            note = f"content is {detected} but extension is '.{ext or '(none)'}'"
            if "executable" in detected.lower():
                status = "MISMATCH-HIGH"
                note += " (hidden executable)"
    elif ext in SIGNED_EXTENSIONS:
        status = "NO-SIGNATURE"
        note = f"'.{ext}' files normally have a signature; file may be corrupt, encrypted or disguised"
    return {
        "path": path,
        "extension": ext,
        "detected_type": detected or "unknown (text/raw)",
        "status": status,
        "note": note,
    }


def scan(root: str, only_suspicious: bool = False) -> list[dict]:
    results = [analyse_file(p) for p in iter_files(root)]
    if only_suspicious:
        results = [r for r in results if r.get("status", "ok") != "ok"]
    return results
