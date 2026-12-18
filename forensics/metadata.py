"""Metadata extraction: filesystem, EXIF (incl. GPS), PDF and Office documents.

Metadata often reveals who created a file, on which device, when and where
(GPS coordinates in phone photos), even when the visible content does not.
"""

from __future__ import annotations

import os
import re
import stat
import zipfile
import xml.etree.ElementTree as ET

from .signatures import detect
from .utils import iter_files, ts_to_iso

try:
    from PIL import Image, ExifTags
    HAVE_PIL = True
except ImportError:  # pragma: no cover
    HAVE_PIL = False

try:
    from pypdf import PdfReader
    HAVE_PYPDF = True
except ImportError:  # pragma: no cover
    HAVE_PYPDF = False


# ------------------------------------------------------------------ filesystem
def filesystem_metadata(path: str) -> dict:
    st = os.stat(path, follow_symlinks=False)
    meta = {
        "size": st.st_size,
        "modified": ts_to_iso(st.st_mtime),
        "accessed": ts_to_iso(st.st_atime),
        "changed": ts_to_iso(st.st_ctime),
        "permissions": stat.filemode(st.st_mode),
        "inode": st.st_ino,
        "uid": getattr(st, "st_uid", None),
    }
    birth = getattr(st, "st_birthtime", None)
    if birth:
        meta["created"] = ts_to_iso(birth)
    return meta


# ------------------------------------------------------------------ EXIF
def _ratio(v) -> float:
    try:
        return float(v)
    except (TypeError, ValueError, ZeroDivisionError):
        num, den = v
        return num / den if den else 0.0


def _dms_to_decimal(dms, ref) -> float | None:
    try:
        d, m, s = (_ratio(x) for x in dms)
    except Exception:
        return None
    val = d + m / 60 + s / 3600
    if str(ref).upper() in ("S", "W"):
        val = -val
    return round(val, 6)


def exif_metadata(path: str) -> dict:
    if not HAVE_PIL:
        return {"error": "Pillow not installed"}
    out: dict = {}
    try:
        with Image.open(path) as img:
            out["format"] = img.format
            out["dimensions"] = f"{img.width}x{img.height}"
            out["mode"] = img.mode
            exif = img.getexif()
            if not exif:
                return out
            tags = {}
            for tag_id, value in exif.items():
                tags[ExifTags.TAGS.get(tag_id, str(tag_id))] = value
            # Sub-IFD with capture details
            try:
                for tag_id, value in exif.get_ifd(ExifTags.IFD.Exif).items():
                    tags[ExifTags.TAGS.get(tag_id, str(tag_id))] = value
            except Exception:
                pass
            keep = ("Make", "Model", "Software", "DateTime", "DateTimeOriginal",
                    "DateTimeDigitized", "Artist", "Copyright", "ImageDescription",
                    "LensModel", "BodySerialNumber", "HostComputer")
            for k in keep:
                if k in tags:
                    out[k] = _clean(tags[k])
            # GPS
            try:
                gps_raw = exif.get_ifd(ExifTags.IFD.GPSInfo)
            except Exception:
                gps_raw = {}
            if gps_raw:
                gps = {ExifTags.GPSTAGS.get(k, str(k)): v for k, v in gps_raw.items()}
                lat = _dms_to_decimal(gps.get("GPSLatitude"), gps.get("GPSLatitudeRef", "N"))
                lon = _dms_to_decimal(gps.get("GPSLongitude"), gps.get("GPSLongitudeRef", "E"))
                if lat is not None and lon is not None:
                    out["GPS"] = {
                        "latitude": lat,
                        "longitude": lon,
                        "map": f"https://www.google.com/maps?q={lat},{lon}",
                    }
    except Exception as e:
        out["error"] = f"could not read image: {e}"
    return out


def _clean(v):
    if isinstance(v, bytes):
        return v.decode("utf-8", "replace").strip("\x00 ")
    if isinstance(v, str):
        return v.strip("\x00 ")
    return str(v)


# ------------------------------------------------------------------ PDF
_PDF_KEYS = ("Title", "Author", "Subject", "Keywords", "Creator", "Producer",
             "CreationDate", "ModDate")


def pdf_metadata(path: str) -> dict:
    out: dict = {}
    if HAVE_PYPDF:
        try:
            reader = PdfReader(path)
            out["pages"] = len(reader.pages)
            out["encrypted"] = reader.is_encrypted
            info = reader.metadata or {}
            for k in _PDF_KEYS:
                v = info.get("/" + k)
                if v:
                    out[k] = str(v)
            return out
        except Exception as e:
            out["parser_warning"] = f"pypdf failed ({e}); using raw scan"
    # Fallback: scan raw bytes for the Info dictionary
    with open(path, "rb") as f:
        raw = f.read(2_000_000)
    for k in _PDF_KEYS:
        m = re.search(rb"/" + k.encode() + rb"\s*\((.*?)(?<!\\)\)", raw, re.S)
        if m:
            out[k] = m.group(1).decode("latin-1", "replace")
    out["incremental_updates"] = raw.count(b"%%EOF")
    return out


# ------------------------------------------------------------------ Office (OOXML)
_NS = {
    "cp": "http://schemas.openxmlformats.org/package/2006/metadata/core-properties",
    "dc": "http://purl.org/dc/elements/1.1/",
    "dcterms": "http://purl.org/dc/terms/",
    "ep": "http://schemas.openxmlformats.org/officeDocument/2006/extended-properties",
}


def office_metadata(path: str) -> dict:
    out: dict = {}
    try:
        with zipfile.ZipFile(path) as z:
            names = set(z.namelist())
            if "docProps/core.xml" in names:
                root = ET.fromstring(z.read("docProps/core.xml"))
                fields = {
                    "dc:title": "Title", "dc:creator": "Author", "dc:subject": "Subject",
                    "cp:lastModifiedBy": "LastModifiedBy", "cp:revision": "Revision",
                    "dcterms:created": "Created", "dcterms:modified": "Modified",
                    "cp:keywords": "Keywords", "dc:description": "Description",
                }
                for xp, label in fields.items():
                    el = root.find(xp, _NS)
                    if el is not None and el.text:
                        out[label] = el.text
            if "docProps/app.xml" in names:
                root = ET.fromstring(z.read("docProps/app.xml"))
                for tag in ("Application", "AppVersion", "Company", "TotalTime", "Pages", "Words"):
                    el = root.find(f"ep:{tag}", _NS)
                    if el is not None and el.text:
                        out[tag] = el.text
            out["contains_macros"] = any(n.lower().endswith("vbaproject.bin") for n in names)
            out["embedded_files"] = [n for n in names if "/embeddings/" in n or "/media/" in n][:50]
    except zipfile.BadZipFile:
        out["error"] = "not a valid Office Open XML file"
    except ET.ParseError as e:
        out["error"] = f"bad XML in document properties: {e}"
    return out


# ------------------------------------------------------------------ dispatcher
def extract(path: str) -> dict:
    result = {"path": path, "filesystem": filesystem_metadata(path)}
    try:
        detected, _ = detect(path)
    except OSError:
        detected = None
    detected = detected or ""
    if "image" in detected:
        result["exif"] = exif_metadata(path)
    elif detected == "PDF document":
        result["pdf"] = pdf_metadata(path)
    elif detected.startswith("ZIP"):
        office = office_metadata(path)
        if any(k for k in office if k not in ("error", "contains_macros", "embedded_files")):
            result["office"] = office
    return result


def scan(root: str) -> list[dict]:
    return [extract(p) for p in iter_files(root)]


def gps_locations(results: list[dict]) -> list[dict]:
    """Collect every file that carries GPS coordinates."""
    locs = []
    for r in results:
        gps = r.get("exif", {}).get("GPS")
        if gps:
            locs.append({"path": r["path"], **gps,
                         "device": " ".join(filter(None, [r["exif"].get("Make"), r["exif"].get("Model")]))})
    return locs
