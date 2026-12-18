#!/usr/bin/env python3
"""Generate a synthetic evidence set for demos and tests.

Scenario – "Operation Ghost Ledger": an employee is suspected of stealing
financial records and covering their tracks. The evidence folder contains
planted artefacts that each TraceLedger module should discover.

    python samples/make_samples.py            -> samples/evidence/
    python samples/make_samples.py --out DIR

All data is fictitious. IPs use the documentation ranges (RFC 5737).
"""

from __future__ import annotations

import argparse
import hashlib
import io
import os
import random
import sqlite3
import zipfile
from datetime import datetime, timedelta, timezone

from PIL import Image, ImageDraw, ImageFilter

RNG = random.Random(1337)
BASE_TIME = datetime(2026, 11, 14, 9, 0, tzinfo=timezone.utc)
CHROME_EPOCH = datetime(1601, 1, 1, tzinfo=timezone.utc)


def at(hours: float) -> datetime:
    return BASE_TIME + timedelta(hours=hours)


def set_time(path: str, when: datetime) -> None:
    ts = when.timestamp()
    os.utime(path, (ts + 600, ts))  # accessed 10 min after modified


def photo(w=640, h=480, seed=0) -> Image.Image:
    """A photo-like picture: sky, ground, shapes, blur and sensor noise."""
    r = random.Random(seed)
    img = Image.new("RGB", (w, h))
    d = ImageDraw.Draw(img)
    for y in range(h):
        t = y / h
        d.line([(0, y), (w, y)], fill=(int(90 + 120 * t), int(150 + 60 * t), int(230 - 120 * t)))
    for _ in range(25):
        x, y = r.randint(0, w), r.randint(h // 3, h)
        s = r.randint(20, 120)
        d.ellipse([x, y, x + s, y + s // 2], fill=(r.randint(30, 200), r.randint(60, 180), r.randint(20, 120)))
    img = img.filter(ImageFilter.GaussianBlur(2))
    noise = Image.effect_noise((w, h), 18).convert("RGB")
    img = Image.blend(img, noise, 0.12)
    # Round-trip through JPEG like a real camera image
    buf = io.BytesIO()
    img.save(buf, "JPEG", quality=88)
    return Image.open(io.BytesIO(buf.getvalue())).convert("RGB")


def to_rational_dms(deg: float):
    d = int(deg)
    m = int((deg - d) * 60)
    s = round(((deg - d) * 60 - m) * 60, 2)
    return (float(d), float(m), float(s))


def make_gps_photo(path: str) -> None:
    img = photo(seed=1)
    exif = Image.Exif()
    exif[0x010F] = "Apple"                 # Make
    exif[0x0110] = "iPhone 15 Pro"         # Model
    exif[0x0131] = "17.4.1"                # Software
    exif[0x0132] = "2026:11:14 22:41:09"   # DateTime
    exif[0x013B] = "R. Mehta"              # Artist
    gps = exif.get_ifd(0x8825)
    gps[1] = "N"
    gps[2] = to_rational_dms(12.971599)    # Bengaluru (fictional meeting point)
    gps[3] = "E"
    gps[4] = to_rational_dms(77.594566)
    img.save(path, "JPEG", exif=exif, quality=90)


def make_lsb_stego(path: str) -> str:
    """Hide a message in the LSBs of every channel (full-capacity, like an
    encrypted payload). Returns the hidden message."""
    msg = b"Ledger copied to USB. Meet at Gate 4, 23:00. Delete this after reading."
    img = photo(seed=2)
    px = bytearray(img.tobytes())
    payload = msg + b"\x00" + bytes(RNG.getrandbits(8) for _ in range(len(px) // 8 - len(msg) - 1))
    bits = [(b >> (7 - i)) & 1 for b in payload for i in range(8)]
    for i, bit in enumerate(bits[: len(px)]):
        px[i] = (px[i] & 0xFE) | bit
    Image.frombytes("RGB", img.size, bytes(px)).save(path, "PNG")
    return msg.decode()


def make_zip_bytes(files: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in files.items():
            z.writestr(name, data)
    return buf.getvalue()


LEDGER = b"date,account,amount\n2026-10-01,ACME-PAYROLL,450000\n2026-10-03,OFFSHORE-77,1200000\n"


def make_docx(path: str) -> None:
    files = {
        "[Content_Types].xml": b'<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/><Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/><Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/></Types>',
        "_rels/.rels": b'<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/><Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/></Relationships>',
        "word/document.xml": b'<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>Q3 vendor payments - CONFIDENTIAL</w:t></w:r></w:p></w:body></w:document>',
        "docProps/core.xml": b'<?xml version="1.0" encoding="UTF-8"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><dc:title>Q3 Vendor Payments</dc:title><dc:creator>Finance Dept</dc:creator><cp:lastModifiedBy>R. Mehta</cp:lastModifiedBy><cp:revision>7</cp:revision><dcterms:created xsi:type="dcterms:W3CDTF">2026-10-02T10:15:00Z</dcterms:created><dcterms:modified xsi:type="dcterms:W3CDTF">2026-11-14T21:58:00Z</dcterms:modified></cp:coreProperties>',
        "docProps/app.xml": b'<?xml version="1.0" encoding="UTF-8"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"><Application>Microsoft Office Word</Application><AppVersion>16.0000</AppVersion><Company>Acme Finance Pvt Ltd</Company><TotalTime>342</TotalTime></Properties>',
    }
    with open(path, "wb") as f:
        f.write(make_zip_bytes(files))


def make_pdf_bytes(title: str, author: str, text: str) -> bytes:
    from reportlab.pdfgen import canvas
    buf = io.BytesIO()
    c = canvas.Canvas(buf)
    c.setTitle(title)
    c.setAuthor(author)
    c.setCreator("Microsoft Word")
    c.drawString(72, 750, text)
    c.save()
    return buf.getvalue()


def make_fake_exe() -> bytes:
    """A harmless stand-in for an executable: PE-style header bytes and text only."""
    header = bytearray(b"MZ" + b"\x90\x00" * 29)
    header += b"\x80\x00\x00\x00"  # e_lfanew
    header += b"\x00" * (0x80 - len(header))
    header += b"PE\x00\x00"
    header += b"This program cannot be run in DOS mode. [TraceLedger SAMPLE - NOT A REAL PROGRAM]\x00"
    header += bytes(RNG.getrandbits(8) for _ in range(2048))
    return bytes(header)


def chrome_time(dt: datetime) -> int:
    return int((dt - CHROME_EPOCH).total_seconds() * 1_000_000)


def make_chrome_history(path: str) -> None:
    con = sqlite3.connect(path)
    con.executescript("""
        CREATE TABLE urls(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR,
            visit_count INTEGER DEFAULT 0, typed_count INTEGER DEFAULT 0,
            last_visit_time INTEGER, hidden INTEGER DEFAULT 0);
        CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER,
            from_visit INTEGER, transition INTEGER DEFAULT 0);
        CREATE TABLE downloads(id INTEGER PRIMARY KEY, guid VARCHAR, current_path LONGVARCHAR,
            target_path LONGVARCHAR, start_time INTEGER, received_bytes INTEGER,
            total_bytes INTEGER, state INTEGER, tab_url VARCHAR);
    """)
    visits = [
        (10.0, "https://mail.acmefinance.example/inbox", "Inbox - Acme Mail"),
        (11.5, "https://www.google.com/search?q=quarterly+vendor+report+template", "quarterly vendor report template - Google Search"),
        (12.2, "https://intranet.acmefinance.example/finance/ledger", "Finance Ledger - Intranet"),
        (12.3, "https://intranet.acmefinance.example/finance/ledger/export?fmt=csv", "Export Ledger"),
        (12.9, "https://www.google.com/search?q=how+to+hide+files+inside+images", "how to hide files inside images - Google Search"),
        (13.1, "https://stego-tools.example/lsb-encoder", "Online LSB Steganography Encoder"),
        (13.6, "https://www.google.com/search?q=usb+copy+without+leaving+trace", "usb copy without leaving trace - Google Search"),
        (13.9, "https://duckduckgo.com/?q=secure+file+shredder+free", "secure file shredder free at DuckDuckGo"),
        (14.0, "https://downloads.example/shredpro/setup.exe", "ShredPro Download"),
        (14.4, "https://www.google.com/search?q=how+to+clear+chrome+history+permanently", "how to clear chrome history permanently"),
        (14.5, "https://filedrop.example/upload", "FileDrop - anonymous upload"),
        (14.6, "https://filedrop.example/upload", "FileDrop - anonymous upload"),
        (15.0, "https://www.youtube.com/results?search_query=delete+recovery+proof", "YouTube"),
    ]
    url_ids: dict[str, int] = {}
    for h, url, title in visits:
        if url not in url_ids:
            cur = con.execute("INSERT INTO urls(url,title,visit_count,last_visit_time) VALUES(?,?,0,0)", (url, title))
            url_ids[url] = cur.lastrowid
        t = chrome_time(at(h))
        con.execute("INSERT INTO visits(url,visit_time) VALUES(?,?)", (url_ids[url], t))
        con.execute("UPDATE urls SET visit_count=visit_count+1, last_visit_time=? WHERE id=?", (t, url_ids[url]))
    con.executemany(
        "INSERT INTO downloads(guid,current_path,target_path,start_time,received_bytes,total_bytes,state,tab_url) VALUES(?,?,?,?,?,?,1,?)",
        [("a1", r"C:\Users\rmehta\Downloads\ledger_export.csv", r"C:\Users\rmehta\Downloads\ledger_export.csv",
          chrome_time(at(12.31)), 88213, 88213, "https://intranet.acmefinance.example/finance/ledger/export?fmt=csv"),
         ("a2", r"C:\Users\rmehta\Downloads\ShredPro_setup.exe", r"C:\Users\rmehta\Downloads\ShredPro_setup.exe",
          chrome_time(at(14.02)), 5242880, 5242880, "https://downloads.example/shredpro/setup.exe")])
    con.commit()
    con.close()


def make_auth_log(path: str) -> None:
    lines = []
    t = datetime(2026, 11, 14, 1, 2, 3)

    def add(delta_s, proc, msg, host="fin-srv01"):
        nonlocal t
        t += timedelta(seconds=delta_s)
        lines.append(f"{t:%b} {t.day:>2} {t:%H:%M:%S} {host} {proc}: {msg}")  # syslog style

    add(0, "sshd[1001]", "Accepted publickey for backup from 198.51.100.10 port 50122 ssh2: RSA SHA256:abc")
    add(30, "CRON[1010]", "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)")
    for i, user in enumerate(["admin", "root", "oracle", "test", "rmehta", "admin", "root", "finance", "rmehta", "rmehta", "rmehta", "rmehta"]):
        if user in ("oracle", "test", "finance"):
            add(2, f"sshd[{2000 + i}]", f"Invalid user {user} from 203.0.113.45 port {40000 + i}")
            add(1, f"sshd[{2000 + i}]", f"Failed password for invalid user {user} from 203.0.113.45 port {40000 + i} ssh2")
        else:
            add(3, f"sshd[{2000 + i}]", f"Failed password for {user} from 203.0.113.45 port {40000 + i} ssh2")
    add(4, "sshd[2100]", "Accepted password for rmehta from 203.0.113.45 port 40100 ssh2")
    add(5, "sshd[2100]", "pam_unix(sshd:session): session opened for user rmehta(uid=1001) by (uid=0)")
    add(60, "sudo", "  rmehta : TTY=pts/0 ; PWD=/home/rmehta ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow")
    add(20, "sudo", "  rmehta : TTY=pts/0 ; PWD=/home/rmehta ; USER=root ; COMMAND=/usr/sbin/useradd -m -s /bin/bash svc_sync")
    add(1, "useradd[2201]", "new user: name=svc_sync, UID=1002, GID=1002, home=/home/svc_sync, shell=/bin/bash")
    add(30, "sudo", "  rmehta : TTY=pts/0 ; PWD=/srv/finance ; USER=root ; COMMAND=/usr/bin/tar czf /tmp/l.tgz /srv/finance/ledger")
    for i in range(3):
        add(7, f"sshd[{3000 + i}]", f"Failed password for root from 192.0.2.77 port {51000 + i} ssh2")
    add(400, "sshd[3100]", "Accepted publickey for backup from 198.51.100.10 port 50200 ssh2: RSA SHA256:abc")
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")


def make_disk_image(path: str, deleted: dict[str, bytes]) -> None:
    """Raw image: random 'unallocated' noise with deleted files left behind."""
    chunks = [bytes(RNG.getrandbits(8) for _ in range(4096))]
    for data in deleted.values():
        chunks.append(data)
        chunks.append(bytes(RNG.getrandbits(8) for _ in range(RNG.randint(2048, 8192))))
    raw = b"".join(chunks)
    # Pad to a sector boundary
    raw += b"\x00" * (-len(raw) % 512)
    with open(path, "wb") as f:
        f.write(raw)


def main(out_dir: str) -> dict:
    os.makedirs(out_dir, exist_ok=True)
    p = lambda n: os.path.join(out_dir, n)  # noqa: E731
    info = {}

    make_gps_photo(p("IMG_2041.jpg")); set_time(p("IMG_2041.jpg"), at(13.7))
    photo(seed=3).save(p("team_outing.png")); set_time(p("team_outing.png"), at(-200))
    info["lsb_message"] = make_lsb_stego(p("wallpaper.png")); set_time(p("wallpaper.png"), at(13.3))

    # JPEG with a ZIP appended (copy /b trick)
    buf = io.BytesIO(); photo(seed=4).save(buf, "JPEG", quality=85)
    with open(p("cat.jpg"), "wb") as f:
        f.write(buf.getvalue() + make_zip_bytes({"ledger_q3.csv": LEDGER}))
    set_time(p("cat.jpg"), at(13.4))

    # Disguised files
    with open(p("notes.txt"), "wb") as f:
        f.write(make_zip_bytes({"ledger_full.csv": LEDGER * 20, "readme.txt": b"backup"}))
    set_time(p("notes.txt"), at(12.5))
    exe = make_fake_exe()
    with open(p("holiday_photo.jpg"), "wb") as f:
        f.write(exe)
    set_time(p("holiday_photo.jpg"), at(14.1))

    with open(p("meeting_minutes.txt"), "w") as f:
        f.write("Weekly finance sync\n- Q3 close on track\n- Audit scheduled 20 Nov\n")
    set_time(p("meeting_minutes.txt"), at(-48))

    make_docx(p("Q3_vendor_payments.docx")); set_time(p("Q3_vendor_payments.docx"), at(12.97))
    with open(p("contract_draft.pdf"), "wb") as f:
        f.write(make_pdf_bytes("Offshore Services Agreement", "R. Mehta", "Draft agreement - Offshore-77 Holdings"))
    set_time(p("contract_draft.pdf"), at(11.0))

    make_chrome_history(p("History")); set_time(p("History"), at(15.1))
    make_auth_log(p("auth.log")); set_time(p("auth.log"), at(16))

    # Deleted files on the USB image
    del_jpg = io.BytesIO(); photo(seed=5, w=320, h=240).save(del_jpg, "JPEG")
    del_png = io.BytesIO(); photo(seed=6, w=200, h=150).save(del_png, "PNG")
    deleted = {
        "jpg": del_jpg.getvalue(),
        "pdf": make_pdf_bytes("Transfer Instructions", "R. Mehta", "Wire 1,200,000 to OFFSHORE-77"),
        "png": del_png.getvalue(),
        "zip": make_zip_bytes({"ledger_full.csv": LEDGER * 50}),
    }
    make_disk_image(p("usb_drive.img"), deleted)
    set_time(p("usb_drive.img"), at(14.3))

    # Hash set of known-bad files (as an agency's database would provide)
    with open(os.path.join(os.path.dirname(out_dir.rstrip(os.sep)) or ".", "known_bad.txt"), "w") as f:
        f.write("# Known-bad hash set (sample)\n")
        f.write(f"{hashlib.sha256(exe).hexdigest()} ShredPro anti-forensics tool\n")
        f.write(f"{hashlib.md5(b'nothing').hexdigest()} unrelated sample\n")
    info["files"] = sorted(os.listdir(out_dir))
    return info


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "evidence"))
    a = ap.parse_args()
    i = main(a.out)
    print(f"Created {len(i['files'])} evidence files in {a.out}:")
    for name in i["files"]:
        print("   ", name)
    print(f"Hash set: {os.path.join(os.path.dirname(a.out.rstrip(os.sep)), 'known_bad.txt')}")
