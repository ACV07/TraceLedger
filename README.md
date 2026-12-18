# TraceLedger – Digital Forensics Investigation Toolkit

A Python toolkit that brings the core steps of a digital forensic investigation into one place:
evidence integrity, file analysis, deleted-file recovery, hidden-data detection, browser and log
forensics, timeline reconstruction, and court-style reporting, all tied to a case with a
**tamper-evident chain-of-custody log**.

It has two interfaces over the same engine:
- a **command-line tool** (`traceledger.py`)
- a **web dashboard** (`web.py`, Flask)

---

## Features

| Module | What it does | Forensic purpose |
|---|---|---|
| **Case management** | Password-protected cases, evidence register, hash-chained audit log, case deletion | Chain of custody; only people with the password can open a case; any edit/deletion of the log is detected |
| **Hashing** | MD5 / SHA-1 / SHA-256 in one pass, verification, hash-set matching | Prove evidence is unaltered; flag known-bad files |
| **File signatures** | Reads magic bytes (30+ types) and compares them with the extension | Finds disguised files (e.g. `.exe` renamed to `.jpg`) |
| **Metadata** | Filesystem MAC times, EXIF (camera, GPS → map link), PDF & Office properties | Who created a file, on what device, when and where |
| **File carving** | Recovers JPEG, PNG, GIF, PDF and ZIP/DOCX from raw disk images | Recovers deleted files without the filesystem |
| **Steganography** | Data appended after EOF markers; LSB chi-square attack on PNG/BMP | Finds data hidden inside innocent-looking files |
| **Browser forensics** | Chrome/Edge/Firefox history, downloads, search terms, top domains | Reconstructs online activity (DB opened read-only) |
| **Log analysis** | Linux `auth.log` and Windows Security `.evtx` | Brute force, compromise, privilege escalation, new accounts, log clearing |
| **Timeline** | MACB file events merged with browser and log events, CSV export | "What happened when" across all sources |
| **Reporting** | Self-contained HTML and paginated PDF report | Presentable findings with hashes and the audit trail |

## Architecture

```
            ┌──────────────┐     ┌──────────────┐
            │  traceledger.py CLI │     │ web.py Flask │
            └──────┬───────┘     └──────┬───────┘
                   └────────┬───────────┘
                   forensics/pipeline.py   (orchestration, records results in case)
                            │
   ┌────────┬───────────┬───┴──────┬─────────┬────────┬───────┬──────────┐
 hashing signatures  metadata  carving   stego  browser  logs   timeline
                            │
                    forensics/case.py  ──► case.json + audit.log (hash chain)
                            │
                    forensics/report.py ──► report.html / report.pdf
```

Each module is independent and usable on its own. The pipeline only decides what to run and stores the results.

## Installation

```bash
python -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt
```
Needs Python 3.10+. Works on Windows, Linux and macOS.

## Quick start (demo in 1 minute)

```bash
# 1. Create a synthetic evidence set ("Operation Ghost Ledger")
python samples/make_samples.py

# 2. Open a case
python traceledger.py case new --case cases/C001 --id C001 --investigator "Your Name" --password "choose-a-long-password" \
       --description "Suspected theft of financial records"

# 3. Run every module over the evidence
python traceledger.py scan --case cases/C001 samples/evidence --hashset samples/known_bad.txt --year 2026

# 4. Generate the reports and check the chain of custody
python traceledger.py report --case cases/C001
python traceledger.py audit  --case cases/C001
```

Or use the dashboard:
```bash
python web.py        # open http://127.0.0.1:5000
```

### What the demo should find
The sample evidence has planted artefacts that the toolkit should detect:
- `holiday_photo.jpg` is really an executable, and it matches the known-bad hash set
- `notes.txt` is really a ZIP containing a ledger
- `IMG_2041.jpg` has iPhone EXIF data with GPS coordinates
- `cat.jpg` has a ZIP appended after the image data
- `wallpaper.png` has a message hidden in its least-significant bits
- `usb_drive.img` holds 4 deleted files (JPEG, PDF, PNG, ZIP) to carve
- `History` shows searches like *"how to hide files inside images"* and a shredder download
- `auth.log` shows a brute-force attack, then a successful login, `sudo cat /etc/shadow` and a backdoor account
- `Q3_vendor_payments.docx` and `contract_draft.pdf` name the suspect in their metadata

## Showcase page

`showcase/index.html` is a single, self-contained web page presenting the demo case results: the incident timeline, each module's findings, a live chain-of-custody tamper demo and an in-browser file checker. It is static, so it can be deployed as-is to GitHub Pages, Netlify or Vercel, or simply opened in a browser.

## Command reference

```
python traceledger.py case new|info|delete --case DIR [--id ID --investigator NAME] [--password PW] [--yes]
python traceledger.py scan            --case DIR PATH [--hashset FILE] [--year YYYY]
python traceledger.py hash      [--case DIR] PATH [--hashset FILE]
python traceledger.py verify    [--case DIR] FILE --hash HASH
python traceledger.py signatures[--case DIR] PATH [--suspicious]
python traceledger.py metadata  [--case DIR] PATH
python traceledger.py carve     [--case DIR] IMAGE [--out DIR] [--types JPEG PDF ...]
python traceledger.py browser   [--case DIR] HISTORY_DB
python traceledger.py logs      [--case DIR] auth.log|Security.evtx [--year YYYY] [--threshold N]
python traceledger.py stego     [--case DIR] PATH
python traceledger.py timeline  [--case DIR] [PATH] [--start ISO] [--end ISO] [--csv FILE]
python traceledger.py report    --case DIR [--format html|pdf|both]
python traceledger.py audit     --case DIR
```
Add `--json` to any command for machine-readable output. Without `--case`, a command only prints its results.

**Where to find real artefacts**
- Chrome history: `%LOCALAPPDATA%\Google\Chrome\User Data\Default\History`
- Edge history: `%LOCALAPPDATA%\Microsoft\Edge\User Data\Default\History`
- Firefox history: `%APPDATA%\Mozilla\Firefox\Profiles\<profile>\places.sqlite`
- Windows logs: `C:\Windows\System32\winevt\Logs\Security.evtx` (needs admin; copy it first)
- Linux logs: `/var/log/auth.log` (Debian/Ubuntu) or `/var/log/secure` (RHEL)
- Disk images: create one with `dd if=/dev/sdX of=usb.img bs=4M` or FTK Imager (raw/dd format)

## Case passwords and deletion

Every case is created with a password (at least 8 characters). The command line asks for it when you
don't pass `--password`, and the dashboard asks for it before showing a case.

- **Who can open a case:** only someone who enters the correct password. The dashboard's case list shows
  only case IDs for locked cases, not investigators, dates or evidence counts.
- **How it is stored:** only a salted PBKDF2-SHA256 hash (600,000 iterations) is saved in `case.json`.
  The password itself is never written to disk.
- **Dashboard sessions:** a browser unlocks a case once and stays unlocked until it locks the case,
  deletes it, or the dashboard is restarted.
- **Deleting a case:** the case page has a *Delete this case* section that needs the password and the
  case ID typed again. On the command line, use `traceledger.py case delete --case DIR`, which asks for the
  password and a typed confirmation (or `--yes` in scripts). Deletion removes the whole case folder,
  including its audit log. A line recording the deletion is appended to `deletions.log` in the cases folder.

**Limit to know about:** the password is an access gate for the toolkit, not encryption. Anyone with direct
access to the case folder can still read its files. For data at rest, keep case folders on an encrypted disk.

## Forensic principles followed

1. **Integrity:** evidence is hashed on registration, and `verify` re-checks it at any time.
2. **Non-modification:** SQLite evidence is opened with `mode=ro&immutable=1`, and carving writes only to the case folder.
3. **Chain of custody:** every action is logged with time, examiner and OS user. Each log entry contains the SHA-256 of the previous one, so a modified, deleted or reordered entry breaks the chain.
4. **Reproducibility:** results are stored as JSON in `case.json`, so the reports can be regenerated at any time.

## Tests

```bash
python -m pytest -q
```
There are 23 tests. They cover known hash vectors, tamper detection in evidence and in the audit log, every detection module, a full scan with both reports, password protection (wrong and missing passwords, no plaintext storage, locked-case listings), deletion, and the web dashboard (locked access, unlocking, delete confirmation, path-traversal check).

## Limitations (good to state in your report)

- Carving assumes files are stored in one contiguous block. Fragmented files are recovered only partly.
- The LSB chi-square test is a statistical indicator. It is strongest when a large part of the image carries hidden data, and it can be fooled by unusual synthetic images.
- Syslog lines have no year (pass `--year`), and their times are the host's local time.
- File MAC times depend on the OS and filesystem. Copying evidence can change access times, so work on a forensic image.
- This is an educational and analysis toolkit. It does not replace validated commercial tools in court.

## Future scope

- Parsing NTFS/FAT/ext4 directly with `pytsk3`, to list deleted entries and read unallocated space
- Windows Registry analysis (USB device history, recently used files, autoruns)
- Memory forensics with Volatility 3 integration
- Mobile artefacts (Android SQLite databases, WhatsApp backups)
- Machine-learning anomaly detection on timelines
- Multi-user access with role-based permissions and digital signatures on reports

## Project structure

```
traceledger/
├── traceledger.py                 CLI
├── web.py                  Flask dashboard
├── forensics/
│   ├── case.py             case + hash-chained audit log
│   ├── hashing.py          hashing, verification, hash sets
│   ├── signatures.py       magic-number analysis
│   ├── metadata.py         EXIF/GPS, PDF, Office, filesystem
│   ├── carving.py          header/footer file carving
│   ├── stego.py            appended data + LSB chi-square
│   ├── browser.py          Chrome/Edge/Firefox
│   ├── logs.py             auth.log + EVTX
│   ├── timeline.py         MACB timeline
│   ├── report.py           HTML/PDF reports
│   ├── pipeline.py         orchestration
│   └── utils.py
├── samples/make_samples.py demo evidence generator
├── showcase/index.html     deployable results page
├── tests/test_toolkit.py
└── requirements.txt
```
