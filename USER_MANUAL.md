# TraceLedger User Manual

**Version 2.0.0**

TraceLedger is a Digital Forensics Investigation Toolkit. It brings the main steps of a digital forensic examination into one place: checking evidence is unchanged, spotting disguised files, recovering deleted files, finding hidden data, reading browser and log history, building a timeline, and producing a report.

Every investigation is kept in a **password-protected case** with a tamper-evident audit log, so you can show what was done, by whom and when.

You can use TraceLedger in two ways:

- **Dashboard:** a web page that runs on your own computer. Best for most users.
- **Command line:** the `traceledger.py` command. Best for scripting and repeatable runs.

Both use the same engine and store results in the same case folders.

> **Use it only on evidence you are authorised to examine.** TraceLedger is an analysis aid. Its findings should be checked by a qualified examiner before they are relied on in any legal or disciplinary matter.

---

## Contents

1. [Requirements](#1-requirements)
2. [Installation](#2-installation)
3. [Quick start: your first case in 10 minutes](#3-quick-start-your-first-case-in-10-minutes)
4. [Working with the dashboard](#4-working-with-the-dashboard)
5. [Working with the command line](#5-working-with-the-command-line)
6. [What each module does](#6-what-each-module-does)
7. [Reading the results](#7-reading-the-results)
8. [Reports](#8-reports)
9. [Passwords, locking and deleting cases](#9-passwords-locking-and-deleting-cases)
10. [Chain of custody (audit log)](#10-chain-of-custody-audit-log)
11. [Where to find real evidence](#11-where-to-find-real-evidence)
12. [Troubleshooting](#12-troubleshooting)
13. [Limitations](#13-limitations)
14. [Glossary](#14-glossary)

---

## 1. Requirements

- **Python 3.10 or newer.** Check with `python --version`.
- **Windows 10/11, macOS or Linux.** The steps below include Windows PowerShell.
- A few hundred MB of free disk space for case folders. Disk images can be much larger.
- No internet connection is needed once the packages are installed.

## 2. Installation

Extract the project zip to a folder you can write to, such as `Documents`. **Do not extract it into `C:\Windows\System32`** or other system folders, because Windows will refuse to create files there.

### Windows (PowerShell)

Open PowerShell and move into the project folder. Replace the path with your own:

```powershell
cd C:\Users\YourName\Documents\traceledger
```

Check that the folder is correct. You should see `traceledger.py`, `web.py` and `requirements.txt`:

```powershell
dir
```

Install the required packages:

```powershell
pip install -r requirements.txt
```

If `python` is not recognised, try `py` instead, for example `py traceledger.py --help`.

### macOS or Linux

```bash
cd ~/Documents/traceledger
pip install -r requirements.txt
```

### Optional: virtual environment

A virtual environment keeps the packages separate from the rest of your computer. It is optional.

```powershell
py -m venv venv
venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

If PowerShell blocks the activation script, run this once and try again:

```powershell
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
```

### Check the installation

```powershell
python -m pytest -q
```

All tests should pass. If you don't have pytest, skip this step.

---

## 3. Quick start: your first case in 10 minutes

This walkthrough uses the built-in sample evidence, so you can see every feature without real data.

**Step 1. Create the sample evidence.** From the project folder:

```powershell
python samples\make_samples.py
```

This creates a `samples\evidence` folder with 12 fictitious files and a `samples\known_bad.txt` list.

**Step 2. Start the dashboard.**

```powershell
python web.py
```

You will see `TraceLedger dashboard on http://127.0.0.1:5000`. Leave this window open while you work. Closing it stops the dashboard.

**Step 3. Open the dashboard.** In your browser, go to **http://127.0.0.1:5000**.

**Step 4. Create a case.** On the home page, fill in the **New case** form:

- **Case ID:** for example `CASE-2026-001`. Letters, digits, `-`, `_` and `.` only.
- **Investigator:** your name.
- **Case password:** at least 8 characters. Write it down somewhere safe.
- **Repeat the password.**

Click **Create case**. You are taken straight into the case.

**Step 5. Run a full scan.** In the **Full scan** box on the case page:

- **Evidence file or folder:** the full path to `samples\evidence`, for example
  `C:\Users\YourName\Documents\traceledger\samples\evidence`
- **Known-file hash set:** the full path to `samples\known_bad.txt`
- **Year for syslog timestamps:** `2026`

Click **Run all modules**. The scan takes a few seconds. The page reloads with the results.

**Step 6. Read the results.** The **Executive summary** lists the main findings. Scroll down for each module's details. Red rows are the items most worth checking.

**Step 7. Create a report.** Click **HTML report** or **PDF report** at the top of the case page.

You have now run a complete investigation. The sections below explain each part in more detail.

---

## 4. Working with the dashboard

### 4.1 The home page

The home page lists your cases.

- A **locked** case shows only its ID and "(password required)". Its investigator, dates and evidence count are hidden until you unlock it.
- An **unlocked** case, or one from before passwords were introduced, shows its investigator, creation date and number of evidence items.

Click a case ID to open it. If the case is locked, you will be asked for its password.

### 4.2 The case page

The top of the case page shows four boxes:

| Box | Meaning |
|---|---|
| **Evidence items** | Number of files registered in the case |
| **Modules run** | Number of analysis steps completed |
| **Audit log** | ✔ means the chain of custody is intact; ✘ means it has been altered |
| **Buttons** | Create an HTML or PDF report, or lock the case |

Below that are the action cards:

- **Full scan:** runs every module on a file or folder.
- **Run a single module:** runs one module, for example only hashing or only the browser check.
- **Upload evidence:** copies files from your computer into the case, then hashes them.

At the bottom are the results, one section per module, and a **Delete this case** section.

### 4.3 Uploading evidence

Use **Upload evidence** when you want the case to keep its own copy of the files:

1. Click **Choose Files** and select one or more files.
2. Leave **run full scan after upload** ticked to analyse them straight away, or untick it to just hash them.
3. Click **Upload**.

Uploaded files are stored in the case folder under `evidence\`. Their names are cleaned up for safety, and a number is added if a name already exists.

### 4.4 Running a single module

The **Run a single module** card runs one step. Choose a module from the list and enter the path to the file or folder it should work on. The modules are described in [section 6](#6-what-each-module-does).

### 4.5 Messages at the top of the page

Green messages report success. Red messages report a problem, such as a wrong password, a path that does not exist, or a case ID that does not match. Messages appear once and then disappear when you reload the page.

---

## 5. Working with the command line

Run commands from the project folder. Every command that works on a case takes `--case` followed by the case folder.

If you leave out `--password`, TraceLedger asks for it. Pass `--password` only in scripts, because a password typed on the command line can remain in your shell history.

### 5.1 Common commands

```powershell
# Create a case (asks for a password twice)
python traceledger.py case new --case cases\CASE-1 --id CASE-1 --investigator "Your Name"

# Show a case summary (asks for the password)
python traceledger.py case info --case cases\CASE-1

# Run every module over a folder
python traceledger.py scan --case cases\CASE-1 samples\evidence --hashset samples\known_bad.txt --year 2026

# Create the HTML and PDF reports
python traceledger.py report --case cases\CASE-1

# Check the audit log is intact
python traceledger.py audit --case cases\CASE-1

# Delete a case (asks for the password and for the case ID to be typed again)
python traceledger.py case delete --case cases\CASE-1
```

### 5.2 Single-purpose commands

These can be used with or without a case. Without `--case`, they print results but save nothing.

```powershell
python traceledger.py hash samples\evidence                 # MD5, SHA-1 and SHA-256 of every file
python traceledger.py verify FILE --hash SHA256VALUE        # check a file matches a known hash
python traceledger.py signatures samples\evidence --suspicious
python traceledger.py metadata samples\IMG_2041.jpg         # camera, date and GPS data
python traceledger.py carve samples\evidence\usb_drive.img --out recovered
python traceledger.py browser samples\evidence\History      # Chrome, Edge or Firefox history
python traceledger.py logs samples\evidence\auth.log --year 2026
python traceledger.py stego samples\evidence                # hidden-data checks
python traceledger.py timeline samples\evidence --start 2026-11-14 --end 2026-11-15 --csv timeline.csv
```

### 5.3 Options

| Option | Used with | Meaning |
|---|---|---|
| `--case FOLDER` | most commands | The case folder to record results in |
| `--password TEXT` | commands that open a case | The case password (prompted if omitted) |
| `--json` | most commands | Print raw JSON, for scripts |
| `--hashset FILE` | `scan`, `hash` | A list of known hashes to flag |
| `--year YYYY` | `scan`, `logs` | Year for log lines that don't include one |
| `--threshold N` | `scan`, `logs` | Failed logins from one address that count as a brute-force attack (default 5) |
| `--suspicious` | `signatures` | Show only problem files |
| `--out FOLDER` | `carve` | Where to save recovered files, when not using a case |
| `--types JPEG PNG ...` | `carve` | Only recover the listed file types |
| `--start` / `--end` | `timeline` | Limit the timeline to a date range (`2026-11-14` or `2026-11-14T09:00:00`) |
| `--csv FILE` | `timeline` | Also save the timeline as a spreadsheet-ready CSV |
| `--format html\|pdf\|both` | `report` | Which report to create (default both) |
| `--yes` | `case delete` | Delete without the typed confirmation (use with care) |

### 5.4 Exit codes

For scripting, TraceLedger returns:

- `0`: success
- `1`: an error, such as a wrong password or a missing folder
- `2`: a check failed, such as a hash mismatch or a broken audit chain

---

## 6. What each module does

| Module | What it checks | Why it matters |
|---|---|---|
| **Hashing** | Computes MD5, SHA-1 and SHA-256 for every file and registers the files as evidence | Proves later that the files have not changed |
| **Known-file matching** | Compares hashes with a list of known files | Flags files already identified as harmful or unwanted |
| **File signatures** | Reads the first bytes of each file to find its real type | Finds files disguised with a false extension, such as an `.exe` named `.jpg` |
| **Metadata** | Reads camera, software, author, date and GPS data from photos, PDFs and Office documents | Shows who made a file, on what device, when and where |
| **Carving** | Searches a raw disk image for JPEG, PNG, GIF, PDF and ZIP files | Recovers deleted files that the file system no longer lists |
| **Hidden data** | Looks for data appended after the end of a picture, and for messages hidden in pixel values | Finds information concealed inside ordinary-looking files |
| **Browser history** | Reads visits, downloads and search terms from Chrome, Edge and Firefox | Shows what someone searched for and downloaded, and when |
| **Log analysis** | Reads Linux `auth.log` files and Windows Security `.evtx` logs | Finds brute-force attacks, successful logins after them, new accounts and cleared logs |
| **Timeline** | Puts file, browser and log events in date order | Reconstructs what happened and when |
| **Reports** | Builds the HTML and PDF reports | Gives a readable summary with hashes and the audit trail |

The scan runs the modules in this order: hashing, signatures, metadata, hidden data, carving, browser and log checks, then the timeline.

---

## 7. Reading the results

### 7.1 Colours and labels

- **Red rows** and labels such as `MISMATCH`, `HIGH`, `CRITICAL` or `LIKELY` need attention.
- **Yellow rows** such as `NO-SIGNATURE` or `MEDIUM` are worth a look.
- **Green** means the check passed, for example an intact audit log.

### 7.2 Important terms

- **Mismatch:** the file's content does not match its extension. The true type is shown.
- **Brute force:** many failed logins from the same address in a short time. The threshold is set with `--threshold`.
- **Possible compromise:** a successful login from an address that was brute-forcing the system.
- **Valid (carved file):** the recovered file opens correctly. A damaged file may still be partly useful.
- **LSB score:** a number from 0 to 1 estimating the chance that a picture has a message hidden in its lowest bits. Scores above 0.95 are reported as likely. This is a statistical indication, not proof.

### 7.3 Timeline times

All timeline times are in UTC. Syslog lines have no year, so use `--year` to set it. Local times are shown as the logs recorded them.

---

## 8. Reports

Reports are saved in the case folder:

- `report_<case ID>.html`: opens in any browser. Use it for quick review.
- `report_<case ID>.pdf`: a printable document in landscape, suitable for filing or sharing.

Each report contains:

- case information and the audit-log status
- an executive summary of the main findings
- the evidence register with SHA-256 and MD5 hashes
- a section for each module that was run
- the full chain-of-custody log

Creating a report is itself recorded in the audit log.

---

## 9. Passwords, locking and deleting cases

### 9.1 Passwords

- Every case needs a password of at least 8 characters. It is chosen when the case is created.
- The password is never stored. TraceLedger keeps only a salted, slow-to-compute hash of it, so the password cannot be read back from the case file.
- **If the password is lost, the case cannot be opened or deleted with TraceLedger.** Keep a record of it somewhere secure.

### 9.2 Unlocking and locking

- In the dashboard, a locked case asks for its password when you open it. Once unlocked, it stays open in that browser until you click **Lock case** or close the dashboard.
- Wrong passwords are slowed by a one-second pause to discourage guessing.

### 9.3 Deleting a case

Deleting a case permanently removes its folder, including the evidence copies, findings, reports and audit log. **It cannot be undone.**

- **Dashboard:** scroll to **Delete this case** on the case page. Enter the password, then type the case ID exactly to confirm.
- **Command line:** `python traceledger.py case delete --case FOLDER`. You will be asked for the password and for the case ID.

A line recording the deletion (time, case ID, investigator and the operating-system user who deleted it) is saved to `deletions.log` in the cases folder. That log is not deleted with the case, so there remains a record that the case existed.

**Before deleting a case, make sure any reports you need have been saved elsewhere.**

---

## 10. Chain of custody (audit log)

Every action in a case is written to `audit.log` in the case folder. This includes creating the case, adding evidence, running modules, creating reports and deleting files.

Each entry includes a fingerprint of the entry before it. If anyone edits, removes or reorders an entry, the chain breaks and TraceLedger reports the exact entry affected.

To check the log:

- **Dashboard:** the **Audit log** box on the case page shows ✔ or ✘. Click **Audit log** to see every entry.
- **Command line:** `python traceledger.py audit --case FOLDER`

**Note:** the audit log lives inside the case folder. Deleting the case deletes its audit log too, which is why the deletion is recorded separately.

---

## 11. Where to find real evidence

These are the usual locations on Windows, Linux and macOS. Work on a **copy**, never on the original device, to avoid changing it.

| Evidence | Location |
|---|---|
| Chrome history | `%LOCALAPPDATA%\Google\Chrome\User Data\Default\History` |
| Edge history | `%LOCALAPPDATA%\Microsoft\Edge\User Data\Default\History` |
| Firefox history | `%APPDATA%\Mozilla\Firefox\Profiles\<profile>\places.sqlite` |
| Windows security log | `C:\Windows\System32\winevt\Logs\Security.evtx` (needs administrator rights; copy it first) |
| Linux login log | `/var/log/auth.log` (Debian, Ubuntu) or `/var/log/secure` (Red Hat, Fedora) |
| Disk image | Create one with `dd` on Linux, or with FTK Imager (raw/dd format) on Windows |

Copying evidence can change access times on the original. For court-grade work, use a write-blocker and a verified forensic image.

---

## 12. Troubleshooting

| Message or problem | Cause and fix |
|---|---|
| `Could not open requirements file: No such file or directory` | You are in the wrong folder. Run `cd` to the TraceLedger folder and check it with `dir`. |
| `Access is denied` when creating `venv` | You are in `C:\Windows\System32`. Move to your Documents folder first. |
| `can't open file ... web.py` | Same cause: wrong folder. |
| `ERR_CONNECTION_REFUSED` at `127.0.0.1:5000` | The dashboard isn't running. Start it with `python web.py` and keep that window open. |
| `TraceLedger` header still shows an old name | The dashboard is running old code. Press Ctrl+C, start it again, then reload with Ctrl+F5. |
| `access denied: ... password` | The password is wrong or missing. |
| `path not found` | The path you typed doesn't exist. Check the spelling, or copy the path from File Explorer's address bar. |
| `a case password is required` | You ran a case command in a script without `--password`. |
| Module shows `Error` in red | Read the message after it. Common causes are a file that is in use by another program, or a file of a type the module doesn't support. |
| PDF report fails | Check that the reportlab package is installed: `pip install -r requirements.txt`. |
| `.evtx` logs are skipped | Install `python-evtx` with `pip install python-evtx`. |
| `python` is not recognised | Use `py` in its place. The Microsoft Store version of Python can also cause this. |
| Results look out of date | Results are saved in the case. Run the module again to refresh them. |

If none of these help, note the exact message shown, the command or button you used, and your Python version (`python --version`), then report the problem.

---

## 13. Limitations

- **Carving assumes files are stored in one continuous block.** Fragmented files are only partly recovered.
- **Hidden-data detection is statistical.** It can miss well-hidden data and can flag unusual images that contain nothing hidden.
- **Syslog lines have no year.** Use `--year` to set it.
- **Time zones:** timestamps may need adjusting to match the device's local time.
- **Password protection is an access gate, not encryption.** Anyone with direct access to the case folder can read its files. Keep case folders on an encrypted disk.
- **This is an analysis aid, not a court-accepted forensic suite.** Verify important findings with validated tools and a qualified examiner.

---

## 14. Glossary

- **Case:** a folder holding one investigation: evidence, findings, reports and the audit log.
- **Carving:** recovering files from raw data by recognising their headers and endings.
- **Chain of custody:** a record showing who handled the evidence, what was done and when.
- **EXIF:** information stored by cameras and phones inside a photo, such as the device, date and GPS location.
- **Hash:** a fixed-length fingerprint of a file. Any change to the file changes the hash.
- **Hash set:** a list of known hashes, for example of known harmful files.
- **MACB times:** the four file times kept by a file system: modified, accessed, changed and created (born).
- **Magic bytes (file signature):** the first few bytes of a file, which identify its real type.
- **Steganography:** hiding information inside another file, such as a picture.
- **Write-blocker:** a device that stops any changes being written to an original drive while it is examined.
