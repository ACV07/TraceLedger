# Why and How TraceLedger Is Used

This document explains, in plain language, what TraceLedger is for, who uses it, and how a typical investigation works from start to finish. It's written for students, examiners, reviewers and anyone else who is new to digital forensics.

For installation and commands, see the [user manual](../USER_MANUAL.md).

---

## 1. The problem TraceLedger solves

Almost every crime, dispute or policy breach now leaves digital traces: files on a laptop, a photo taken on a phone, a web search, a login to a server, a USB drive that was plugged in.

Those traces are useful only if they can be trusted. A digital investigator has to answer questions such as:

- **Has the evidence been changed since it was collected?**
- **What is this file really, when its name says something different?**
- **What was deleted, and can it be recovered?**
- **Is anything hidden inside an ordinary-looking file?**
- **What happened, in what order, and who did it?**
- **Can I show every step I took, so someone else can check it?**

Professional tools answer these questions, but they are expensive and often hard to learn. TraceLedger brings the same core checks into one free, open toolkit, and keeps a record of every step.

---

## 2. Why it matters

Digital evidence is easy to damage. Opening a file can change its date. Copying a drive can overwrite a deleted file. A careless step can make evidence unusable.

Investigations therefore rely on three principles:

1. **Integrity:** prove that the evidence has not changed. TraceLedger calculates fingerprints (hashes) of every file when it is added to a case. Any later change, even one byte, produces a different fingerprint.
2. **Non-destructive analysis:** look without changing the original. TraceLedger opens browser databases in read-only mode, and it works on copies of disk images.
3. **Accountability:** show who did what and when. Every action in a case is recorded in an audit log, and each entry is linked to the one before it. If someone edits or removes an entry, the chain breaks, and TraceLedger reports it.

These principles are what make evidence credible in a court, an internal disciplinary process or a report to a regulator.

---

## 3. Who uses it

- **Students** learning digital forensics, who need a working example of the techniques.
- **Examiners** doing a first-pass review of evidence before using specialist tools.
- **Security teams** checking whether a suspicious file, login or download is harmful.
- **Lecturers and reviewers** looking for a clear demonstration of how an investigation is structured.

TraceLedger is an analysis aid. It does not replace validated commercial forensic software, and its results should be checked by a qualified examiner before they are relied on.

---

## 4. The investigation, step by step

This is how a typical case moves through TraceLedger. Each step answers one of the questions from section 1.

### Step 1. Open a case

Every investigation starts with a **case**: a protected folder that holds the evidence, the results, the reports and the audit log.

- Give the case an ID, your name and a password of at least 8 characters.
- The password keeps the case private. Only someone who knows it can open the case.

**Why:** a case keeps everything about one investigation together, so nothing gets mixed up with another.

### Step 2. Register the evidence

Add the files to the case, either by pointing TraceLedger at a folder or by uploading them.

TraceLedger calculates three fingerprints for each file (MD5, SHA-1 and SHA-256) and records them with the time and examiner.

**Why:** these fingerprints are the proof that the evidence has not changed. Later, anyone can recalculate them and compare the results.

### Step 3. Check the file types

Files are checked by their first few bytes, not by their names. TraceLedger reports any file whose extension does not match its real type.

**Why:** people hide harmful programs by giving them harmless names, such as an executable called `holiday_photo.jpg`. This check finds them.

### Step 4. Compare with known files

If you have a list of known harmful or known harmless files, TraceLedger compares each file's fingerprint against the list.

**Why:** it quickly sets aside files that are known to be harmless and highlights files that are known to be harmful.

### Step 5. Read the metadata

TraceLedger reads hidden information stored inside files, such as the device that took a photo, its date, the author of a document and, where present, the GPS location.

**Why:** metadata often shows who made a file, on which device and where, even when the visible content says nothing about it.

### Step 6. Look for hidden data

TraceLedger checks for data concealed inside ordinary files: a ZIP archive appended to a picture, or a message hidden in the lowest bits of a picture's pixels.

**Why:** hidden data is a common way of moving information out of an organisation or hiding it from a search.

### Step 7. Recover deleted files

Deleting a file usually removes only its entry in the file system. The data often remains on the disk until it is overwritten. TraceLedger searches a disk image for the signatures of common file types, such as JPEG, PNG, PDF and ZIP, and recovers what it finds.

**Why:** deleted files are often the most important evidence, and recovery shows what someone tried to hide.

### Step 8. Read the browser and log history

TraceLedger reads the search terms, downloads and visited sites from Chrome, Edge and Firefox. It also reads Linux login logs and Windows security logs, and flags patterns such as repeated failed logins followed by a successful one, a new account, or a cleared log.

**Why:** this shows what someone was looking for, what they downloaded and whether a system was accessed without permission.

### Step 9. Build a timeline

TraceLedger puts file, browser and log events into date order.

**Why:** a timeline shows the sequence of events. Often the order matters more than any single event: a search for "how to hide files" that comes before a copy to a USB drive tells a very different story from the same events in the opposite order.

### Step 10. Produce the report

TraceLedger creates an HTML or PDF report with the case details, the evidence list with its fingerprints, the findings from each module, the timeline and the full audit log.

**Why:** the report lets someone who was not part of the investigation understand what was found and check how it was found.

### Step 11. Verify the audit log

Before the report is shared, check that the audit log is intact. TraceLedger shows a tick when it is, and a cross with the exact point of change when it is not.

**Why:** a report is only as trustworthy as the record behind it.

---

## 5. Reading a result

Results are coloured to help you decide where to look first:

- **Red** means the item needs attention: a disguised file, a known harmful file, a likely hidden message, a brute-force attack.
- **Yellow** means worth a look: a file without a recognisable signature, or a medium-level alert.
- **Green** means the check passed.

A coloured result is a lead, not a conclusion. Always confirm it before acting on it.

---

## 6. What TraceLedger does not do

To use it well, it helps to know its limits:

- **It does not prove who committed an offence.** It shows what the evidence contains. Linking that evidence to a person is a separate, human judgement.
- **It does not encrypt case folders.** The password stops TraceLedger from opening a case, but anyone with direct access to the folder can read its files. Keep case folders on an encrypted disk.
- **It does not recover fragmented files completely.** Recovery assumes each file is stored in one continuous block.
- **Its hidden-data check is statistical.** It can miss well-hidden data, and it can flag unusual images that contain nothing hidden.
- **It is not accepted as court-grade on its own.** Verify important findings with validated tools, and follow the rules of your jurisdiction or organisation.

---

## 7. Using it responsibly

Digital forensics affects people's privacy, reputation and livelihood. Please follow these principles:

- **Only examine evidence you are authorised to examine.** Get written permission from the owner, or the appropriate legal authority.
- **Work on copies.** Never run analysis on the only copy of an original device.
- **Limit what you look at.** Examine only what the investigation requires.
- **Record what you did.** The audit log does this for you, so don't remove or edit it.
- **Keep real evidence out of public places.** Case folders and disk images should never be uploaded to GitHub or shared online.
- **Remember the people involved.** Behind every file there may be a person who is innocent.

---

## 8. A short example

A company suspects that an employee has copied financial records to a USB drive.

1. The examiner opens a case and registers the employee's laptop copy, with its fingerprints.
2. The file check finds a program named `holiday_photo.jpg` that is actually an executable. Its fingerprint matches a list of known file-shredding tools.
3. The browser history shows searches such as "how to hide files inside images" and "usb copy without leaving trace", followed by a download of the shredding tool.
4. The log file shows repeated failed logins from one address, then a successful one, then the creation of a new account.
5. The timeline puts these events in order, and the deleted files recovered from the USB drive show what was copied.
6. The examiner checks each finding against the source, verifies the audit log, and produces a report for the investigation team.

The report does not decide the outcome. It gives the team clear, checkable facts, and the decision rests with the people responsible for it.

---

## 9. Where to go next

- **[User manual](../USER_MANUAL.md):** how to install and use every feature.
- **[Showcase manual](../showcase/USER_MANUAL.md):** how to use the online demonstration.
- **[GitHub guide](../GITHUB_GUIDE.md):** how to publish the project.
- **README:** a summary of the project for developers.

Good investigations are careful, patient and honest. TraceLedger is designed to support those qualities by keeping the evidence intact, the steps recorded and the results open to checking.
