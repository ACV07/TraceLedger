# TraceLedger: Why Use It and How to Use It

This is a simple guide for beginners. For every command and option, see the [user manual](../USER_MANUAL.md).

---

## Part 1: Why use TraceLedger

When someone is investigating a computer, a phone or a set of files, they need to answer a few questions:

- Has this file been changed?
- Is this file really what its name says?
- Was anything deleted, and can it be recovered?
- What did someone search for, download or log in to, and when?

TraceLedger answers these questions in one place, and it records every step it takes.

**You should use it because:**

- **It's free and open.** You can read how it works, and you don't need to pay for a licence.
- **It keeps evidence safe.** Every file gets a fingerprint when it's added, so you can prove later that it hasn't changed.
- **It shows its work.** Every action is logged, so someone else can check what you did.
- **It's easy to start.** You can try it on sample data in about ten minutes, with no setup beyond installing Python.
- **It covers the main jobs.** One tool handles file checks, deleted-file recovery, hidden data, browser history, logs, timelines and reports.
- **It protects cases.** Each case has a password, so only the people you give it to can open it.

**Use it for:** learning digital forensics, a first look at a set of files, checking whether a file is harmful, or building a clear report for others to read.

**Don't rely on it alone for:** a court case or a formal investigation. Check its findings with a qualified examiner and, where required, with a validated professional tool.

---

## Part 2: How to use it

### Step 1: Start the dashboard

In PowerShell, from the `traceledger` folder:

```powershell
pip install -r requirements.txt
python web.py
```

Open **http://127.0.0.1:5000** in your browser. Keep the PowerShell window open while you work.

**Why:** the dashboard is the easiest way to use TraceLedger. It shows everything on one page.

### Step 2: Create a case

On the home page, fill in the **New case** form:

- **Case ID:** a name such as `CASE-001`.
- **Investigator:** your name.
- **Password:** at least 8 characters. Write it down somewhere safe.

Click **Create case**.

**Why:** a case keeps one investigation together. The password keeps it private. Without the password, no one can open the case, and TraceLedger cannot open it for you.

### Step 3: Add your evidence

You can add evidence in two ways:

- **Upload:** use the **Upload evidence** card to choose files. TraceLedger copies them into the case.
- **Point to a folder:** type the full path to a folder in the **Full scan** card.

**Why:** TraceLedger creates a fingerprint of each file as it's added. That fingerprint is your proof that the file hasn't changed.

### Step 4: Run a full scan

In the **Full scan** card, enter the evidence path. If you have a list of known files, enter its path in **Known-file hash set**. Then click **Run all modules**.

**Why:** the scan runs every check at once: file types, metadata, hidden data, deleted files, browser history, logs and the timeline. You don't need to remember each check.

### Step 5: Read the results

Start with the **Executive summary** at the top of the case page. It lists the main findings in plain sentences.

Then look at each section:

- **Red** rows need attention first.
- **Yellow** rows are worth a look.
- **Green** means the check passed.

**Why:** the summary tells you where to look. The sections show the detail behind each finding.

### Step 6: Check the audit log

Look at the **Audit log** box on the case page. A tick means the record of your work is intact. A cross means something has been changed.

**Why:** a report is only as trustworthy as the record behind it.

### Step 7: Create a report

Click **HTML report** to view it in a browser, or **PDF report** to print or share it.

**Why:** the report is what other people will read. It contains the findings, the evidence fingerprints, the timeline and the audit log, so they can check your work.

### Step 8: Lock or delete the case when you're done

- **Lock case** closes the case in your browser. You'll need the password to open it again.
- **Delete this case** permanently removes the case folder. It asks for the password and the case ID.

**Why:** locking keeps the case private. Deleting is for cases you no longer need. Save your reports first, because they're deleted with the case.

---

## Part 3: Quick tips

- **Work on copies.** Don't run TraceLedger on the only copy of a device.
- **Keep real evidence off GitHub and public websites.**
- **Use only evidence you have permission to examine.**
- **Write down your password.** Lost passwords cannot be recovered.
- **Try the sample data first.** Run `python samples\make_samples.py` to create practice files.

---

## Part 4: Where to go next

- **[User manual](../USER_MANUAL.md):** every feature and command.
- **[Why and how it works](WHY_AND_HOW.md):** a longer explanation of how an investigation is structured.
- **[Showcase guide](../showcase/USER_MANUAL.md):** how to use the online demonstration.
- **[GitHub guide](../GITHUB_GUIDE.md):** how to publish the project.
