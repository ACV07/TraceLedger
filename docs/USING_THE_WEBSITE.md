# Using the TraceLedger Website

**Website:** https://traceledger-navy.vercel.app/

This guide explains why you would visit the TraceLedger website, and how to get the most from it. No installation is needed. You only need a web browser.

---

## Part 1: Why visit the website

TraceLedger is a toolkit for digital forensics, which is the work of finding, checking and explaining evidence from computers, phones and other digital devices.

The website lets you see what that work looks like **without installing anything**. It shows a complete, fictitious investigation called *Operation Ghost Ledger*, and explains each finding as you go.

**Visit it to:**

- **Understand the process.** See the steps an investigation takes, from the first file check to the final timeline.
- **Learn what the results mean.** Each section explains what was found and why it matters.
- **Try two features yourself.** Test how the chain-of-custody check detects tampering, and check your own file in the browser.
- **Show others.** It's a clear, shareable example for a class, a presentation or a project review.

**Important:** the website shows a demonstration. It doesn't analyse your own computer or any real case. Don't upload real evidence to it.

---

## Part 2: How to use it

### Step 1: Open the page

Go to **https://traceledger-navy.vercel.app/** in any modern browser. It also works on a phone or tablet.

Start at the top. The headline numbers summarise the investigation: 12 evidence files, 2 disguised files, 2 files with hidden data, 4 deleted files recovered, several high-priority alerts, and 1 known harmful tool.

### Step 2: Follow the navigation bar

Under the title is a bar with short links. Click any of them to jump to that part of the investigation:

| Link | What you'll learn |
|---|---|
| **Evidence** | Which files were collected, and how each one is fingerprinted so it can be proven unchanged |
| **File checks** | How a file's name can lie about its type, and what the metadata reveals about its author and location |
| **Hidden data** | How information can be concealed inside a picture |
| **Recovery** | How deleted files can still be recovered from a disk |
| **Browser** | What the suspect searched for and downloaded, and in what order |
| **Logs** | How repeated failed logins followed by a success point to an attack |
| **Chain of custody** | How the audit log detects tampering (try it, see step 3) |
| **Try a file** | A checker you can use on your own file (see step 4) |
| **Run it** | The commands to run the full toolkit on your own computer |

### Step 3: Read the timeline

The timeline shows the incident in date order. Circles are log events, squares are file events, and numbered markers link to the seven key events listed beside it.

**On a computer,** hover over a mark to see its details. The list beside the timeline gives the same information on any device.

**Why it matters:** the order of events often tells the story. A search for "how to hide files" that happens before a copy to a USB drive means something quite different from the same events in reverse.

### Step 4: Try the chain-of-custody check

1. In the **Chain of custody** section, choose an entry from the **Entry** list.
2. Click **Alter its details**. The verdict changes to show tampering, and the altered entry turns red.
3. Click **Delete it** to remove an entry. The chain breaks at that point.
4. Click **Restore log** to return to the original.

**Why it matters:** this is how TraceLedger proves that evidence hasn't been changed. Any edit breaks the chain, and the exact point of change is shown.

Your changes exist only in your browser. Reloading the page restores the original log.

### Step 5: Check a file of your own

1. In the **Try a file** section, drag a file onto the dashed box, or click the box and choose one.
2. Read the results:
   - **Real type:** the file's true type, read from its first bytes.
   - **Check:** whether its extension matches that type. A mismatch is shown in red.
   - **SHA-256 and SHA-1:** the file's fingerprints.
   - **Evidence and known-bad:** whether the file matches the demo case or a list of known harmful files.

**Your file is not uploaded.** It's read inside your browser, and nothing is sent to the website.

**Why it matters:** the fingerprint is what proves two copies of a file are identical, and the extension check catches disguised files.

### Step 6: Copy the commands

In the **Run it** section, click **Copy commands**. Paste them into a terminal to recreate the whole case on your own computer.

---

## Part 3: Good practice

- **Use the website for learning and demonstration only.**
- **Don't upload real evidence,** personal data or confidential files to any website.
- **Use only evidence you have permission to examine.**
- **For real investigations,** run TraceLedger on your own computer, with a password-protected case, and have a qualified examiner check the results.

---

## Part 4: Troubleshooting

| Problem | What to do |
|---|---|
| The page shows "Cases" and a "New case" form | You're on the wrong version of the site. Ask the owner to set the project's Root Directory to `showcase` and redeploy. |
| The timeline is blank | Make the window wider and reload. |
| The text uses a plain font | This happens if the font service is blocked. The page still works. |
| The file checker says it can't read the file | The file may be very large. Try a smaller one. |
| Buttons don't respond | Make sure JavaScript is turned on in your browser. |

---

## Part 5: Where to go next

- **[How to use TraceLedger and why](HOW_TO_USE.md):** the full dashboard workflow, for working on your own computer.
- **[Why and how investigations work](WHY_AND_HOW.md):** a longer explanation of the forensic process.
- **[User manual](../USER_MANUAL.md):** every feature and command.
