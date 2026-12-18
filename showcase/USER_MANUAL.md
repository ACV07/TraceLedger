# TraceLedger Showcase: User Manual

This page presents the results of TraceLedger, a digital forensics toolkit, on a fictitious demo case called **Operation Ghost Ledger**. It shows what the toolkit finds, step by step, and lets you try two parts of it in your browser.

The page is for **viewing and demonstration only**. It does not analyse your own computer, and it does not upload anything.

---

## 1. Opening the page

Open the page's web address in any modern browser, such as Chrome, Edge, Firefox or Safari. It works on a computer, tablet or phone.

It can also be opened offline by double-clicking `index.html`. Without internet access, the text uses a standard system font instead of the usual one, but everything else works.

The page follows your device's setting for light or dark mode.

---

## 2. Reading the page

The page is divided into sections. Use the bar under the title to jump to any of them:

| Section | What it shows |
|---|---|
| **Evidence** | The 12 files in the case, each with its size and SHA-256 fingerprint. Known-bad files are marked. |
| **File checks** | Which files have a false extension, and the real type of each one. Also the metadata found in the photo and documents, including the suspect's name and a GPS location. |
| **Hidden data** | A photo with a ZIP archive hidden after its end, and a picture with a message hidden in its pixel values, with a score showing how likely that is. |
| **Recovery** | Four deleted files recovered from a USB image, shown on a bar that represents the disk. |
| **Browser** | Search terms in the order they were made, the downloads, and the most visited sites. |
| **Logs** | Alerts from the Linux login log: a brute-force attack, a successful login after it, and a new account. |
| **Chain of custody** | A live demonstration of the audit log (explained in section 3). |
| **Try a file** | A file checker you can use on any file of your own (explained in section 4). |
| **Run it** | The commands to recreate this exact case on a computer. |

### The headline figures

The top of the page gives six key numbers: evidence files, disguised files, files with hidden data, deleted files recovered, high or critical alerts, and known-bad tools found.

### The timeline

The timeline shows the incident in date order. Its left part covers the night of 14 November, and its right part covers the evening of 14 and 15 November. The axis is broken between them to skip the quiet hours.

- Circles are log events, and red circles are failed logins.
- Squares are file events.
- Numbered markers link to the list of seven key events beside the timeline.

On a computer, hover over any mark to see its details. The list beside the timeline gives the time and a short description of each key event.

---

## 3. The chain-of-custody demonstration

This section shows how TraceLedger detects tampering. The log below is the audit trail of the demo case. Every entry includes a fingerprint of the entry before it, and the page recalculates these fingerprints in your browser.

To try it:

1. Choose an entry in the **Entry** list.
2. Click **Alter its details** to change that entry's contents. The verdict changes to show the tampering, and the broken entry is highlighted in red.
3. Click **Delete it** to remove the entry. The chain breaks at that point.
4. Click **Restore log** to return to the original, intact log.

The verdict line at the top of the section always states the result, for example "✔ 9 entries verified, chain intact" or "✘ Tampering detected at entry 4".

Your changes exist only in your browser. Reloading the page restores the original log.

---

## 4. Checking a file of your own

Use this section to see what TraceLedger would report about a file.

1. Drag a file onto the dashed box, or click the box to choose a file from your computer.
2. The results appear beside it:
   - **Real type:** the file's type, read from its first bytes.
   - **Check:** whether the file extension matches that type. A mismatch is shown in red.
   - **SHA-256** and **SHA-1:** the file's fingerprints.
   - **Evidence:** whether the file matches one of the demo case's files.
   - **Known-bad:** whether it matches the known-bad list.

**Your file is not uploaded.** The page reads it inside your browser and then discards it. Nothing is sent to any server.

Large files may take a few seconds to process.

---

## 5. Copying the commands

In the **Run it** section, click **Copy commands**. The commands are copied to your clipboard, ready to paste into a terminal. If copying is blocked by your browser, select the text manually.

The commands are explained in the TraceLedger user manual, which is in the project repository.

---

## 6. Things to keep in mind

- **The case is fictitious.** The names, IP addresses and events are invented for demonstration. The IP addresses are from ranges reserved for documentation.
- **The page doesn't change.** It shows one fixed set of results. It does not connect to, or analyse, any real case.
- **Tooltips need a mouse.** Some hover details in the timeline aren't available on touch screens. The key-event list beside the timeline gives the same information.
- **Changes are temporary.** Edits made in the chain-of-custody section are lost when the page is reloaded.

---

## 7. Troubleshooting

| Problem | What to do |
|---|---|
| A section looks empty | Reload the page. If it's still empty, try a different browser. |
| The timeline is blank | Make the window wider, then reload. The timeline redraws when the window size changes. |
| The text uses a plain font | This happens offline or when the font service is blocked. The page is still complete. |
| The file checker says "Could not read that file" | The file may be too large, or your browser may have blocked it. Try a smaller file. |
| The buttons don't respond | Make sure JavaScript is enabled in your browser. |

---

## 8. About TraceLedger

TraceLedger is a digital forensics toolkit that runs on your own computer. It is used to examine evidence, check that files haven't been altered, recover deleted files, read browser and log histories, build timelines and produce reports. Its findings should be verified by a qualified examiner before being relied on.

Use it only on evidence you are authorised to examine.
