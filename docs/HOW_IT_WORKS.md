# How TraceLedger Works

This guide explains, without code, how TraceLedger does its job. Each part is described with an everyday comparison, so you can follow what happens even if you have never studied computing or forensics.

It assumes you know roughly what a file, a folder and a web browser are. Nothing else.

---

## 1. The big picture

Think of TraceLedger as a careful evidence room in a police station:

- Every item that comes in is **measured and sealed** before anyone looks at it.
- Every person who handles an item **signs a logbook**.
- Each item is **examined on a copy**, never on the original.
- The findings are **written up** in a report that anyone can check against the logbook and the sealed items.

TraceLedger does each of these things in software. The rest of this guide explains how.

---

## 2. Fingerprints: proving a file hasn't changed

**The comparison:** a fingerprint is like a person's fingerprint. Two different people are unlikely to share one, and a single person's fingerprint never changes.

**What happens:** when a file is added to a case, TraceLedger reads every byte of it and runs a calculation over the whole file. The result is a short string of letters and numbers. TraceLedger calculates three of these at once, using three different methods (MD5, SHA-1 and SHA-256), so that a match is very hard to fake.

**Why it works:** the calculation is designed so that changing even one byte of the file gives a completely different result. Adding a comma to a document, or changing one pixel in a photo, produces a new fingerprint.

**What you do with it:** later, you (or anyone else) can calculate the fingerprint again. If it matches the one recorded when the file was added, the file is identical to the original. If it doesn't match, the file has been changed.

**What it can't tell you:** a matching fingerprint proves the file is unchanged. It doesn't say what the file means or who made it.

---

## 3. The audit log: a chain that breaks if anyone tampers with it

**The comparison:** imagine a logbook where each page is glued to the page before it, and each page also has a stamp that depends on everything written on the page before. Tear out a page, change a word, or swap two pages, and the glue and stamps stop matching. Anyone checking the book sees exactly where the damage is.

**What happens:** every action in a case, such as creating the case, adding evidence, running a check or making a report, is written as one new line in the audit log. Each line includes:

- what happened, when, and by whom
- a fingerprint of the line before it

And each line's own fingerprint is calculated from its contents, including the one before it.

**Checking it:** TraceLedger goes through the log from the first line. For each line, it recalculates the fingerprint and checks that it links to the one before. Three kinds of damage can show up:

- **An edited line:** its recalculated fingerprint no longer matches the stored one.
- **A deleted line:** the next line no longer links to the line before it.
- **A reordered line:** the links break in the same way.

**Why it works:** changing one line changes its fingerprint. The next line's stored link then points to the old fingerprint, so the break is detected. To hide a change, someone would have to recalculate every line after it, and that would leave a visible record of the change anyway.

**The demonstration on the website** lets you do exactly this: change an entry, delete one, and watch the break appear.

---

## 4. Passwords: keeping a case private

**The comparison:** a password is like a combination lock whose combination is never written down. Instead, TraceLedger keeps a special kind of scrambled record that only the right combination can reproduce.

**What happens:** when a case is created, TraceLedger:

1. chooses a random extra ingredient, called a *salt*, that is unique to this case
2. mixes the password with the salt and runs a deliberately slow calculation, repeated hundreds of thousands of times
3. stores only the salt and the final result

The password itself is never saved.

**Checking it:** when someone types a password, TraceLedger repeats the same steps with the stored salt and compares the result. If they match, the password is right.

**Why it's slow on purpose:** a guesser has to repeat that slow calculation for every password they try. One guess takes a fraction of a second, but a million guesses would take a long time.

**What it doesn't do:** the password stops TraceLedger from opening the case. It doesn't scramble the files in the case folder. Anyone who can open the folder directly can still read them.

---

## 5. Reading the first bytes: finding a file's real type

**The comparison:** a file is like a parcel. Its label, the file name, says what is inside, but the label can be wrong. The packing slip, the first few bytes of the file, is much harder to change without the file breaking.

**What happens:** almost every file type begins with a fixed sequence of bytes. For example, a JPEG picture starts with a particular pattern that identifies it as a JPEG. A PDF starts with the letters `%PDF`. TraceLedger reads these first bytes and compares them with the file's name.

**Why it catches disguises:** a program renamed to `holiday_photo.jpg` still starts with the bytes of a program. Those bytes don't match a picture's name, so TraceLedger reports a mismatch and shows the real type.

**A useful detail:** Word and Excel files are themselves packed as ZIP archives, so they start with ZIP's bytes. That's normal. TraceLedger knows this and doesn't flag them.

---

## 6. Finding deleted files: searching the raw disk

**The comparison:** deleting a file is like removing a book's entry from a library catalogue. The book is still on the shelf until someone else puts another book in its place.

**What happens:** when a file is deleted, the computer forgets where it is but usually doesn't erase its contents. A disk image is a complete copy of the disk, with no catalogue. TraceLedger reads through it looking for the markers that mark the start and end of common file types:

- a JPEG starts with a particular opening marker and ends with a closing marker
- a PNG has a recognisable ending
- a PDF ends with the words `%%EOF`
- a ZIP ends with a fixed block of information

When it finds a start marker, it copies everything up to the matching end marker into a new file. It then opens the new file to check that it's valid.

**Why it works:** the markers are fixed by the file formats, so they can be found without the disk's catalogue.

**The limit:** this assumes a file is stored in one continuous piece. If a file was split into pieces across the disk, only the first piece is usually recovered, so it may be incomplete. Don't assume a recovered file is complete until it has been checked.

---

## 7. Hidden data at the end of a file

**The comparison:** imagine a letter in an envelope, and someone slips a second letter in after the envelope's flap has been sealed. The envelope still looks normal, but there's something extra at the back.

**What happens:** a picture file has a known ending. TraceLedger finds that real ending and checks what comes after it. Anything after the end is extra data. If that extra data starts with the recognisable bytes of another file type, such as a ZIP archive, TraceLedger reports it.

**Why it matters:** this is a common trick. The picture still opens normally, so nobody suspects it.

---

## 8. Hidden messages in pixels: a statistical check

**The comparison:** imagine a painting where every colour is made of many tiny dots. Someone changes the very last dot of each colour, a change too small for the eye to notice. Across a whole painting, these changes leave a pattern in how the colours are distributed.

**What happens:** a digital picture stores each colour as a number. The lowest-value digit of each number can be changed to hide a message, and the picture still looks the same. Natural pictures have colour numbers that are unevenly spread. Hidden messages tend to even that spread out.

TraceLedger counts how often each pair of neighbouring colour values appears, and checks how evenly the pairs are spread. A score close to 1 means the pattern looks like hidden data.

**Why it's only a clue:** some ordinary pictures, such as computer-generated images with flat colours, can also look even. The score is a reason to look more closely, not proof that a message exists.

---

## 9. Browser history: reading the diary

**The comparison:** a browser keeps a diary of every page you've visited, when you visited it, and what you downloaded. It stores this diary in a small database file on your computer.

**What happens:** TraceLedger opens a copy of that diary in read-only mode, so it can't change the original. It reads each visit and download, then picks out search terms from the web addresses of search engines, which contain the words that were searched for.

**Why the times need care:** each browser records time in its own way. Chrome counts time from 1601, and Firefox counts in a different unit. TraceLedger converts every time into the same standard, so visits from different sources can be compared.

---

## 10. Logs: the security guard's notebook

**The comparison:** a building's security guard writes down every door opening, every failed key attempt and every new key issued. The log is only useful if someone reads it for patterns.

**What happens:** TraceLedger reads a computer's login records line by line. Each line has a time, a result and often an address where the attempt came from. TraceLedger counts the failed attempts from each address.

**Patterns it looks for:**

- **Brute force:** many failed attempts from one address. The default threshold is five.
- **Possible compromise:** a successful login from an address that was just brute-forcing the system. This is the most worrying pattern.
- **New accounts and cleared logs:** these are often used to hide activity.

**A detail to remember:** traditional Linux login logs don't record the year, so you need to tell TraceLedger which year the logs are from. Otherwise the times can be misread.

---

## 11. The timeline: putting everything in order

**The comparison:** imagine several witnesses each giving their own account, with their own clocks. Once the clocks are corrected, you can line up their statements to see what happened first.

**What happens:** TraceLedger gathers time-stamped events from three sources:

- **Files:** when each file was last modified, read, changed or created
- **Browser:** visits and downloads
- **Logs:** logins, failures and account changes

It converts every time into the same standard, then sorts all the events into one list.

**Why it matters:** the order of events often explains the story. A search for "how to hide files", followed by a copy to a USB drive and a login from an unknown address, tells a clear sequence that no single source would show.

**Caution:** file times can change when a file is copied or opened, which is one reason analysts work on copies of evidence.

---

## 12. The case folder: everything in one place

**The comparison:** a case folder is like a single file box, with a label on the outside and everything for that investigation inside.

**What's inside:**

- **Case details:** the case ID, investigator and creation time, plus the password's scrambled record.
- **Evidence:** the list of files, with their fingerprints.
- **Results:** what each check found.
- **Audit log:** the chain of recorded actions.
- **Copies:** any files uploaded to the case, and any files recovered from disk images.
- **Reports and the timeline:** the finished outputs.

Deleting a case removes this box and everything in it. A separate record of the deletion is kept in the cases folder, outside the box.

---

## 13. How a full scan runs

When you click **Run all modules**, TraceLedger works through the checks in this order:

1. **Fingerprints:** every file is measured and sealed.
2. **File types:** each file's real type is compared with its name.
3. **Metadata:** hidden details, such as camera, date and location, are read.
4. **Hidden data:** pictures are checked for extra data and hidden messages.
5. **Deleted files:** disk images are searched for recoverable files.
6. **Browser and logs:** history databases and login logs are read and analysed.
7. **Timeline:** all the events are sorted into one list.

Each step adds its results to the case folder, so you can return to them later without running the scan again.

---

## 14. Summary

| Question | How TraceLedger answers it | The everyday idea |
|---|---|---|
| Has the file changed? | Fingerprints | A person's fingerprint |
| Was the record altered? | A linked audit log | A logbook where each page is glued to the one before |
| Is the case private? | A salted, slow password check | A combination lock whose combination isn't written down |
| Is the file what its name says? | Reading the first bytes | Checking the packing slip, not the label |
| Can deleted files come back? | Searching for start and end markers | A book still on the shelf after its catalogue entry is removed |
| Is something hidden at the end? | Checking what follows a file's real ending | A second letter slipped in after the envelope is sealed |
| Is a message hidden in pixels? | A statistical score | Tiny changes that leave a pattern across a painting |
| What did someone look for? | Reading browser history | Reading a diary |
| Is there a pattern of attack? | Counting failures by address | A guard's notebook |
| What happened, and in what order? | A sorted timeline | Lining up witnesses' statements |

---

## 15. What TraceLedger can't do

- It can't tell you who did something. It shows what the evidence contains, and people decide what it means.
- It can't recover every deleted file. Files stored in pieces are often only partly recovered.
- Its hidden-message check is a clue, not proof.
- It can't protect files from someone who has direct access to the case folder. Keep case folders on an encrypted disk.

Understanding these limits is part of using the tool well.
