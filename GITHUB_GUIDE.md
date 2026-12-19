# How to Put TraceLedger on GitHub

This guide is for beginners. It takes you from an empty computer account to a TraceLedger project on GitHub, step by step.

**GitHub** is a website where code is stored and shared. Putting your project there means you have a backup, others can see it, and you can connect it to Vercel later.

You will need:
- a GitHub account (free)
- the TraceLedger zip file
- about 20 minutes

---

## Part 1: Create a GitHub account

1. Go to **github.com**.
2. Click **Sign up**.
3. Enter your email, a password and a username. Your username appears in your project's web address, so choose it carefully.
4. Check your email and enter the code GitHub sends you.

You're now signed in.

---

## Part 2: Create an empty repository

A **repository** (or "repo") is a project folder on GitHub.

1. Once signed in, click the **+** button at the top right and choose **New repository**.
2. Fill in:
   - **Repository name:** `traceledger`
   - **Description:** `Digital forensics investigation toolkit`
   - **Visibility:** choose **Public** if others should see it, or **Private** if only you should.
   - **Do not** tick "Add a README file", "Add .gitignore" or "Choose a license". Leave them all unticked, because your project already has these files.
3. Click **Create repository**.

You'll see a page with instructions. Keep it open.

---

## Part 3: Upload your project (the easy way)

This method needs no extra software. It's the best choice for a first upload.

1. Unzip **TraceLedger.zip** on your computer. You'll get a folder called `traceledger`.
2. Open that folder. You should see files such as `traceledger.py`, `web.py`, `README.md`, `USER_MANUAL.md` and the `showcase` folder.
3. On your GitHub repository page, click **uploading an existing file**. It's in the link text near the top of the page.
4. Drag **everything inside the `traceledger` folder** into the browser window. Drag the files and folders themselves, not the folder around them.
5. Wait for the upload to finish.
6. Scroll down to **Commit changes**. Type a short message such as `First version of TraceLedger`.
7. Click **Commit changes**.

Your project is now on GitHub. Refresh the page to see it.

### Check before you finish

Make sure these are **not** uploaded:
- a `cases` folder
- a `samples\evidence` folder
- any `.zip` file
- any `__pycache__` or `venv` folder

These contain case data or generated files, and they shouldn't be shared. The `.gitignore` file already excludes them, but the website upload doesn't always respect it, so check the list.

If you uploaded any of them by mistake, click the file on GitHub, click the trash icon, then **Commit changes**.

---

## Part 4: Use the command line (optional, for later updates)

Once you're comfortable, you can send updates from PowerShell. You'll need **Git**, which is free from **git-scm.com**. Install it, accepting the default options, then close and reopen PowerShell.

In PowerShell, from inside your `traceledger` folder:

```powershell
git init
git add .
git commit -m "First version of TraceLedger"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/traceledger.git
git push -u origin main
```

Replace `YOUR-USERNAME` with your GitHub username.

The first time you run `git push`, a window asks you to sign in to GitHub. Follow the prompts.

**To send a change later**, from the same folder:

```powershell
git add .
git commit -m "Describe what you changed"
git push
```

---

## Part 5: Understand what you see on GitHub

| Item | What it is |
|---|---|
| **README.md** | The front page of your project. GitHub shows it automatically. |
| **USER_MANUAL.md** | The full guide for using TraceLedger. |
| **traceledger.py** | The command-line tool. |
| **web.py** | The dashboard. |
| **forensics** folder | The analysis code. |
| **showcase** folder | The web page you can put on Vercel. |
| **tests** folder | Automatic tests. |
| **.gitignore** | A list of files Git should never upload. |

---

## Part 6: Connect to Vercel (optional)

Once the project is on GitHub, you can publish the showcase page:

1. Go to **vercel.com** and sign in with your GitHub account.
2. Click **Add New → Project**.
3. Choose **traceledger** and click **Import**.
4. Set **Root Directory** to `showcase`.
5. Click **Deploy**.

You'll get a public web address. Every time you update GitHub, Vercel updates the page automatically.

---

## Common problems

| Problem | What to do |
|---|---|
| "Repository not found" when pushing | Check that the address matches your username and repository name exactly. |
| A sign-in window doesn't appear | Install Git Credential Manager, which comes with Git for Windows, or sign in at github.com in your browser first. |
| "git is not recognised" | Close and reopen PowerShell after installing Git. |
| Uploaded a secret or case file by mistake | Delete it on GitHub and commit. Tell the owner of the data if it was real evidence. Deleted files can still be seen in the repository history, so a private repository is safer while you're learning. |
| Upload is too big | GitHub limits single files to 100 MB. Don't upload evidence or disk images. |

---

## Safety reminders

- **Keep real evidence out of GitHub.** Case folders, disk images and personal data should never be uploaded.
- **Use a private repository** if the project contains anything you're not ready to share.
- **Never type your GitHub password into a file.** Use the sign-in window that Git shows.
