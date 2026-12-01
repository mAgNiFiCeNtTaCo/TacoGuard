<p align="center">
  <img src="tacoguard/web/static/icon.png" width="96" height="96" alt="TacoGuard's shield">
</p>

<h1 align="center">TacoGuard</h1>

<p align="center">
  <b>A free second opinion next to Microsoft Defender, for Windows 11.</b><br>
  Open-source scanners, real-time protection and ransomware safety copies, in a window of its own.
</p>

<p align="center">
  <a href="https://github.com/mAgNiFiCeNtTaCo/TacoGuard/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/mAgNiFiCeNtTaCo/TacoGuard?label=download&color=1f5fae"></a>
  <a href="LICENSE"><img alt="Licence" src="https://img.shields.io/github/license/mAgNiFiCeNtTaCo/TacoGuard?color=green"></a>
</p>

<p align="center">
  <a href="#getting-started">Download and install</a> ·
  <a href="#what-it-does">What it does</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="CHANGELOG.md">What's new</a>
</p>

<picture>
  <source media="(prefers-color-scheme: light)" srcset="assets/screenshots/home-light.png">
  <img alt="TacoGuard's Home page: You're protected, with tiles for real-time protection, websites, safety copies and updates" src="assets/screenshots/home-dark.png">
</picture>

TacoGuard works next to Microsoft Defender, not instead of it. Defender keeps protecting the PC
all the time; TacoGuard adds other open sources of signatures and rules, watches for ransomware,
and checks what you download and run.

TacoGuard never turns off, weakens or changes Microsoft Defender or any Windows security setting,
and never uploads your files.

## At a glance

| | |
|---|---|
| **Scanning** | ClamAV, YARA Forge rules and the EMBER2024 machine-learning model, inside zip, 7z and rar archives too; MalwareBazaar's fingerprint list with a free abuse.ch key |
| **Real-time protection** | New downloads and programs checked as they appear; malware paused until you decide |
| **Ransomware** | Hidden decoy files raise the alarm, and safety copies of your documents and pictures let you put them back |
| **Websites** | An optional browser add-on warns about phishing and malware pages; with a free abuse.ch key, malware sites are blocked in every browser through the hosts file |
| **Also watches** | New start-up entries, programs started in ways malware uses, USB sticks, programs with updates waiting |
| **You decide** | Nothing is quarantined or deleted by itself; every result says which rule matched and how sure it is |
| **Cost** | Free and open source (Apache-2.0); no TacoGuard account, no ads, and nothing about you is sent anywhere |

## Screenshots

| Protection | Scan |
|---|---|
| <img src="assets/screenshots/protection.png" alt="The Protection page: each real-time part with its state"> | <img src="assets/screenshots/scan.png" alt="The Scan page: quick scan, full scan, choose what to scan, recent scans"> |
| **Settings** | **Home (light)** |
| <img src="assets/screenshots/settings.png" alt="Settings, in sections: real-time protection, scans, websites, abuse.ch, updates, app, about"> | <img src="assets/screenshots/home-light.png" alt="The Home page in light colours"> |

The pictures show a real copy's status; the scan history and alerts in them are examples, and the
user name in paths is made up. The window follows Windows' light or dark setting.

## What it does

- **Scans a file, a folder or a whole drive** when you ask. Each file is checked four ways:
  - against lists of known-bad files (by SHA-256 hash),
  - with **ClamAV**, the open-source virus scanner from Cisco Talos, and its signatures,
  - with **YARA rules** from YARA Forge, a curated collection of open rule sets,
  - with a **machine-learning score** for Windows programs (.exe, .dll), from the EMBER2024
    research model. A score on its own can make a file *suspicious*, never *malware*.
- **Looks inside zip, 7z and rar archives**, down to 3 archives deep. It stops on archives built to
  blow up when unpacked ("zip bombs") and tells you which ones it could not fully check.
  Password-protected archives are reported, not guessed at.
- **Says why** for every result: which rule or signature matched, who wrote it, and how sure it is.
  Only strong matches are called *malware*. Weaker ones are called *suspicious*, because game mods,
  trainers, admin tools and packed programs set them off now and then.
- **Signed programs:** if a program carries a valid digital signature from its maker (Windows checks
  it, offline), a weak match on it is set aside with a note and a strong one is shown as
  *suspicious*, never hidden; you can turn this off in Settings.
- **Quarantine:** when you choose to, a file is moved into an encrypted store where it cannot run,
  with its original place, hash and the reason. You can restore it or delete it for good from the
  page. TacoGuard never deletes anything by itself.
- **Trusted list:** trust a file (by its hash) or a whole folder. When you say a result is
  "not a threat", TacoGuard remembers it and won't flag that file again.
- **Learns from you, and only from you:** when you mark 3 different files caught by the same rule
  as "not a threat", that rule counts for less from then on (you can undo it in Settings). The
  machine-learning score and exact known-bad matches are never softened this way. A file
  you confirm as a threat goes on your own known-bad list, so copies of it are caught anywhere.
  TacoGuard never trains on your files and never sends them anywhere.
- **Keeps itself up to date** while it runs: at start and every 4 hours it fetches new ClamAV
  signatures, YARA rules and TacoGuard's own signed packages. Every download is checked before
  use; a broken or tampered update is refused and the last good set stays. Without internet it
  keeps working with what it has.
- **Updates itself only when you say so:** when a new TacoGuard version is out, the page offers it.
  It installs only after you click, checks it again, and goes back to the old version by itself
  if the new one doesn't start.


### Real-time protection

While TacoGuard runs, a small background checker (the "guard") watches as things happen:

- **New and changed files** in Downloads (yours, and a `Downloads` folder at the top of any drive),
  Desktop, Documents and your Startup folder are checked once they finish writing. Half-finished
  downloads are left alone until the browser finishes them.
- **Newly started programs** are checked once (unchanged programs are remembered). A program with a
  strong "malware" result is **paused** (frozen, not closed) and the Protection page asks what to
  do: **Resume**, **End it** or **Quarantine**. A "suspicious" program is only reported.
- **Ransomware decoys:** a few hidden, ordinary-looking files (a budget, a scan, a receipt) sit in
  Documents, Desktop, Pictures and Downloads. Nobody has a reason to change them; ransomware
  rewrites everything it finds. When one changes, or many files are scrambled at once, TacoGuard
  pauses the programs that were writing heavily at that moment and asks you. A program you know
  (a game, a download, a backup) just needs **Resume**. Decoys never go into OneDrive, and they are
  removed when you switch this off.
- **Start-up entries:** TacoGuard notes what starts with Windows (Run keys, Startup folders,
  scheduled tasks, services and a few rarer places) and tells you about anything new, with the
  program it starts checked. Entries in your own account can be undone (and put back) from the
  page; system-wide ones need administrator rights, so the page says where Windows lets you change
  them.
- **Controlled folder access:** the Protection page explains Windows Security's own ransomware
  protection and opens it for you. TacoGuard only reads that setting, never changes it.
- **How programs behave:** TacoGuard looks at how each new program was started and reports the
  tricks malware uses: a document that starts PowerShell, a hidden PowerShell that downloads and
  runs something, a script started out of a zip file or the Downloads folder, a Windows tool
  fetching code from the internet, a program removing Windows' restore copies (what ransomware
  does first), a program named like a document (`invoice.pdf.exe`) or like a Windows system
  program in the wrong folder, and a command that switches Windows Defender's protection off.
  It reports and explains; it never blocks or ends a program, because several of these tools are
  Windows' own and a rule can be wrong. A program that starts and ends within half a second can be
  missed.
- **Safety copies (ransomware rollback):** TacoGuard keeps a copy of the documents and pictures
  in Documents, Desktop and Pictures (up to 25 MB each and 2 GB together unless you change it; not
  OneDrive, which keeps its own versions). A changed file is copied again once it has been quiet
  for a minute and still looks like its type; a file that suddenly doesn't (a scrambled .docx) keeps
  its last good copy. On the Protection page, **Look for damaged files** lists the files that were
  scrambled or renamed away, and **Put back** restores them. The damaged version is moved aside,
  never deleted, and nothing is put back by itself. Ordinary programs running as you can't change
  or delete the copies (Windows refuses); a program with administrator rights still could. Copies
  stay on this PC in TacoGuard's data folder.

TacoGuard never quarantines or deletes anything by itself: it pauses, reports and waits for you.
Alerts also show as Windows notifications when notifications are switched on in Windows' settings.


### Bad websites

- **Lists:** TacoGuard downloads a list of active phishing sites (Phishing.Database, free) and, once
  you add your own free abuse.ch key in Settings, URLhaus's list of sites that spread malware.
- **Blocking in every browser:** press **Block in every browser** and Windows asks for administrator
  permission. TacoGuard then writes its own marked section into Windows' `hosts` file, which sends
  each listed malware site (URLhaus) to nowhere (0.0.0.0). The long phishing list stays out of the
  hosts file, and the section never has more than 2,000 lines: a hosts file with 100,000 lines made
  Windows slow to get on the network after a restart. The first time, the prompt shows "Windows PowerShell": TacoGuard
  installs a small helper into `C:\Program Files\TacoGuard`, a folder only administrators can change,
  and later updates run that helper (one prompt, at most once a week, or when you click). Lines in
  the hosts file that aren't TacoGuard's stay as they are, and you can take the block out any time
  (Settings, or `python -m tacoguard hosts remove`). A long section written by a version before
  0.4.5 is pointed out on the page; one click (and one prompt) shrinks it. Sites you trust go on the "never block" list.
- **Noticing:** where Windows lets a normal account read its list of recently looked-up sites,
  TacoGuard also tells you when your PC looked up a listed site. It never pauses a program for that:
  other sites can share the same address. (Some Windows versions keep that list for administrators;
  there TacoGuard can't notice visits, and your browser's own phishing protection is what covers
  phishing sites.)

### Browser add-on

The folder `browser-extension` (TacoGuard also copies it into its data folder) holds a small add-on
for Chrome, Edge, Brave and Firefox. Before a page shows, it asks TacoGuard on your own PC whether
the site's name is on the phishing or malware list and shows a warning page if it is, with **Go
back** and **Open it anyway**. Only the site's name is asked, it goes to `127.0.0.1` (this PC) and
nowhere else, and TacoGuard doesn't write it down. This is how the long phishing list is used
without slowing Windows down. The add-on isn't in the browsers' stores yet: you load it yourself
(4 steps, in the folder's README), and the browser may remind you that it runs in developer mode.
If TacoGuard isn't running, pages load as usual.

### More

- **MalwareBazaar's list, offline** (with your abuse.ch key): the SHA-256 fingerprints of every
  file in MalwareBazaar's collection (over a million) are kept on this PC (the whole list at most
  once a day, new additions every few hours), so any scan or real-time check notices a file that
  is in the collection without asking anyone. On its own that makes a file **suspicious**, not
  malware: the collection also holds harmless files that malware brought along. The lookup above
  then tells whether MalwareBazaar knows it under a malware name. A file with a valid digital
  signature is not counted.
- **Timed quick scan:** once a week (or every day, or never) TacoGuard scans the places malware
  usually lands: Downloads, Desktop, Documents, temporary files and your start-up folder. It runs
  only while TacoGuard is running (it adds no Windows scheduled task), waits for Game mode and a
  running scan to end, and waits up to a day for the charger on a laptop. **Quick scan** on the Scan
  page does the same at once; **Full scan** checks every hard drive.
- **USB sticks:** when one is plugged in, TacoGuard scans it (or asks first, or does nothing: your
  choice in Settings).
- **Outdated programs:** once a day TacoGuard asks Windows' own package tool (winget) which
  installed programs have a newer version and lists them on the Protection page, with browsers,
  PDF readers, archive tools and other favourites of attackers first. It never installs anything.
- **MalwareBazaar lookup** (with your abuse.ch key): for a file TacoGuard flagged, its fingerprint
  (SHA-256) is looked up on MalwareBazaar, never the file or its name. A file listed there under a
  malware name and without a valid digital signature counts as malware; otherwise the listing is shown
  as a hint, because anyone can upload to MalwareBazaar.
- **Tray icon:** green when all is well, orange when something needs you, grey when protection is
  paused. Right-click: open the page, pause protection for an hour, Game mode, check for updates, quit.
- **Game mode:** turns on by itself during full-screen games and presentations (or from the tray, for
  up to 4 hours). Scans and update checks wait and no notifications pop up; real-time checks keep
  running.
- **Self-protection:** programs without administrator rights can't end or freeze TacoGuard, by accident
  or on purpose (an administrator still can). TacoGuard checks its own installed files at start and
  tells you when its sign-in entry or data folder was changed by another program.

### Your abuse.ch key

URLhaus and MalwareBazaar are run by abuse.ch and need a free personal key: sign in at
https://auth.abuse.ch/ (with GitHub, Google, LinkedIn or X), generate an Auth-Key and paste it into
Settings. It is stored encrypted for your Windows account and only its last 4 characters are ever
shown. abuse.ch's data is free for not-for-profit use; TacoGuard never uses it to train anything.

## Getting started

Download `TacoGuard-Setup-<version>.exe` from the
[Releases page](https://github.com/mAgNiFiCeNtTaCo/TacoGuard/releases) and run it. It needs no
administrator rights and Python comes with it. Setup is not code-signed, so Windows SmartScreen
says "Windows protected your PC": click **More info**, then **Run anyway**. Each release lists the
file's SHA-256 so you can check you got the right one.

Setup puts TacoGuard in `%LOCALAPPDATA%\Programs\TacoGuard` (no service), with its own copy of
python.org's Python, and adds a Start-menu entry. It also asks whether TacoGuard should start
quietly when you sign in (one entry in your account's Run key), so real-time protection is on
whenever you are; you can change that in Settings later. To remove TacoGuard, use Windows'
**Installed apps**. Your data folder (settings, scan history, quarantine) stays.

### From the source code

You need Python 3.14 (Python 3.12 or newer works).

```
cd <the folder you downloaded TacoGuard to>
py -3.14 -m venv .venv
.venv\Scripts\python.exe -m pip install -e .
.venv\Scripts\python.exe -m tacoguard install --shortcut
```

`install` puts the same installed copy in `%LOCALAPPDATA%\Programs\TacoGuard` and, with
`--shortcut`, a Start-menu entry. Self-update works only on the installed copy. Start it from the
Start menu, or run `%LOCALAPPDATA%\Programs\TacoGuard\TacoGuard.pyw`.

TacoGuard opens in its own window, drawn by Microsoft Edge WebView2 (part of Windows 11). Without
WebView2, or with **Open TacoGuard in its own window** switched off in Settings, the same page opens
in your browser at http://127.0.0.1:8799. Only this PC, and only your Windows account, can use it.
Closing the window leaves protection running; the tray icon or the Start menu opens it again. The
first time, press **Get / refresh signatures** at the bottom of Home. It downloads the ClamAV program
(about 215 MB), ClamAV's signatures and the YARA rules, checks each download, and keeps them in
`D:\TacoGuard`.

Without the page:

```
python -m tacoguard setup          get / refresh signatures
python -m tacoguard scan D:\Downloads
python -m tacoguard status
python -m tacoguard selftest       check that this copy works
```

## What it uses on your PC

- TacoGuard runs from when you sign in (or when you start it) until you press Quit. While it runs
  it checks for updates at start and every 4 hours (you can change or switch that off in Settings).
- Real-time protection idles at well under 1% of the processor (measured: 0.02%) and, together with
  the page, about 115 MB of memory. Checking new programs leaves memory behind, so for a minute or
  two after a busy moment it can use more; then the guard restarts itself (about two seconds) to
  give it back.
- The window uses memory only while it is open (measured: about 130 MB; it draws without the graphics
  card, which saved about 90 MB) and none once you close it. Protection keeps running with the
  window closed.
- A scan runs at low priority and reads the disk at a capped speed, so games and other programs
  stay smooth. While ClamAV is loaded (during scans, and for 10 minutes after) it uses 1 to 1.7 GB
  of memory (more when it checks more files at once); it closes by itself after that.
- Speed: ClamAV is the slow part. It checks programs (.exe, .dll) at roughly 3 MB per second with
  4 files at once, so the first scan of a big folder of programs takes a while. Files that haven't
  changed since a clean scan are skipped next time, so later scans are much faster.
- Disk: about 250 MB in `D:\TacoGuard` for the ClamAV program, signatures, rules, the ML model and
  cache, plus whatever you put in quarantine. The folder is locked so only your account and
  administrators can open it.

## Internet use

TacoGuard contacts GitHub (the ClamAV program, the YARA Forge rules and TacoGuard's own signed
releases, each checked before use), `database.clamav.net` (through ClamAV's own updater, which
checks Cisco Talos's digital signatures) and `phish.co.za` (the phishing list, or its GitHub copy).
With your abuse.ch key it also contacts `urlhaus-api.abuse.ch` (the malware-site list) and
`mb-api.abuse.ch` (fingerprints of flagged files only). It does so at start, every 4 hours while it
runs, and when you press **Check for updates**. The Settings page lists every address it can
contact. It never sends your files, their names or anything about you.

Sometimes a site's root certificate isn't on the PC yet: Windows downloads those the first time a
program needs one. When that happens, TacoGuard asks Windows to check the site's certificate, and
Windows fetches the root from Windows Update (`ctldl.windowsupdate.com`), as it does for Edge.
Windows adds only roots that Microsoft trusts, and TacoGuard then tries once more with the full
certificate check.

## How updates are checked

TacoGuard's own packages (the app and the ML model) are listed in a file signed with an Ed25519
key; the matching public key ships inside TacoGuard. An update is refused when the signature
doesn't match, the list has expired, it is older than the one already installed, or a file
doesn't match the size and checksum the list gives. ClamAV signatures are checked by ClamAV's
own signed format; YARA Forge rules by the checksum GitHub publishes for them, then a test load.
New signatures, rules and models go in only after a test load passes, and the previous set is
kept to fall back on.

## Your data folder

`D:\TacoGuard` holds the settings, signatures, the ML model, the results database and the
quarantine. When D: is not a hard disk (no D: drive, or D: is a DVD or USB drive) it is
`%LOCALAPPDATA%\TacoGuard` instead. Change it with the `--data` option or the `TACOGUARD_DATA` environment variable.

## Licenses

TacoGuard is under the Apache License 2.0 (`LICENSE`). The programs, signatures, rules, model and
libraries it uses keep their own licenses, listed with their authors in `THIRD_PARTY_LICENSES.md`.

## For developers

Tests: `.venv\Scripts\python.exe -m pip install -e .[test]` then `.venv\Scripts\python.exe -m pytest`.
The only test material is in `tests/samples.py`: the EICAR test string (built in memory, never
written to disk) and harmless files carrying a test marker. Never add real malware samples.
Release tools: `tools/keys.py` (signing keys) and `tools/release.py` (build, verify, publish).
Setup: `tools/build_installer.py [--test]` (needs Inno Setup 6; `--test` installs it silently into
a temp folder, checks it and uninstalls it again).
