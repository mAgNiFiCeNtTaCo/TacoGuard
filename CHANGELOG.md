# What's new in TacoGuard

Each version is on the [Releases page](https://github.com/mAgNiFiCeNtTaCo/TacoGuard/releases) with its
Setup file. An installed TacoGuard finds new versions by itself and installs one only after you click.

## 0.6.1 (2026-12-01, release 11)

- **Lighter window:** it draws without the graphics card, so it uses about 130 MB while open instead
  of about 220 MB.
- **Security review fixes:**
  - The window shows only the page this copy of TacoGuard started. A program that answers on
    TacoGuard's port pretending to be it gets your normal browser, with the address visible.
  - A window or lock with TacoGuard's name that another program made is ignored, and TacoGuard opens
    its own window anyway.
  - The only `data:` page the window allows is its own "TacoGuard is starting" page.
- **Fixed:** the "Open Windows Security" button on the Protection page opens Windows Security again,
  instead of flashing the starting page.

## 0.6.0 (2026-12-01, release 10)

- **Its own window:** TacoGuard opens in a window of its own (Microsoft Edge WebView2, part of
  Windows 11) instead of a browser tab. Closing it leaves protection running; the tray icon or the
  Start menu opens it again. Without WebView2 it falls back to the browser.
- **Redesigned page:** a sidebar, a Home page that says in one line whether you are protected, tiles
  for real-time protection, websites, safety copies and updates, a recent activity list, and Settings
  split into sections. Light or dark follows Windows.
- **Full scan:** every file on the PC's hard drives, from the Scan page.

## 0.5.1 (2026-12-01, release 9)

- Browser add-on fixes: the Firefox copy, loaded into Opera or another Chrome-style browser by
  mistake, now works too; the options page's test also checks the add-on's background part; and the
  add-on's README names Opera.
- Quieter start-up watch: Windows' own Microsoft-signed entries, and a signed driver that only moved
  to its next version folder, are recorded without asking you.

## 0.5.0 (2026-11-30, release 8)

- **How programs behave:** reports the tricks malware uses when it starts programs (a document that
  starts PowerShell, a hidden download-and-run, Windows' restore copies being removed). Reports only.
- **Safety copies:** copies of the documents and pictures in Documents, Desktop and Pictures, so files
  ransomware scrambled or renamed can be put back with one click.
- **MalwareBazaar's list, offline:** over a million fingerprints of known malware kept on the PC (with
  your free abuse.ch key).
- **Browser add-on** for Chrome, Edge, Brave and Firefox: a warning page before a phishing or malware
  site opens. It asks only TacoGuard on your own PC.
- **Timed quick scan** (weekly, daily or never), **USB stick scan** when one is plugged in, and an
  **outdated programs** list from Windows' own package tool.

## 0.4.5 (2026-11-29, release 7)

- The hosts-file block holds malware sites only, at most 2,000 lines. A 100,000-line block slowed
  Windows' network start after a reboot; an older, longer block is offered for shrinking.
- The guard no longer restarts over and over after reading a very large program (memory fix).
- **Update** installs the newest release in one click, and Setup installs cleanly over a copy made
  without Setup (0.4.4).

## 0.4.3 (2026-11-28, release 6)

- **Setup:** a normal Windows installer with its own copy of Python. No administrator rights, a
  Start-menu entry, and removal through Windows' Installed apps.

## 0.4.2 (2026-11-27, release 5)

- Fixes from a security review: TacoGuard recognises its own processes by who started them and their
  exact program path (not by name), the data folder is locked from the start, ClamAV's helper gets the
  same protection as TacoGuard, and restoring from quarantine refuses a path that now goes through a
  link.

## 0.4.1 (2026-11-26, release 4)

- Downloads work when a site's root certificate isn't on the PC yet: Windows is asked to fetch it
  (only roots Microsoft trusts), then TacoGuard tries once more with the full check.

## 0.4.0 (2026-11-26, release 3)

- Bad-website lists (Phishing.Database, and URLhaus with your own abuse.ch key) and **Block in every
  browser** through the hosts file, after one administrator prompt you approve.
- MalwareBazaar lookup of flagged files (only their fingerprint, never the file).
- Tray icon, Home dashboard, pause protection for an hour, **Game mode**, and **self-protection**
  (other programs in your account can't end or freeze TacoGuard).

## 0.3.0 (2026-11-26, release 2)

- **Real-time protection:** new and changed files in Downloads, Desktop, Documents and the Startup
  folder; newly started programs (malware is paused until you choose Resume, End it or Quarantine);
  ransomware decoy files; new start-up entries, with undo for entries in your own account.
- Windows notifications and start at sign-in.

## 0.2.0 (2026-11-24, release 1)

- The first public version: ClamAV, YARA Forge rules, known-bad hash lists and the EMBER2024
  machine-learning score; checks inside archives with zip-bomb limits; encrypted quarantine; signed
  updates with rollback; self-update that installs only after you click.
