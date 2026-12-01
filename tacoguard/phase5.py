"""Phase 5: behaviour watch, safety copies (ransomware rollback), offline malware fingerprints,
the browser add-on's website check, timed scans, USB scans, the outdated-programs check.

CONTRACT shared by the Phase 5 parts. The user's choice (2026-11-29): TacoGuard stays free; the aim
is that Windows Defender + TacoGuard together protect better than a paid suite. Everything here
keeps the hard rules: nothing is uploaded, no service / scheduled task / driver / admin step, the
guard never deletes or changes a user file by itself, Defender is never touched.

Every part: plain-English messages (the user is not a programmer), never raises out of its public
functions unless the contract says so, no new third-party library, Windows 11 only, tests use
`tests/conftest.py`'s `settings` fixture (a temp data folder) and never this PC's real data.

== Behaviour watch, tacoguard/guard/behavior.py (a guard PART named "behavior") ==
    class BehaviorWatcher(settings, store, checker=None, own=None)   start() / stop() / status() -> PART
        Looks at every newly started program (process ids twice a second) with its command line and the
        program that started it, and REPORTS behaviour that malware uses. It never pauses, ends or
        blocks anything (a rule can be wrong; the alert asks the user).
    judge(proc: ProcInfo) -> Hit | None      pure function, the rules (tested without real programs)
    ProcInfo(pid, name, exe, cmdline: list[str], parent_name, parent_exe, create_time, signed=None)
    Hit(rule: str, level: "warning" | "suspicious", title: str, message: str)
    Rules (ids): office-child (Word / Excel / PowerPoint / Outlook / OneNote / a PDF reader starts a
    script host or command shell), ps-hidden-download (PowerShell with an encoded command, or hidden +
    a download / IEX), lolbin-download (mshta / regsvr32 / rundll32 / certutil / bitsadmin fetching
    from the internet or running script: URLs; curl is left out, it is everyday use), shadow-delete (vssadmin / wmic / wbadmin / bcdedit
    removing Windows' restore copies: the classic ransomware first step), script-from-temp (wscript /
    cscript / mshta running a script out of Downloads, Temp or an unpacked archive), double-extension
    (invoice.pdf.exe), fake-system-name (svchost.exe, lsass.exe ... outside Windows' own folders),
    defender-tamper (a command line switching Defender's protection off or adding an exclusion:
    reported only, TacoGuard never changes Defender).
    Event: kind "behavior", level from the hit, data {"rule", "pid", "create_time", "exe", "parent",
    "cmdline": first 300 characters}; the same rule + program + parent only once per 30 minutes.

== Safety copies, tacoguard/guard/rollback.py (a guard PART named "rollback") ==
    class SafetyCopies(settings, store, hub)          start() / stop() / status() -> PART
        Keeps one good copy (plus the one before it, for 3 days) of documents and pictures in the
        protected folders (settings.rollback_folders; [] = Documents, Desktop, Pictures; never OneDrive,
        never a link / junction) under settings.rollback_dir, so files a ransomware program damaged
        can be put back. Only files up to settings.rollback_max_file_mb with a document / picture
        extension; total size capped at settings.rollback_max_mb (the least recently changed copies
        go first). A changed file is copied when it has been quiet for 60 s AND still looks like its
        type (looks_like_type); a file that stopped looking like its type is NOT copied (the good copy
        is kept) and counted. While a ransomware alarm is open (store: an unresolved guard event of
        kind "ransomware") nothing new is copied.
        Copies are stored under opaque names and protected from ordinary programs running as the
        user (a deny entry for write / delete on each copy and its folder; TacoGuard lifts it only
        while it replaces or removes a copy). Honest limit: a program with administrator rights, or
        one written to attack TacoGuard itself, can still remove them.
    looks_like_type(path_or_bytes, ext) -> bool      magic bytes per extension; unknown extension: True
    damaged(settings, store, since: float | None = None) -> list[dict]
        files whose safety copy differs from what is on disk now and that look damaged (missing,
        renamed away, or no longer their type), [{"path", "copy_id", "saved": epoch, "size", "why"}]
    restore(settings, store, copy_ids: list[int]) -> dict   ONLY on a user click (the page calls it):
        puts each copy back at its original path; a file in the way is MOVED to
        settings.rollback_dir/"replaced" (it stays there until the user deletes it), never deleted.
        {"restored": n, "failed": [...]}
    usage(settings, store) -> {"files": int, "bytes": int, "cap_bytes": int}
    forget_all(settings, store) -> int     removes every copy (when the user switches the part off
        and confirms on the page)

== Offline malware fingerprints, tacoguard/detect/bazaar_hashes.py + updater component "malware_hashes" ==
    refresh(settings, store, progress=None) -> dict     downloads abuse.ch MalwareBazaar's list of
        SHA-256 fingerprints of known malware (the full list once, the recent list afterwards), checks
        it (size bounds, every line 64 hex characters, refuses a list that shrank by more than half),
        and writes settings.hashdb_dir/"malwarebazaar-<id>.bin": the fingerprints as sorted 32-byte
        records; malwarebazaar.json names the file in use (Windows won't replace a file the guard has
        mapped). abuse.ch requires the user's key (checked 2026-11-29: mb-api.abuse.ch/v2/files/exports/
        <key>/sha256_full.txt.zip and sha256_recent.txt); the key is never logged. The full list at
        most once a day, the recent list in between (abuse.ch's own advice). {"state": "ok"|"offline"|"error"|"off"|"no_key",
        "message", "count", "updated"}. Never more often than every 4 hours.
    class BazaarHashDetector(settings)     a Detector (detect/base.py) named "bazaar": open() maps
        the file (mmap, near-zero private memory), scan(item) = one binary search of the file's
        SHA-256; a hit -> Finding("bazaar", "in MalwareBazaar's collection", Confidence.MEDIUM, ...): a
        hint, never "malware" by itself (the collection also holds harmless files malware brought
        along, e.g. Google's signed AdbWinApi.dll). A validly signed program inside an archive is not
        counted (DetectorNote); scan.engine.add_lookup replaces the finding with the lookup's answer.
        status() like the other detectors. model.ENGINE_NAMES gets "bazaar".
    abuse.ch terms: not-for-profit use, never for AI training (TacoGuard is free).

== Browser add-on, tacoguard/browser-extension/ + tacoguard/webblock/browsercheck.py ==
    browsercheck.check(settings, host: str) -> {"blocked": bool, "list": "phishing"|"malware"|"", "host"}
        membership in the FULL lists (lists.load: phishing + malware, honouring settings.webblock_allow),
        cached DomainSet reloaded when the list files change. Never logs the hosts it is asked about.
    The page server answers  GET /ext/check?host=<name>  (no page token: the add-on can't know it)
        only to requests with header X-TacoGuard-Ext: 1 whose Origin, when the browser sends one, is an
        add-on's own (chrome-extension://<id> / moz-extension://<id>; Chrome sends none for an add-on
        with permission for the address) and whose Sec-Fetch-Site is not another website
        (browsercheck.request_allowed). It answers {"blocked": bool, "list": str} and nothing else,
        never sets a CORS header (so a web page can't send the marker header), and never logs the
        name. settings.browser_check switches it off (404).
    tacoguard/browser-extension/ (copied to <data folder>/browser-extension at start)  a Manifest V3 add-on for Chrome / Edge / Brave (and a Firefox manifest): on each
        top-level navigation it asks the local TacoGuard (http://127.0.0.1:8799) about the HOST NAME only;
        blocked -> its own warning page (which list, "Go back" and "Open it anyway (this time)").
        TacoGuard not running or slow (2 s) -> nothing happens (the page is never held back). No remote code, no other
        network use, no history kept. README with install steps in plain words.

== Timed scans, tacoguard/schedule.py (page process) ==
    quick_targets(settings) -> list[str]     the places malware usually lands: Downloads folders,
        Desktop, Documents, %TEMP%, %APPDATA%, %LOCALAPPDATA%\\Programs, the Startup folder (existing only)
    next_due(settings, last_run: float, now: float) -> float     epoch of the next run
        (settings.scheduled_scan "off" | "daily" | "weekly", scheduled_scan_day 0=Monday,
        scheduled_scan_hour 0-23 local time); a missed run is due at once
    class Scheduler(settings, store, start_scan=jobs.start_scan)   start() / stop() / status() -> dict
        a small thread: when a run is due and no scan runs, Game mode is off and the PC is on mains
        power (or the state is unknown), it starts a quick scan and records it (store meta
        "scheduled_scan": {"last_run", "job_id"}). No Windows scheduled task: it runs only while
        TacoGuard runs.

== USB scan, tacoguard/usbwatch.py (page process) ==
    removable_drives() -> set[str]        drive roots of type DRIVE_REMOVABLE ("E:\\")
    class UsbWatcher(settings, store, start_scan=jobs.start_scan)   start() / stop()
        every 5 s: a NEW removable drive -> settings.usb_scan "auto": start a scan of it and add a
        guard event kind "usb", level "info" ("Scanning the USB drive E: ..."); "ask": only the event,
        with data {"drive"} so the page can show a Scan button; "off": nothing. Drives present when
        TacoGuard starts are not scanned.

== Outdated programs, tacoguard/outdated.py (page process) ==
    check(settings, store, runner=None) -> dict     asks Windows' own package tool
        (`winget upgrade --include-unknown`, no admin, nothing installed) which installed programs have
        a newer version, parses its table by the header's column positions, and marks the programs
        attackers go for most (OFTEN_ATTACKED: browsers, PDF readers, Java, archive tools, media
        players, office suites, remote-access tools, chat apps). {"state": "ok"|"unavailable"|"error",
        "message", "checked": epoch, "programs": [{"name", "id", "have", "latest", "often_attacked"}]}
        saved in store meta "outdated". At most once a day by itself (settings.outdated_check), and on
        a button. TacoGuard never installs or updates a program itself: the page shows the command.
"""
