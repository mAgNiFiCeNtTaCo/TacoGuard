"""Outdated programs: which installed programs have a newer version waiting.

Contract (tacoguard/phase5.py, "Outdated programs"): check(), plus last() and due() for the page.

TacoGuard asks Windows' own package tool: `winget upgrade --include-unknown`. That only LISTS
(no administrator rights, nothing is installed or changed). TacoGuard never installs or updates a
program itself: the page shows the command and the user decides.

winget prints a table for people, not for programs: a progress spinner first (overwritten with
carriage returns), then a header line (Name, Id, Version, Available, Source), a line of dashes,
one line per program with every column starting exactly under its header word, and a footer
("3 upgrades available."). Long names are cut with "…". Programs that need to be named explicitly
come in a second table of the same shape. parse() reads the table by the header's column
positions, counting East Asian wide characters as two columns like the console does. On a Windows
in another language the header words differ: then nothing is guessed and the answer is
"unavailable" with a plain message.

Store meta "outdated": the last answer of check().
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import threading
import time
import unicodedata

META_KEY = "outdated"
TIMEOUT_S = 120
EVERY_S = 24 * 3600.0
MAX_PROGRAMS = 500
MAX_OUTPUT = 2 * 1024 * 1024
CREATE_NO_WINDOW = 0x08000000
ARGS = ["upgrade", "--include-unknown", "--accept-source-agreements", "--disable-interactivity"]
COMMAND = "winget upgrade --all"          # what the page may show; TacoGuard never runs it
HEADER = ("name", "id", "version", "available", "source")

# The kinds of program attackers go for most, by winget Id prefix and by words in the name (for
# entries whose Id is cut off or comes from another source). A generic list of well-known
# programs; it says nothing about what any PC has installed.
OFTEN_ATTACKED = [
    {"kind": "web browser",
     "ids": ("Google.Chrome", "Mozilla.Firefox", "Microsoft.Edge", "Brave.Brave", "Opera.Opera",
             "Vivaldi.Vivaldi", "LibreWolf.LibreWolf", "TorProject.TorBrowser", "Waterfox.Waterfox",
             "Zen-Team.Zen-Browser", "eloston.ungoogled-chromium", "Hibbiki.Chromium"),
     "names": ("google chrome", "firefox", "microsoft edge", "brave", "opera", "vivaldi",
               "tor browser", "chromium", "waterfox", "librewolf")},
    {"kind": "PDF reader",
     "ids": ("Adobe.Acrobat", "Foxit.FoxitReader", "Foxit.PhantomPDF", "SumatraPDF.SumatraPDF",
             "TrackerSoftware.PDF-XChange", "PDFgear.PDFgear", "PDFsam.PDFsam", "Nitro.NitroPro"),
     "names": ("acrobat", "adobe reader", "foxit", "sumatrapdf", "sumatra pdf", "pdf-xchange",
               "pdf reader", "nitro pdf")},
    {"kind": "Java",
     "ids": ("Oracle.JavaRuntimeEnvironment", "Oracle.JDK", "EclipseAdoptium.", "Azul.Zulu",
             "Amazon.Corretto", "Microsoft.OpenJDK", "BellSoft.LibericaJDK", "ojdkbuild."),
     "names": ("java", "openjdk", "jdk", "jre", "temurin", "corretto")},
    {"kind": "archive tool",
     "ids": ("7zip.7zip", "RARLab.WinRAR", "Giorgiotani.Peazip", "M2Team.NanaZip",
             "Bandisoft.Bandizip", "Corel.WinZip", "mcmilk.7zip-zstd"),
     "names": ("7-zip", "7zip", "winrar", "peazip", "nanazip", "bandizip", "winzip")},
    {"kind": "media player",
     "ids": ("VideoLAN.VLC", "clsid2.mpc-hc", "CodecGuide.K-LiteCodecPack", "Apple.iTunes",
             "Daum.PotPlayer", "AIMP.AIMP", "Winamp.Winamp", "shinchiro.mpv", "GOMLab.GOMPlayer",
             "XBMCFoundation.Kodi", "PeterPawlowski.foobar2000"),
     "names": ("vlc", "mpc-hc", "k-lite", "itunes", "potplayer", "winamp", "gom player", "kodi",
               "media player classic", "foobar2000", "quicktime")},
    {"kind": "office suite",
     "ids": ("Microsoft.Office", "TheDocumentFoundation.LibreOffice", "Apache.OpenOffice",
             "ONLYOFFICE.DesktopEditors", "Kingsoft.WPSOffice", "SoftMaker."),
     "names": ("microsoft office", "microsoft 365", "libreoffice", "openoffice", "onlyoffice",
               "wps office")},
    {"kind": "remote-access tool",
     "ids": ("TeamViewer.TeamViewer", "AnyDesk.AnyDesk", "RustDesk.RustDesk", "RealVNC.",
             "TigerVNC.TigerVNC", "uvncbvba.UltraVnc", "GlavSoft.TightVNC", "PuTTY.PuTTY",
             "WinSCP.WinSCP", "ConnectWise.ScreenConnect", "Splashtop.", "Parsec.Parsec",
             "LogMeIn.", "Google.ChromeRemoteDesktop", "mRemoteNG.mRemoteNG", "NoMachine.NoMachine"),
     "names": ("teamviewer", "anydesk", "rustdesk", "vnc", "putty", "winscp", "screenconnect",
               "splashtop", "parsec", "logmein", "remote desktop", "nomachine")},
    {"kind": "chat or mail app",
     "ids": ("Discord.Discord", "Telegram.TelegramDesktop", "OpenWhisperSystems.Signal", "Zoom.Zoom",
             "SlackTechnologies.Slack", "Microsoft.Teams", "WhatsApp.WhatsApp", "Microsoft.Skype",
             "Element.Element", "Viber.Viber", "Mozilla.Thunderbird", "Cisco.Webex",
             "Cisco.CiscoWebexMeetings"),
     "names": ("discord", "telegram", "zoom", "slack", "microsoft teams", "whatsapp", "skype",
               "viber", "thunderbird", "webex")},
]

_lock = threading.Lock()
_ANSI = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-Z\\-_]")
_FOOTER = re.compile(r"^\s*\d+\s+(upgrades?\s+available|package\(s\)|packages?\s+ha(ve|s))", re.I)
_NOTHING = ("no installed package found matching input criteria", "no available upgrade found",
            "no applicable upgrade found", "no applicable update found")


class Unreadable(ValueError):
    """winget's answer has no table TacoGuard can read (another language, or a new layout)."""


# ---- which programs attackers go for -------------------------------------------------------------
def often_attacked(name: str, pkg_id: str = "") -> str:
    """The kind of program ("web browser", "PDF reader", ...) when attackers often go for it,
    otherwise ""."""
    pid = str(pkg_id or "").strip().casefold()
    text = str(name or "").casefold()
    if pid:
        for group in OFTEN_ATTACKED:
            for prefix in group["ids"]:
                p = prefix.casefold()
                if pid == p or pid.startswith(p if p.endswith(".") else p + ".") \
                        or (pid.endswith("…") and len(pid) > 8 and p.startswith(pid[:-1])):
                    return group["kind"]
    if text:
        for group in OFTEN_ATTACKED:
            for words in group["names"]:
                if re.search(r"(?<![a-z0-9])" + re.escape(words) + r"(?![a-z0-9])", text):
                    return group["kind"]
    return ""


# ---- reading winget's table ----------------------------------------------------------------------
def _width(ch: str) -> int:
    """Columns the console uses for one character."""
    if unicodedata.combining(ch) or unicodedata.category(ch) in ("Mn", "Me", "Cf"):
        return 0
    return 2 if unicodedata.east_asian_width(ch) in ("W", "F") else 1


def _cut(line: str, bounds: list[tuple[int, int | None]]) -> list[str] | None:
    """The line's text per column (display columns start..end). None when a column does not start
    cleanly (a character straddles the border, or there is no space before it): then the line does
    not follow the header's layout."""
    cells = [[] for _ in bounds]
    col = 0
    prev = " "
    for ch in line:
        w = _width(ch)
        for i, (start, end) in enumerate(bounds):
            if start <= col and (end is None or col < end):
                if col == start and i and not prev.isspace():
                    return None
                if end is not None and col + w > end:
                    return None
                cells[i].append(ch)
                break
        col += w
        if w:
            prev = ch
    return ["".join(c).strip() for c in cells]


def clean_lines(text: str) -> list[str]:
    """winget's output as plain lines: colour codes removed, and of a line that was overwritten
    with carriage returns (the spinner, progress bars) only what stayed on screen."""
    text = _ANSI.sub("", text.replace("﻿", ""))
    out = []
    for line in text.split("\n"):
        line = line.rstrip("\r")
        if "\r" in line:
            line = line.rsplit("\r", 1)[1]
        while "\b" in line:
            line, n = re.subn(r"[^\b]\b", "", line, count=1)
            if not n:
                line = line.replace("\b", "")
        out.append(line.replace("\t", " ").rstrip())
    return out


def _header(line: str, rule: str) -> list[tuple[int, int | None]] | None:
    """Column positions when `line` is the table's header (and `rule` the dashes under it)."""
    if len(rule) < 10 or set(rule.strip()) != {"-"}:
        return None
    words = [(m.group(0).casefold(), m.start()) for m in re.finditer(r"\S+", line)]
    names = tuple(w for w, _ in words)
    if names not in (HEADER, HEADER[:4]):
        return None
    starts = [pos for _, pos in words]
    return [(s, starts[i + 1] if i + 1 < len(starts) else None) for i, s in enumerate(starts)]


def _row(line: str, bounds) -> dict | None:
    cells = _cut(line, bounds)
    if cells is None:
        # not under the header (a name with characters the console draws wider than expected):
        # the last columns rarely hold spaces, so read them from the right
        parts = line.split()
        need = len(bounds)
        if len(parts) < need:
            return None
        tail = parts[-(need - 1):]
        cells = [" ".join(parts[:-(need - 1)])] + tail
        if not (_has_digit(tail[1]) or tail[1].casefold() == "unknown"):
            return None
    name, pkg_id, have, latest = cells[0], cells[1], cells[2], cells[3]
    if not pkg_id or " " in pkg_id or not any(c.isalnum() for c in pkg_id) or not _has_digit(latest):
        return None                          # a sentence between tables, not a program
    kind = often_attacked(name, pkg_id)
    return {"name": name or pkg_id, "id": pkg_id, "have": have or "unknown", "latest": latest,
            "often_attacked": bool(kind), "kind": kind}


def _has_digit(text: str) -> bool:
    return any(c.isdigit() for c in text)


def parse(text: str) -> list[dict]:
    """The programs in winget's answer (every table in it). Raises Unreadable when there is no
    table with the header TacoGuard knows."""
    lines = clean_lines(text)
    programs, seen, found = [], set(), False
    i = 0
    while i + 1 < len(lines):
        bounds = _header(lines[i], lines[i + 1])
        if bounds is None:
            i += 1
            continue
        found = True
        i += 2
        while i < len(lines):
            line = lines[i]
            if not line.strip() or _FOOTER.match(line):
                break
            if i + 1 < len(lines) and _header(line, lines[i + 1]) is not None:
                break
            row = _row(line, bounds)
            i += 1
            if row is None:
                continue                     # not a program line: skip it, keep reading
            key = (row["id"].casefold(), row["have"], row["latest"])
            if key not in seen and len(programs) < MAX_PROGRAMS:
                seen.add(key)
                programs.append(row)
    if not found:
        raise Unreadable("no table")
    return programs


def says_nothing_to_update(text: str) -> bool:
    low = " ".join(clean_lines(text)).casefold()
    return any(phrase in low for phrase in _NOTHING)


# ---- running winget ------------------------------------------------------------------------------
def find_winget() -> str | None:
    """winget's program file: Windows' own app alias first, then the search path."""
    local = os.environ.get("LOCALAPPDATA") or ""
    if local:
        alias = os.path.join(local, "Microsoft", "WindowsApps", "winget.exe")
        if os.path.lexists(alias):
            return alias
    return shutil.which("winget")


def _run(cmd: list[str]) -> tuple[int, bytes]:
    """Runs winget without a window. Only ever called with the listing command (ARGS)."""
    done = subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, timeout=TIMEOUT_S, creationflags=CREATE_NO_WINDOW)
    return done.returncode, done.stdout or b""


def _answer(state: str, message: str, programs: list | None = None, now: float | None = None) -> dict:
    return {"state": state, "message": message, "checked": float(now if now is not None else time.time()),
            "programs": programs or []}


def _summary(programs: list[dict]) -> str:
    n = len(programs)
    if not n:
        return "No program that Windows' package tool (winget) knows about has an update waiting."
    risky = sum(1 for p in programs if p["often_attacked"])
    text = "1 program has a newer version waiting." if n == 1 else f"{n} programs have a newer version waiting."
    if risky:
        text += (" It is" if n == 1 else f" {risky} of them {'is' if risky == 1 else 'are'}") + \
                " a kind attackers often go for (browsers, PDF readers and the like): update " + \
                ("it" if risky == 1 else "those") + " first."
    return text + " TacoGuard does not update programs itself."


def check(settings, store, runner=None) -> dict:
    """Asks winget which installed programs have a newer version and saves the answer (store meta
    "outdated"). `runner(cmd: list[str]) -> (exit code, output as bytes or str)` is for tests.
    Never installs or changes anything; never raises."""
    if not _lock.acquire(blocking=False):
        return _answer("error", "A check is already running. Look again in a minute.")
    try:
        result = _check(runner)
        try:
            store.set_meta(META_KEY, json.dumps(result))
        except Exception:
            pass
        return result
    except Exception as e:                   # nothing may get out of here
        return _answer("error", f"The check stopped because of an unexpected problem ({type(e).__name__}).")
    finally:
        _lock.release()


def _check(runner) -> dict:
    exe = "winget"
    if runner is None:
        exe = find_winget()
        if not exe:
            return _answer("unavailable", "Windows' package tool (winget) was not found on this PC. It comes "
                                          "with 'App Installer' from the Microsoft Store.")
        runner = _run
    try:
        code, raw = runner([exe, *ARGS])
    except subprocess.TimeoutExpired:
        return _answer("error", f"winget did not answer within {TIMEOUT_S // 60} minutes. Try again later.")
    except FileNotFoundError:
        return _answer("unavailable", "Windows' package tool (winget) was not found on this PC. It comes "
                                      "with 'App Installer' from the Microsoft Store.")
    except OSError as e:
        return _answer("unavailable", f"Windows' package tool (winget) could not be started "
                                      f"({e.strerror or type(e).__name__}).")
    text = raw.decode("utf-8", "replace") if isinstance(raw, (bytes, bytearray)) else str(raw or "")
    text = text[:MAX_OUTPUT]
    try:
        programs = parse(text)
    except Unreadable:
        if says_nothing_to_update(text):
            return _answer("ok", _summary([]))
        if code:
            return _answer("error", f"winget stopped with an error (code {code & 0xFFFFFFFF:#010x}). It may "
                                    "have no internet connection; TacoGuard tries again tomorrow.")
        return _answer("unavailable", "winget answered in a form TacoGuard can't read (it reads winget's "
                                      "English table only). Nothing was guessed. You can run "
                                      "'winget upgrade' in a terminal to see the list yourself.")
    return _answer("ok", _summary(programs), programs)


# ---- for the page --------------------------------------------------------------------------------
def last(store) -> dict | None:
    """The saved answer of the last check, or None when there never was one."""
    try:
        d = json.loads(store.get_meta(META_KEY) or "null")
    except Exception:
        return None
    if not isinstance(d, dict) or d.get("state") not in ("ok", "unavailable", "error"):
        return None
    programs = [p for p in (d.get("programs") or []) if isinstance(p, dict)] \
        if isinstance(d.get("programs"), list) else []
    try:
        checked = float(d.get("checked") or 0)
    except (TypeError, ValueError):
        checked = 0.0
    return {"state": d["state"], "message": str(d.get("message") or ""), "checked": checked,
            "programs": programs}


def due(settings, store, now: float | None = None) -> bool:
    """True when the once-a-day check should run now (settings.outdated_check on, and the last
    check is a day old, missing, or dated in the future)."""
    try:
        if not getattr(settings, "outdated_check", False):
            return False
        now = time.time() if now is None else float(now)
        prev = last(store)
        if prev is None or not prev["checked"] or prev["checked"] > now:
            return True
        return now - prev["checked"] >= EVERY_S
    except Exception:
        return False
