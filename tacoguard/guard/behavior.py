"""BehaviorWatcher: the "behavior" part. Reports programs that behave the way malware does.

The other checks look at what a file IS (a known fingerprint, a rule match, a score). This one
looks at what a program DOES when it starts: which program started it and with what command line.
That catches brand-new malware no list knows yet, because the tricks stay the same: a document
that starts PowerShell, a hidden script that downloads and runs something, Windows' restore
copies being deleted just before files get encrypted.

Twice a second it compares the list of running process ids with the last one (the same cheap
look the "processes" part takes). Only a new program whose NAME could matter (a script host, a
Windows download tool, a system-program name, a double extension) is opened to read its command
line and its parent; everything else costs one name lookup.

It REPORTS ONLY. A rule can be wrong (an IT script, an installer), and several of these tools are
Windows' own, so nothing is paused, ended or blocked: the alert says what happened and what to do.
Honest limits: a program that starts and ends within half a second is missed; the command line of
a program running as administrator can't be read from a normal account; without a Windows driver
nothing here can stop a program before it runs.

Rules: see judge() and the contract in tacoguard/phase5.py.
"""
from __future__ import annotations

import base64
import json
import logging
import os
import re
import threading
import time
from dataclasses import dataclass, field

import psutil

from .. import winpath
from ..model import plain_error
from . import procctl

log = logging.getLogger("tacoguard.guard")

POLL_S = 0.5
OWN_REFRESH_S = 60.0
DEDUPE_KEY = "behavior_dedupe"     # store meta: {"rule|program|parent": epoch of the last event}
DEDUPE_S = 30 * 60
DEDUPE_MAX = 300
CMDLINE_SHOWN = 300

OFFICE = frozenset({"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "mspub.exe",
                    "msaccess.exe", "visio.exe", "wordpad.exe"})
PDF_READERS = frozenset({"acrord32.exe", "acrobat.exe", "foxitreader.exe", "foxitpdfreader.exe",
                         "sumatrapdf.exe"})
DOCUMENT_APP_WORDS = {"winword.exe": "Word", "excel.exe": "Excel", "powerpnt.exe": "PowerPoint",
                      "outlook.exe": "Outlook", "onenote.exe": "OneNote", "mspub.exe": "Publisher",
                      "msaccess.exe": "Access", "visio.exe": "Visio", "wordpad.exe": "WordPad"}
POWERSHELL = frozenset({"powershell.exe", "pwsh.exe", "powershell_ise.exe"})
SCRIPT_HOSTS = frozenset({"wscript.exe", "cscript.exe", "mshta.exe"})
OFFICE_CHILDREN = POWERSHELL | SCRIPT_HOSTS | frozenset({"cmd.exe", "regsvr32.exe", "certutil.exe",
                                                         "bitsadmin.exe", "msbuild.exe", "installutil.exe"})
LOLBINS = frozenset({"mshta.exe", "regsvr32.exe", "rundll32.exe", "certutil.exe", "bitsadmin.exe"})
RESTORE_TOOLS = frozenset({"vssadmin.exe", "wmic.exe", "wbadmin.exe", "bcdedit.exe"})
DEFENDER_TOOLS = POWERSHELL | frozenset({"cmd.exe", "reg.exe", "sc.exe", "net.exe", "net1.exe"})
# A person typing in one of these started the program themselves: a download-and-run typed
# into a visible window (many installers ask for exactly that) is not reported.
INTERACTIVE_PARENTS = frozenset({"explorer.exe", "windowsterminal.exe", "openconsole.exe", "cmd.exe",
                                 "powershell.exe", "pwsh.exe", "conhost.exe"})
# Names of Windows' own programs that malware likes to borrow; real ones live under C:\Windows.
SYSTEM_NAMES = frozenset({
    "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe", "wininit.exe",
    "explorer.exe", "spoolsv.exe", "taskhostw.exe", "dllhost.exe", "conhost.exe", "rundll32.exe",
    "dwm.exe", "ctfmon.exe", "sihost.exe", "runtimebroker.exe", "searchindexer.exe", "taskmgr.exe",
    "fontdrvhost.exe", "lsaiso.exe", "userinit.exe", "wuauclt.exe", "msmpeng.exe"})
WATCHED_NAMES = (OFFICE_CHILDREN | LOLBINS | RESTORE_TOOLS | DEFENDER_TOOLS | SYSTEM_NAMES)
# Names that matter only when the program is NOT in Windows' own folder (conhost.exe starts with
# every console program: the real one is dropped after one cheap look at where it runs from).
ONLY_PLACE_MATTERS = SYSTEM_NAMES - (OFFICE_CHILDREN | LOLBINS | RESTORE_TOOLS | DEFENDER_TOOLS)

SCRIPT_EXT = (".js", ".jse", ".vbs", ".vbe", ".wsf", ".wsh", ".hta")
RISKY_DIR = re.compile(r"\\(downloads|temp|tmp|temporary internet files|inetcache)\\|\\(rar\$|7z[a-z0-9]{4,}|"
                       r"temp\d+_[^\\]*\.zip)", re.I)
DOUBLE_EXT = re.compile(r"\.(pdf|docx?|xlsx?|pptx?|rtf|txt|jpe?g|png|gif|mp[34]|avi|mov|zip|rar|7z|csv|html?)"
                        r"\s*\.(exe|scr|com|pif|bat|cmd)$", re.I)
SPACE_PADDED = re.compile(r"\s{6,}\.(exe|scr|com|pif)$", re.I)
_ENC_FLAG = re.compile(r"^[-/](e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|"
                       r"encodedcomm|encodedcomma|encodedcomman|encodedcommand)$", re.I)
_HIDDEN = re.compile(r"[-/]w(i(n(d(o(w(s(t(y(le?)?)?)?)?)?)?)?)?)?\s+(h(i(d(d(en?)?)?)?)?|1)\b", re.I)
_DOWNLOAD = re.compile(r"downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|\bwget\b|"
                       r"\bcurl\b|start-bitstransfer|net\.webclient|invoke-restmethod|\birm\b|"
                       r"httpclient|bitstransfer", re.I)
_RUN_TEXT = re.compile(r"\biex\b|invoke-expression|frombase64string|reflection\.assembly|\[system\.reflection|"
                       r"::load\(|-join|scriptblock\]::create", re.I)
_URL = re.compile(r"https?://|ftp://", re.I)
_BASE64 = re.compile(r"^[A-Za-z0-9+/=]{16,}$")


@dataclass(frozen=True)
class ProcInfo:
    pid: int
    name: str
    exe: str = ""
    cmdline: list = field(default_factory=list)
    parent_name: str = ""
    parent_exe: str = ""
    create_time: float = 0.0
    signed: bool | None = None       # a valid Microsoft signature (None = not looked at)


@dataclass(frozen=True)
class Hit:
    rule: str
    level: str          # "warning" | "suspicious"
    title: str
    message: str


WHAT_TO_DO = (" If you didn't start this yourself, close the program it came from and scan the file "
              "you last opened or downloaded.")
NEEDS_SIGNATURE = frozenset({"fake-system-name"})
ONCE_PER_RULE = frozenset({"shadow-delete", "defender-tamper"})


def _low(text: str) -> str:
    return (text or "").lower()


def _base(path_or_name: str) -> str:
    return _low(os.path.basename((path_or_name or "").replace("/", "\\").rstrip("\\")))


def _flat(cmdline) -> str:
    """The command line as one lower-case string without the characters used to hide words
    (cmd's ^, PowerShell's back tick, quotes)."""
    text = " ".join(str(a) for a in (cmdline or []))
    text = text.replace("^", "").replace("`", "").replace('"', " ").replace("'", " ")
    return re.sub(r"\s+", " ", text).strip().lower()


def decoded_command(cmdline) -> str:
    """The text of a PowerShell -EncodedCommand argument ('' when there is none or it is not
    valid UTF-16 text). At most 64 KB is decoded."""
    args = [str(a) for a in (cmdline or [])]
    if len(args) == 1:
        args = args[0].split()
    for i, a in enumerate(args[:-1]):
        if _ENC_FLAG.match(a.strip('"')):
            blob = args[i + 1].strip('"\'')[:90_000]
            if not _BASE64.match(blob):
                return ""
            try:
                return base64.b64decode(blob + "=" * (-len(blob) % 4)).decode("utf-16-le", "replace")[:65536]
            except (ValueError, UnicodeError):
                return ""
    return ""


def _has_encoded_flag(cmdline) -> bool:
    args = [str(a) for a in (cmdline or [])]
    if len(args) == 1:
        args = args[0].split()
    return any(_ENC_FLAG.match(a.strip('"')) for a in args)


def _windows_dir() -> str:
    return winpath.norm_key(os.environ.get("SystemRoot", r"C:\Windows")) + "\\"


def _app_word(name: str) -> str:
    n = _low(name)
    if n in DOCUMENT_APP_WORDS:
        return DOCUMENT_APP_WORDS[n]
    if n in PDF_READERS:
        return "a PDF reader"
    return name


def _tool_word(name: str) -> str:
    n = _low(name)
    if n in POWERSHELL:
        return "PowerShell"
    if n == "cmd.exe":
        return "the command prompt"
    if n in ("wscript.exe", "cscript.exe"):
        return "a script"
    if n == "mshta.exe":
        return "an HTML program (mshta)"
    return name


def _script_arg(cmdline) -> str:
    for a in list(cmdline or [])[1:]:
        s = str(a).strip('"')
        if _low(s).endswith(SCRIPT_EXT):
            return s
    if len(cmdline or []) == 1:        # one unsplit string
        m = re.search(r'([^"\s][^"]*?\.(?:jse?|vb[se]|ws[fh]|hta))(?:["\s]|$)', str(cmdline[0]), re.I)
        if m:
            return m.group(1)
    return ""


def judge(proc: ProcInfo) -> Hit | None:
    """The rules. Pure: looks only at what it is given. The first rule that fits wins (most
    serious first)."""
    name, parent = _low(proc.name), _low(proc.parent_name)
    text = _flat(proc.cmdline)

    # 1. Windows' restore copies being removed: what ransomware does first.
    if name in RESTORE_TOOLS or name in POWERSHELL or name == "cmd.exe":
        wiped = ((re.search(r"vssadmin(\.exe)? .*(delete shadows|resize shadowstorage)", text))
                 or (re.search(r"wmic(\.exe)? .*shadowcopy .*delete", text))
                 or (re.search(r"wbadmin(\.exe)? .*delete (catalog|systemstatebackup|backup)", text))
                 or (re.search(r"bcdedit(\.exe)? .*(recoveryenabled no|bootstatuspolicy ignoreallfailures)", text))
                 or ("win32_shadowcopy" in text and re.search(r"delete|remove-wmiobject|remove-ciminstance", text)))
        if wiped:
            return Hit("shadow-delete", "warning",
                       "A program is removing Windows' restore copies",
                       "Windows keeps restore copies of files so damage can be undone. Ransomware removes "
                       "them first, so its victims can't get their files back. If you are not cleaning "
                       "up the disk yourself right now, treat this as an attack: disconnect from the "
                       "internet and check TacoGuard's alerts.")

    # 2. Defender being switched off or told to look away. Reported only.
    if name in DEFENDER_TOOLS:
        full = text + " " + _low(decoded_command(proc.cmdline))
        off = (re.search(r"set-mppreference .*-disable\w+ (\$?true|1)", full)
               or re.search(r"(add|set)-mppreference .*-exclusion(path|process|extension)", full)
               or re.search(r"\b(sc|net1?)(\.exe)? (stop|delete|config) windefend", full)
               or (re.search(r"windows defender", full)
                   and re.search(r"disableantispyware|disablerealtimemonitoring|disablebehaviormonitoring", full)
                   and "reg" in full))
        if off:
            return Hit("defender-tamper", "warning",
                       "A program is changing Windows Defender's protection",
                       "A command tried to switch part of Windows Defender off or to add a place Defender "
                       "should not check. Some tools do this on purpose, but malware does it to hide. "
                       "TacoGuard changed nothing: open Windows Security and check that protection is "
                       "on and that the list of exclusions holds only things you added.")

    # 3. A document program starting a script or command tool.
    if (parent in OFFICE or parent in PDF_READERS) and name in OFFICE_CHILDREN:
        app, tool = _app_word(proc.parent_name), _tool_word(proc.name)
        return Hit("office-child", "warning",
                   f"{app[0].upper() + app[1:]} started {tool}",
                   f"Documents normally have no reason to start {tool}. This is how a booby-trapped "
                   "document or e-mail attachment runs its code." + WHAT_TO_DO)

    # 4. PowerShell hiding what it does while it downloads or builds code to run.
    if name in POWERSHELL:
        script = text + " " + _low(decoded_command(proc.cmdline))
        encoded = _has_encoded_flag(proc.cmdline)
        hidden = bool(_HIDDEN.search(text))
        download = bool(_DOWNLOAD.search(script)) and bool(_URL.search(script))
        runs = bool(_RUN_TEXT.search(script))
        by_hand = parent in INTERACTIVE_PARENTS and not hidden and not encoded
        if (download and runs and not by_hand) or (hidden and encoded and (download or runs)) or \
                (hidden and download):
            how = "with a hidden window" if hidden else ("with its commands scrambled" if encoded
                                                         else "without a window you opened")
            return Hit("ps-hidden-download", "warning",
                       "PowerShell is downloading and running something out of sight",
                       f"PowerShell was started {how} and its commands fetch something from the internet"
                       f"{' and run it' if runs else ''}. Installers sometimes do this, and so does most "
                       "malware that arrives through a link or an attachment." + WHAT_TO_DO)

    # 5. Windows' own tools used to fetch or run code from the internet.
    if name in LOLBINS:
        why = ""
        if name == "mshta.exe" and (_URL.search(text) or "javascript:" in text or "vbscript:" in text):
            why = "mshta was told to run a program straight from the internet or from its command line"
        elif name == "regsvr32.exe" and ("scrobj" in text or re.search(r"/i:\s*(https?|ftp):", text)):
            why = "regsvr32 was told to load a script from the internet"
        elif name == "rundll32.exe" and ("javascript:" in text or "runhtmlapplication" in text):
            why = "rundll32 was told to run script text from its command line"
        elif name == "certutil.exe" and _URL.search(text) and re.search(r"[-/](urlcache|verifyctl)", text):
            why = "certutil (a certificate tool) was used to download a file"
        elif name == "bitsadmin.exe" and _URL.search(text) and re.search(r"/(transfer|addfile)", text):
            why = "bitsadmin (a Windows download tool) was used to fetch a file"
        if why:
            return Hit("lolbin-download", "warning",
                       f"A Windows tool was used in an unusual way: {proc.name}",
                       f"{why[0].upper() + why[1:]}. These tools are part of Windows, which is why malware "
                       "uses them: they look harmless." + WHAT_TO_DO)

    # 6. A script run out of Downloads, a temporary folder or a just-opened archive.
    if name in SCRIPT_HOSTS:
        script = _script_arg(proc.cmdline)
        if script and RISKY_DIR.search(script.replace("/", "\\")):
            return Hit("script-from-temp", "warning",
                       f"A script was started from a download or temporary folder: {_base(script)}",
                       "Script files (.js, .vbs, .hta ...) that arrive by download, e-mail or inside a "
                       "zip file are a common way to get infected: they look like documents but run "
                       "as programs." + WHAT_TO_DO)

    # 7. A program dressed up as a document: invoice.pdf.exe
    shown = os.path.basename((proc.exe or proc.name).replace("/", "\\"))
    if DOUBLE_EXT.search(shown) or SPACE_PADDED.search(shown):
        return Hit("double-extension", "suspicious",
                   f"A program is pretending to be a document: {shown.strip()}",
                   "Its name ends like a document or picture, but it is a program. Windows hides the "
                   "last part of a name by default, so it looked harmless when it was opened." + WHAT_TO_DO)

    # 8. A Windows system-program name outside Windows' own folders.
    if name in SYSTEM_NAMES and proc.exe and proc.signed is not True:
        if not winpath.norm_key(proc.exe).startswith(_windows_dir()):
            return Hit("fake-system-name", "suspicious",
                       f"A program uses a Windows system name from the wrong place: {proc.name}",
                       f"The real {proc.name} lives in the Windows folder and is signed by Microsoft. This "
                       f"one runs from {winpath.short_display(proc.exe)} and is not. Malware borrows such "
                       "names so it looks normal in Task Manager." + WHAT_TO_DO)
    return None


def interesting(name: str) -> bool:
    """True when a new program with this name is worth opening for a closer look."""
    n = _low(name)
    return n in WATCHED_NAMES or bool(DOUBLE_EXT.search(n) or SPACE_PADDED.search(n))


def _microsoft_signed(exe: str) -> bool | None:
    try:
        return bool(procctl._microsoft_signed(exe))
    except Exception:
        return None


class BehaviorWatcher:
    """start() / stop() / status() -> PART dict.

    own: process ids whose children are never reported (tests pass set()); None = TacoGuard's
    own processes (it runs PowerShell itself for the hosts-file helper)."""

    def __init__(self, settings, store, checker=None, own: set[int] | None = None, signed=_microsoft_signed):
        self.settings, self.store, self.checker = settings, store, checker
        self.own = own
        self._signed = signed
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._known: set[int] = set()
        self._ppids: dict | None = None
        self._own_cache: set[int] | None = None
        self._own_at = 0.0
        self.checked = 0
        self.reported = 0
        self.error = ""

    # ---- part interface ------------------------------------------------------------------
    def start(self) -> None:
        self._stop.clear()
        self.error = ""
        try:
            self._known = set(psutil.pids())
        except Exception:
            self._known = set()
        self._thread = threading.Thread(target=self._loop, name="tacoguard-behavior", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        t, self._thread = self._thread, None
        if t is not None and t is not threading.current_thread():
            t.join(10)

    def status(self) -> dict:
        if self.error:
            return {"state": "error", "message": self.error, "watched": [], "checked": self.checked}
        return {"state": "on", "watched": [], "checked": self.checked,
                "message": "Watching how programs start: a document that starts a script, a hidden "
                           "download, Windows' restore copies being removed. It reports, it never blocks."}

    # ---- the loop --------------------------------------------------------------------------
    def _loop(self) -> None:
        try:
            # The list of TacoGuard's own programs is made here, before the first look: the first
            # time it takes seconds (7 s measured on a PC with 400 programs running), and a script
            # that ran for 4 seconds was gone by the time it was ready (found 2026-11-29).
            self._own()
            while not self._stop.wait(POLL_S):
                if self.own is None and time.monotonic() - self._own_at > OWN_REFRESH_S:
                    self._own()
                try:
                    now = set(psutil.pids())
                except Exception:
                    continue
                new, self._known = now - self._known, now
                self._ppids = None                  # one parent map per look, made when first needed
                for pid in sorted(new):
                    if self._stop.is_set():
                        return
                    self.look(pid)
        except Exception as e:
            log.exception("The behaviour watch stopped")
            self.error = f"The behaviour watch stopped because of an unexpected problem ({plain_error(e)})."

    def _own(self) -> set[int]:
        if self.own is not None:
            return set(self.own)
        now = time.monotonic()
        if self._own_cache is None or now - self._own_at > OWN_REFRESH_S:
            try:
                engines = self.settings.root / "engines"
            except Exception:
                engines = None
            try:
                self._own_cache = procctl.own_pids(engines_dir=engines)
            except Exception:
                self._own_cache = set()
            self._own_at = now
        return self._own_cache

    def read(self, pid: int) -> ProcInfo | None:
        """What Windows tells a normal account about a new program; None when it is not worth a
        look, already gone, or not readable."""
        try:
            p = psutil.Process(pid)
            name = p.name()
            if not interesting(name):
                return None
            try:
                exe = winpath.to_display(p.exe() or "")
            except (psutil.Error, OSError):
                exe = ""
            if _low(name) in ONLY_PLACE_MATTERS and exe and winpath.norm_key(exe).startswith(_windows_dir()):
                return None                         # the real system program, in its real place
            mine = procctl.parent_and_start(pid)     # direct Windows calls: psutil's way costs 12-18 ms
            ppid, created = mine if mine else (self._parent(p), p.create_time())
            try:
                cmdline = [str(a) for a in p.cmdline()]
            except (psutil.Error, OSError):
                cmdline = []
            parent_name = parent_exe = ""
            theirs = procctl.parent_and_start(ppid) if ppid else None
            if theirs is not None:
                if theirs[1] <= created + 1:                 # else the parent's id was reused
                    parent_exe = winpath.to_display(procctl._exe_of(ppid) or "")
                    parent_name = os.path.basename(parent_exe)
            elif ppid:
                try:                                         # a parent Windows won't open: the slow way
                    parent = psutil.Process(ppid)
                    if parent.create_time() <= created + 1:
                        parent_name = parent.name()
                except (psutil.Error, OSError):
                    pass
            # everything is read before this question: the program may end at any moment
            own = self._own_cache if self.own is None and self._own_cache is not None else self._own()
            if pid in own or ppid in own:
                return None
            return ProcInfo(pid, name, exe, cmdline, parent_name, parent_exe, created)
        except (psutil.Error, OSError, ValueError):
            return None

    def _parent(self, p) -> int:
        """The parent's process id. psutil builds a map of every program for each question
        (18 ms measured with 400 programs running); one map serves all programs of one look."""
        if self._ppids is None:
            try:
                self._ppids = dict(psutil._psplatform.ppid_map())
            except Exception:
                self._ppids = {}
        return int(self._ppids.get(p.pid) or 0) or p.ppid()

    def look(self, pid: int) -> int | None:
        info = self.read(pid)
        if info is None:
            return None
        self.checked += 1
        return self.handle(info)

    def handle(self, info: ProcInfo) -> int | None:
        """Judges one program and writes the event. Returns the event id."""
        hit = judge(info)
        if hit is not None and hit.rule in NEEDS_SIGNATURE and info.exe:
            signed = self._signed(info.exe)
            if signed:
                hit = judge(ProcInfo(info.pid, info.name, info.exe, info.cmdline, info.parent_name,
                                     info.parent_exe, info.create_time, True))
        if hit is None:
            return None
        if hit.rule in ONCE_PER_RULE:
            key = hit.rule       # cmd /c vssadmin ... shows up as two programs: one alert
        else:
            key = "|".join((hit.rule, winpath.norm_key(info.exe) if info.exe else _low(info.name),
                            _low(info.parent_name)))
        if not self._first_time(key):
            return None
        started_by = (f" It was started by {info.parent_name}." if info.parent_name
                      and hit.rule != "office-child" else "")
        data = {"rule": hit.rule, "pid": info.pid, "create_time": info.create_time, "exe": info.exe,
                "parent": info.parent_exe or info.parent_name,
                "cmdline": " ".join(info.cmdline)[:CMDLINE_SHOWN]}
        try:
            event_id = self.store.add_guard_event("behavior", hit.level, hit.title, hit.message + started_by,
                                                  path=info.exe, data=data)
        except Exception:
            log.exception("Could not write a behaviour alert")
            return None
        self.reported += 1
        log.info("Behaviour alert %s: %s (pid %s)", hit.rule, info.name, info.pid)
        return event_id

    def _first_time(self, key: str) -> bool:
        """True (and remembered) unless the same rule + program + parent was reported in the last
        30 minutes; kept in the store so a guard restart doesn't alert again."""
        now = time.time()
        try:
            seen = json.loads(self.store.get_meta(DEDUPE_KEY) or "{}")
            if not isinstance(seen, dict):
                seen = {}
        except (ValueError, TypeError):
            seen = {}
        last = seen.get(key)
        if isinstance(last, (int, float)) and now - last < DEDUPE_S:
            return False
        seen = {k: v for k, v in seen.items() if isinstance(v, (int, float)) and now - v < DEDUPE_S}
        if len(seen) >= DEDUPE_MAX:
            for k in sorted(seen, key=seen.get)[:len(seen) - DEDUPE_MAX + 1]:
                seen.pop(k, None)
        seen[key] = now
        try:
            self.store.set_meta(DEDUPE_KEY, json.dumps(seen))
        except Exception:
            log.exception("Could not remember a behaviour alert")
        return True
