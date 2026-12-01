"""USB scan: notice a USB stick (or memory card) that gets plugged in and scan it, or offer to.

Contract (tacoguard/phase5.py, "USB scan"): removable_drives(), class UsbWatcher.

Rules:
- Every POLL_S (5 s) the list of removable drives is read. A drive that was not there at the look
  before is NEW. Drives present when TacoGuard starts are not scanned. A drive that was unplugged
  and is plugged in again is new again.
- An empty card-reader slot is a removable drive without anything in it: a drive counts only while
  Windows can read its volume (ready()), so putting a card into the slot makes it new.
- settings.usb_scan "auto": a scan of the drive starts and a guard event (kind "usb", level "info")
  says so; "ask": only the event, with data {"drive"} so the page can show a Scan button; "off" (or
  anything else): nothing.
- While protection is paused (phase4.protection_paused) "auto" behaves like "ask": you asked
  TacoGuard to leave things alone for a while.
- A drive whose scan is still waiting or running is not scanned a second time (plugging it out
  and in again quickly would otherwise queue scan after scan).
- Nothing on the drive is changed, opened for running, or deleted: the scan only reads.
"""
from __future__ import annotations

import ctypes
import threading
from ctypes import wintypes

from . import phase4
from .scan import jobs

POLL_S = 5.0
DRIVE_REMOVABLE = 2
SEM_FAILCRITICALERRORS = 0x0001     # "no disk in the drive" must never become a dialog box
MODES = ("off", "ask", "auto")


# ---- Windows -------------------------------------------------------------------------------------
def removable_drives() -> set[str]:
    """Drive roots of type DRIVE_REMOVABLE, like {"E:\\"}: USB sticks, memory cards, and
    card-reader slots (also empty ones; see ready())."""
    out: set[str] = set()
    try:
        k32 = ctypes.WinDLL("kernel32")   # our own copy: argtypes set here stay here
        k32.GetLogicalDrives.restype = wintypes.DWORD
        k32.GetDriveTypeW.restype = wintypes.UINT
        k32.GetDriveTypeW.argtypes = (wintypes.LPCWSTR,)
        mask = int(k32.GetLogicalDrives())
        for i in range(26):
            if mask & (1 << i):
                root = f"{chr(ord('A') + i)}:\\"
                if k32.GetDriveTypeW(root) == DRIVE_REMOVABLE:
                    out.add(root)
    except Exception:
        return set()
    return out


def ready(root: str) -> bool:
    """True when Windows can read the drive's volume (something is in the slot and it has a file
    system Windows knows)."""
    try:
        k32 = ctypes.WinDLL("kernel32")   # our own copy: argtypes set here stay here
        k32.GetVolumeInformationW.restype = wintypes.BOOL
        k32.GetVolumeInformationW.argtypes = (wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD,
                                              wintypes.LPVOID, wintypes.LPVOID, wintypes.LPVOID,
                                              wintypes.LPWSTR, wintypes.DWORD)
        old = wintypes.DWORD(0)
        have_mode = bool(k32.SetThreadErrorMode(SEM_FAILCRITICALERRORS, ctypes.byref(old)))
        try:
            return bool(k32.GetVolumeInformationW(str(root), None, 0, None, None, None, None, 0))
        finally:
            if have_mode:
                k32.SetThreadErrorMode(old.value, None)
    except Exception:
        return False


def ready_removable_drives() -> set[str]:
    """The removable drives that have something readable in them (what the watcher looks at)."""
    return {d for d in removable_drives() if ready(d)}


def _root(drive) -> str:
    """"e:", "E:\\" or "E" -> "E:\\"; anything else -> ""."""
    s = str(drive or "").strip().rstrip("\\/")
    if len(s) == 2 and s[1] == ":":
        s = s[0]
    if len(s) == 1 and s.isascii() and s.isalpha():
        return f"{s.upper()}:\\"
    return ""


# ---- the watcher ---------------------------------------------------------------------------------
class UsbWatcher:
    """step() is one look (tests call it with a fake drive lister and start_scan); start() runs it
    every poll_s seconds on a daemon thread until stop()."""

    def __init__(self, settings, store, start_scan=jobs.start_scan, drives=ready_removable_drives,
                 sleep=None, poll_s: float = POLL_S, log=None):
        self.settings = settings
        self.store = store
        self.start_scan = start_scan
        self.drives = drives
        self.sleep = sleep                 # tests: called instead of waiting poll_s seconds
        self.poll_s = poll_s
        self.log = log
        self.known: set[str] | None = None   # None until the first look (those drives are not new)
        self.jobs: dict[str, int] = {}       # drive -> the scan started for it
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def mode(self) -> str:
        m = getattr(self.settings, "usb_scan", "off")
        m = m.strip().lower() if isinstance(m, str) else "off"
        return m if m in MODES else "off"

    def _list(self) -> set[str] | None:
        try:
            return {r for r in (_root(d) for d in (self.drives() or ())) if r}
        except Exception:
            self._log("exception", "The list of USB drives could not be read")
            return None

    # ---- one look --------------------------------------------------------------------------------
    def step(self) -> list[str]:
        """Look once. Returns the drives that were new this time (also when the setting is "off")."""
        with self._lock:
            now = self._list()
            if now is None:
                return []                    # couldn't look: keep what we knew
            if self.known is None:
                self.known = now             # the first look: these were already plugged in
                return []
            new = sorted(now - self.known)
            self.known = now
            mode = self.mode()
            if mode == "off":
                return new
            for drive in new:
                try:
                    self._handle(drive, mode)
                except Exception:
                    self._log("exception", "A newly plugged-in USB drive could not be handled")
            return new

    def _handle(self, drive: str, mode: str) -> None:
        letter = drive[:2]
        if mode == "auto" and self._paused():
            mode = "ask"
        if mode == "ask":
            self.store.add_guard_event(
                "usb", "info", f"A USB drive was plugged in: {letter}",
                "TacoGuard has not looked at it. Press Scan to check its files.",
                path=drive, data={"drive": drive})
            return
        if self.scan_active(drive):
            self._log("info", "USB drive %s is back; its scan is still going", letter)
            return
        try:
            job_id = int(self.start_scan(self.settings, self.store, [drive]))
        except ValueError as e:
            self._could_not(drive, str(e))
            return
        except Exception as e:
            self._log("exception", "The USB scan could not start")
            self._could_not(drive, f"An unexpected problem ({type(e).__name__}).")
            return
        self.jobs[drive] = job_id
        self.store.add_guard_event(
            "usb", "info", f"Scanning the USB drive {letter} ...",
            "A USB drive was plugged in, so TacoGuard is checking its files. Results are on the "
            "Scan page.", path=drive, data={"drive": drive, "job_id": job_id})

    def _could_not(self, drive: str, why: str) -> None:
        self.store.add_guard_event(
            "usb", "info", f"The USB drive {drive[:2]} could not be scanned by itself",
            f"{why} Press Scan to try again.".strip(), path=drive, data={"drive": drive})

    def scan_active(self, drive: str) -> bool:
        """True while the scan this watcher started for the drive is still waiting or running."""
        job_id = self.jobs.get(_root(drive))
        if not job_id:
            return False
        try:
            active = any(j and j.get("id") == job_id for j in self.store.active_jobs())
        except Exception:
            return True                      # can't tell: don't start a second one
        if not active:
            self.jobs.pop(_root(drive), None)
        return active

    def _paused(self) -> bool:
        try:
            return bool(phase4.protection_paused(self.store))
        except Exception:
            return False

    def _log(self, level: str, *args) -> None:
        if self.log is not None:
            try:
                getattr(self.log, level)(*args)
            except Exception:
                pass

    # ---- the thread ------------------------------------------------------------------------------
    def start(self) -> None:
        if self._thread is None:
            self._stop.clear()
            self._wake.clear()
            self._thread = threading.Thread(target=self._loop, name="tacoguard-usb", daemon=True)
            self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        self._wake.set()
        t, self._thread = self._thread, None
        if t is not None and t is not threading.current_thread():
            t.join(timeout)

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def _pause(self, seconds: float) -> None:
        if self.sleep is not None:
            self.sleep(seconds)
        else:
            self._wake.wait(seconds)
            self._wake.clear()

    def _loop(self) -> None:
        try:
            while not self._stop.is_set():
                try:
                    self.step()
                except Exception:
                    self._log("exception", "The USB check failed")
                try:
                    self._pause(self.poll_s)
                except Exception:
                    self._stop.wait(self.poll_s)
        finally:
            try:
                self.store.close()           # this thread's SQLite connection
            except Exception:
                pass
