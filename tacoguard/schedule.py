"""Timed scans: a quick scan once a day or once a week, while TacoGuard runs.

Contract (tacoguard/phase5.py, "Timed scans"): quick_targets(), next_due(), class Scheduler.
No Windows scheduled task is made: the Scheduler is a small thread in the page process, so a timed
scan runs only while TacoGuard runs. A run whose time passed while TacoGuard (or the PC) was off is
due at once the next time it runs.

Rules:
- settings.scheduled_scan "off" | "daily" | "weekly"; scheduled_scan_day 0 = Monday ... 6 = Sunday
  (weekly only); scheduled_scan_hour 0..23 in the PC's local time. An unknown mode counts as "off";
  a day or hour that makes no sense falls back to Sunday / 12:00.
- A due run waits while another scan runs, while Game mode is on, and while the PC runs on its
  battery. After BATTERY_MAX_WAIT_S (24 hours) of waiting for mains power it runs anyway. When
  Windows can't say whether the PC is on battery, that counts as mains power.
- The first time the Scheduler ever runs it only notes the time ("since"): the first timed scan is
  the next planned one, not one at once after installing.
- A run that could not start is recorded with its reason and tried again at the next planned
  time (never in a tight loop).

Store meta "scheduled_scan": {"last_run", "job_id", "since", "ok", "error", "waiting_since"}.
"""
from __future__ import annotations

import ctypes
import json
import os
import threading
import time
from datetime import datetime, timedelta

from . import phase4, winpath
from .scan import jobs

META_KEY = "scheduled_scan"
MODES = ("off", "daily", "weekly")
DEFAULT_DAY = 6                    # Sunday
DEFAULT_HOUR = 12
POLL_S = 60.0
START_DELAY_S = 120.0              # nothing in the first two minutes after TacoGuard starts
BATTERY_MAX_WAIT_S = 24 * 3600.0   # a due run waits this long for mains power, then runs anyway
DAY_NAMES = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")


# ---- what a quick scan looks at ------------------------------------------------------------------
def quick_targets(settings) -> list[str]:
    """The places malware usually lands: your Downloads folders, Desktop, Documents, the temp
    folder, %APPDATA%, %LOCALAPPDATA%\\Programs and the Startup folder. Only folders that exist;
    a folder inside another one on the list is left out (it is scanned with its parent)."""
    candidates: list[str] = []
    try:
        candidates += _user_folders()
    except Exception:
        pass
    env = os.environ
    temp = env.get("TEMP") or env.get("TMP") or ""
    if temp:
        candidates.append(_long_name(temp))
    if env.get("APPDATA"):
        candidates.append(env["APPDATA"])
    if env.get("LOCALAPPDATA"):
        candidates.append(os.path.join(env["LOCALAPPDATA"], "Programs"))
    existing = []
    for c in candidates:
        try:
            if c and os.path.isdir(winpath.to_long(c)):
                existing.append(winpath.to_display(os.path.abspath(winpath.to_display(str(c)))))
        except (OSError, ValueError):
            continue
    seen, unique = set(), []
    for p in existing:
        k = winpath.norm_key(p)
        if k not in seen:
            seen.add(k)
            unique.append(p)
    keep: list[str] = []
    for p in sorted(unique, key=lambda x: len(winpath.norm_key(x))):
        if not any(winpath.is_under(p, q) for q in keep):
            keep.append(p)
    return [p for p in unique if p in keep]


def _user_folders() -> list[str]:
    """Downloads (the known folder and "Downloads" at the top of each fixed drive), Desktop,
    Documents, Startup: found the same way the real-time guard finds them."""
    from .guard import folders
    home = os.path.expanduser("~")
    out = [folders._known_folder(folders.FOLDERID_DOWNLOADS) or os.path.join(home, "Downloads")]
    out += [os.path.join(d, "Downloads") for d in folders._fixed_drives()]
    out += [folders._known_folder(folders.FOLDERID_DESKTOP) or os.path.join(home, "Desktop"),
            folders._known_folder(folders.FOLDERID_DOCUMENTS) or os.path.join(home, "Documents"),
            folders._known_folder(folders.FOLDERID_STARTUP) or ""]
    return [p for p in out if p]


def _long_name(path: str) -> str:
    """%TEMP% often comes as a short (8.3) name: the long spelling, so the scan list reads well."""
    try:
        buf = ctypes.create_unicode_buffer(32768)
        n = ctypes.windll.kernel32.GetLongPathNameW(str(path), buf, len(buf))
        return buf.value if 0 < n < len(buf) else path
    except Exception:
        return path


# ---- when ----------------------------------------------------------------------------------------
def plan(settings) -> tuple[str, int, int]:
    """(mode, day, hour) from the settings, with safe values for anything that makes no sense."""
    mode = getattr(settings, "scheduled_scan", "off")
    mode = mode.strip().lower() if isinstance(mode, str) else "off"
    if mode not in MODES:
        mode = "off"
    return mode, _int_in(getattr(settings, "scheduled_scan_day", DEFAULT_DAY), 0, 6, DEFAULT_DAY), \
        _int_in(getattr(settings, "scheduled_scan_hour", DEFAULT_HOUR), 0, 23, DEFAULT_HOUR)


def _int_in(value, low: int, high: int, default: int) -> int:
    if isinstance(value, bool):
        return default
    try:
        n = int(value)
    except (TypeError, ValueError, OverflowError):
        return default
    if isinstance(value, float) and value != n:
        return default
    return n if low <= n <= high else default


def _slot(now: float, mode: str, day: int, hour: int, after: bool, tz=None) -> float:
    """The planned time at or before `now` (after=False) or the first one after it (after=True).
    Worked out on the local calendar, so "12:00" stays 12:00 on the clock when summer time starts
    or ends (a planned hour the clock skips lands on the hour after it)."""
    here = datetime.fromtimestamp(now, tz) if tz is not None else datetime.fromtimestamp(now)
    base = here.replace(hour=hour, minute=0, second=0, microsecond=0)
    step = 1
    if mode == "weekly":
        base -= timedelta(days=(here.weekday() - day) % 7)
        step = 7
    # `base` is on or before today's date; walk whole days on the calendar until it fits
    for _ in range(4):
        ts = base.timestamp()
        if after:
            if ts > now:
                return ts
            base += timedelta(days=step)
        else:
            if ts <= now:
                return ts
            base -= timedelta(days=step)
    return base.timestamp()


def next_due(settings, last_run: float, now: float, tz=None) -> float:
    """Epoch of the next timed scan; 0.0 when timed scans are off. A planned time that passed
    since `last_run` (TacoGuard or the PC was off, or the run had to wait) is due at once: `now`
    is returned. `tz` is for tests; the PC's local time is used without it."""
    try:
        mode, day, hour = plan(settings)
        if mode == "off":
            return 0.0
        now = float(now)
        last = _number(last_run)
        if last > now:                      # the clock was set back: don't wait for it to catch up
            last = now
        if last < _slot(now, mode, day, hour, after=False, tz=tz):
            return now
        return _slot(now, mode, day, hour, after=True, tz=tz)
    except Exception:
        return 0.0


def _number(value) -> float:
    try:
        n = float(value or 0)
    except (TypeError, ValueError):
        return 0.0
    return n if n == n and n not in (float("inf"), float("-inf")) else 0.0


# ---- mains power or battery ----------------------------------------------------------------------
class _SYSTEM_POWER_STATUS(ctypes.Structure):
    _fields_ = [("ACLineStatus", ctypes.c_ubyte), ("BatteryFlag", ctypes.c_ubyte),
                ("BatteryLifePercent", ctypes.c_ubyte), ("SystemStatusFlag", ctypes.c_ubyte),
                ("BatteryLifeTime", ctypes.c_ulong), ("BatteryFullLifeTime", ctypes.c_ulong)]


def on_battery() -> bool:
    """True only when Windows says the PC runs on its battery (ACLineStatus 0). Mains power, a
    desktop PC, and "unknown" (255, or the call failing) all answer False."""
    try:
        status = _SYSTEM_POWER_STATUS()
        if not ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(status)):
            return False
        return status.ACLineStatus == 0
    except Exception:
        return False


# ---- the thread ----------------------------------------------------------------------------------
class Scheduler:
    """Starts the timed quick scan. step() is one decision (tests call it with a fake clock, power
    check and start_scan); start() runs it every poll_s seconds on a daemon thread until stop()."""

    def __init__(self, settings, store, start_scan=jobs.start_scan, clock=time.time, sleep=None,
                 on_battery=on_battery, targets=quick_targets, poll_s: float = POLL_S,
                 start_delay_s: float = START_DELAY_S, log=None, tz=None):
        self.settings = settings
        self.store = store
        self.start_scan = start_scan
        self.clock = clock
        self.sleep = sleep                 # tests: called instead of waiting poll_s seconds
        self.on_battery = on_battery
        self.targets = targets
        self.poll_s = poll_s
        self.start_delay_s = start_delay_s
        self.log = log
        self.tz = tz
        self.waiting = ""                  # why a due run waits: "" | "scan" | "game" | "battery"
        self.last_decision = ""
        self._lock = threading.Lock()
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    # ---- the record ------------------------------------------------------------------------------
    def _read(self) -> dict:
        try:
            d = json.loads(self.store.get_meta(META_KEY) or "{}")
        except (ValueError, TypeError):
            d = {}
        if not isinstance(d, dict):
            d = {}
        job = d.get("job_id")
        return {"last_run": _number(d.get("last_run")), "since": _number(d.get("since")),
                "job_id": job if isinstance(job, int) and not isinstance(job, bool) else 0,
                "ok": bool(d.get("ok", True)), "error": str(d.get("error") or ""),
                "waiting_since": _number(d.get("waiting_since"))}

    def _write(self, rec: dict) -> None:
        self.store.set_meta(META_KEY, json.dumps(rec))

    # ---- one decision ----------------------------------------------------------------------------
    def step(self) -> str:
        """Look once. Returns what happened: "off", "first", "not-due", "scan" (another scan runs),
        "game", "battery", "started" or "failed"."""
        with self._lock:
            now = float(self.clock())
            rec = self._read()
            mode = plan(self.settings)[0]
            if mode == "off":
                return self._done("off", rec)
            if not rec["since"] and not rec["last_run"]:
                rec["since"] = now          # the first time ever: wait for the next planned time
                self._write(rec)
                return self._done("first", rec)
            due = next_due(self.settings, max(rec["last_run"], rec["since"]), now, tz=self.tz)
            if not due or due > now:
                return self._done("not-due", rec)
            if self._scan_running():
                return self._done("scan", rec, waiting="scan")
            if self._game_mode():
                return self._done("game", rec, waiting="game")
            if self._battery():
                since = rec["waiting_since"]
                if not since or since > now:
                    rec["waiting_since"] = since = now
                    self._write(rec)
                if now - since < BATTERY_MAX_WAIT_S:
                    self.waiting, self.last_decision = "battery", "battery"
                    return "battery"
            return self._run(rec, now)

    def _run(self, rec: dict, now: float) -> str:
        new = {"last_run": now, "since": rec["since"], "job_id": 0, "ok": False, "error": "",
               "waiting_since": 0.0}
        try:
            targets = list(self.targets(self.settings))
            if not targets:
                raise ValueError("None of the folders a quick scan looks at were found.")
            job_id = int(self.start_scan(self.settings, self.store, targets))
        except ValueError as e:
            new["error"] = str(e) or "the scan could not start"
        except Exception as e:
            new["error"] = f"an unexpected problem ({type(e).__name__})"
            self._log("exception", "The timed scan could not start")
        else:
            new.update(job_id=job_id, ok=True)
        self._write(new)
        self.waiting = ""
        if new["ok"]:
            self._log("info", "Timed quick scan started (scan %s)", new["job_id"])
            self.last_decision = "started"
        else:
            self._log("warning", "Timed quick scan could not start: %s", new["error"])
            self.last_decision = "failed"
        return self.last_decision

    def _done(self, what: str, rec: dict, waiting: str = "") -> str:
        if what in ("off", "not-due") and rec.get("waiting_since"):
            rec["waiting_since"] = 0.0      # nothing is due: the wait for mains power is over
            self._write(rec)
        self.waiting, self.last_decision = waiting, what
        return what

    def _scan_running(self) -> bool:
        try:
            return bool(self.store.active_jobs())
        except Exception:
            return True                     # can't tell: don't pile a scan on top

    def _game_mode(self) -> bool:
        try:
            return bool(phase4.game_mode(self.store)["active"])
        except Exception:
            return False

    def _battery(self) -> bool:
        try:
            return bool(self.on_battery())
        except Exception:
            return False                    # unknown counts as mains power

    def _log(self, level: str, *args) -> None:
        if self.log is not None:
            try:
                getattr(self.log, level)(*args)
            except Exception:
                pass

    # ---- for the page ------------------------------------------------------------------------------
    def status(self) -> dict:
        """{"mode", "next": epoch or 0, "last_run", "job_id", "message"}; "next" at or before now
        means a run is due and waiting (the message says for what)."""
        try:
            return self._status()
        except Exception:
            return {"mode": "off", "next": 0, "last_run": 0, "job_id": 0,
                    "message": "The timed scan's state could not be read."}

    def _status(self) -> dict:
        now = float(self.clock())
        rec = self._read()
        mode, day, hour = plan(self.settings)
        out = {"mode": mode, "next": 0, "last_run": rec["last_run"], "job_id": rec["job_id"]}
        if mode == "off":
            out["message"] = "Timed scans are switched off."
            return out
        every = "every day" if mode == "daily" else f"every {DAY_NAMES[day]}"
        base = max(rec["last_run"], rec["since"]) or now    # no record yet: the next planned time
        due = next_due(self.settings, base, now, tz=self.tz)
        out["next"] = due
        if due and due <= now:
            why = {"scan": "it waits until the scan that is running now has finished",
                   "game": "it waits until Game mode ends",
                   "battery": "it waits until the PC is plugged in (after 24 hours on the battery "
                              "it runs anyway)"}.get(self.waiting, "it starts in a moment")
            text = f"A quick scan is due: {why}."
        else:
            text = f"A quick scan runs {every} at {hour:02d}:00 while TacoGuard is open. " \
                   f"Next: {self._when(due)}."
        if rec["last_run"] and not rec["ok"]:
            text = f"The last timed scan could not start ({rec['error'].rstrip('.')}). " + text
        out["message"] = text
        return out

    def _when(self, ts: float) -> str:
        d = datetime.fromtimestamp(ts, self.tz) if self.tz is not None else datetime.fromtimestamp(ts)
        return f"{DAY_NAMES[d.weekday()]} {d.day} {d.strftime('%B')} at {d.hour:02d}:{d.minute:02d}"

    # ---- the thread ------------------------------------------------------------------------------
    def start(self) -> None:
        if self._thread is None:
            self._stop.clear()
            self._wake.clear()
            self._thread = threading.Thread(target=self._loop, name="tacoguard-schedule", daemon=True)
            self._thread.start()

    def wake(self) -> None:
        """The settings changed: look again now."""
        self._wake.set()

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
            if self.start_delay_s > 0:
                self._stop.wait(self.start_delay_s)
            while not self._stop.is_set():
                try:
                    self.step()
                except Exception:
                    self._log("exception", "The timed scan check failed")
                try:
                    self._pause(self.poll_s)
                except Exception:
                    self._stop.wait(self.poll_s)
        finally:
            try:
                self.store.close()          # this thread's SQLite connection
            except Exception:
                pass
