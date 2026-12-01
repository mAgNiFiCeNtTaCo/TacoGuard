"""SafetyCopies: the "rollback" part. Keeps a good copy of your documents and pictures so files a
ransomware program damaged can be put back with one click.

Why copies, and not Windows' own restore points: making or reading those needs administrator
rights, and ransomware deletes them first (the behaviour watch reports that). These copies are
ordinary files in TacoGuard's data folder, made by a program without special rights.

What gets a copy: files with a document or picture extension (COPY_EXTS) in the protected folders
(Documents, Desktop, Pictures by default; never OneDrive, which keeps its own versions; never
through a link), up to settings.rollback_max_file_mb each and settings.rollback_max_mb together.
Hidden files and programs' own temporary files are left alone.

When: at start one slow pass copies what has no copy yet (newest files first, throttled). After
that the folder watch tells this part about new and changed files; a file is copied once it has
been quiet for 60 seconds AND still looks like its type (a .docx still starts like a .docx).
A file that stopped looking like its type is not copied: its last good copy is kept, and that is
exactly the file "Put back" offers. While a ransomware alarm is open nothing new is copied. The
copy before the newest one is kept for 3 days (a damaged file that still passes the type check
can't push out the last good copy at once).

Where: settings.rollback_dir/copies, under random names without extensions; the list of what is
what lives in rollback_dir/index.db (SQLite; the guard writes, the page reads and restores).
Each copy cannot be changed or deleted by ordinary programs running as you: Windows refuses
writing to and deleting them (a deny entry on the copies folder that every copy inherits).
TacoGuard lifts it on one copy only for the moment it removes that copy. Honest limits: a program
with administrator rights, or one written to attack TacoGuard itself, can still remove them, and
a file that changed less than a minute before it was damaged has only its older copy.

Nothing is ever put back by itself: restore() runs on your click, and a file in the way is moved
to rollback_dir/replaced, never deleted (you empty that folder yourself from the page).
"""
from __future__ import annotations

import hashlib
import logging
import os
import queue
import secrets as _secrets
import shutil
import sqlite3
import stat as _stat
import threading
import time
from pathlib import Path

from .. import winpath
from ..model import plain_error

log = logging.getLogger("tacoguard.guard")

QUIET_S = 60.0                 # a changed file is copied when it has been quiet this long
PREVIOUS_KEEP_S = 3 * 86400.0  # the copy before the newest one
GONE_KEEP_S = 30 * 86400.0     # copies of files you deleted yourself
SWEEP_S = 6 * 3600.0
THROTTLE_MB_S = 20.0           # the first pass reads at most this fast
RETRY_S = 120.0                # a file that was open in another program
MAX_TRIES = 5
PENDING_MAX = 20_000
PROTECT = True                 # tests switch the Windows deny entries off (temp folders must be removable)

COPY_EXTS = frozenset("""
.doc .docx .docm .dot .dotx .xls .xlsx .xlsm .xlsb .ppt .pptx .pptm .odt .ods .odp .pdf .rtf .txt .md
.csv .jpg .jpeg .png .gif .bmp .tif .tiff .webp .heic .heif .psd .svg .kdbx .one .vsdx .pub .epub
""".split())
_ZIP = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
_OLE = (b"\xd0\xcf\x11\xe0",)
MAGIC = {
    ".docx": _ZIP, ".docm": _ZIP, ".dotx": _ZIP, ".xlsx": _ZIP, ".xlsm": _ZIP, ".xlsb": _ZIP, ".pptx": _ZIP,
    ".pptm": _ZIP, ".odt": _ZIP, ".ods": _ZIP, ".odp": _ZIP, ".vsdx": _ZIP, ".epub": _ZIP,
    ".doc": _OLE, ".dot": _OLE, ".xls": _OLE, ".ppt": _OLE, ".pub": _OLE,
    ".jpg": (b"\xff\xd8\xff",), ".jpeg": (b"\xff\xd8\xff",), ".png": (b"\x89PNG\r\n\x1a\n",),
    ".gif": (b"GIF87a", b"GIF89a"), ".bmp": (b"BM",), ".tif": (b"II*\x00", b"MM\x00*"),
    ".tiff": (b"II*\x00", b"MM\x00*"), ".psd": (b"8BPS",), ".rtf": (b"{\\rtf",),
    ".kdbx": (b"\x03\xd9\xa2\x9a",), ".one": (b"\xe4\x52\x5c\x7b",),
}
TEXT_EXTS = frozenset({".txt", ".md", ".csv", ".svg"})
SKIP_DIRS = frozenset({"$recycle.bin", "system volume information", "node_modules"})
FILE_ATTRIBUTE_HIDDEN = 0x2
FILE_ATTRIBUTE_SYSTEM = 0x4

# Deny for you (and so for every ordinary program you run): on each copy, writing and deleting;
# on the folder, deleting what is inside. SYSTEM, Administrators and you keep everything else.
_DENY_FILE = 0x00010116        # DELETE | WRITE_DATA | APPEND_DATA | WRITE_EA | WRITE_ATTRIBUTES
_DENY_DIR = 0x00000040         # FILE_DELETE_CHILD

SCHEMA = """
CREATE TABLE IF NOT EXISTS copies(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    path_key TEXT NOT NULL,          -- winpath.norm_key of the original
    path TEXT NOT NULL,              -- display path of the original
    blob TEXT NOT NULL,              -- file name under copies/
    size INTEGER NOT NULL,
    mtime_ns INTEGER NOT NULL,       -- the original's modified time when it was copied
    sha256 TEXT NOT NULL,
    saved REAL NOT NULL,
    previous INTEGER NOT NULL DEFAULT 0,   -- 1 = the copy before the newest one
    gone_at REAL NOT NULL DEFAULT 0,       -- when the original was removed or renamed away (0 = there)
    refused_at REAL NOT NULL DEFAULT 0     -- when a changed original stopped looking like its type
);
CREATE INDEX IF NOT EXISTS copies_key ON copies(path_key, previous);
"""


# ---------------------------------------------------------------------------------------------
# what a file looks like
# ---------------------------------------------------------------------------------------------
def _entropy(data: bytes) -> float:
    from .ransom import entropy
    return entropy(data)


def looks_like_type(source, ext: str) -> bool:
    """True when the content still starts the way a file of this extension does. `source` is a
    path or the first bytes. An extension without a known start (and text files that read as
    text) count as fine; an unreadable file counts as fine too (nothing is decided on a guess)."""
    ext = (ext or "").lower()
    if isinstance(source, (bytes, bytearray)):
        head = bytes(source[:65536])
    else:
        try:
            with open(winpath.to_long(str(source)), "rb") as f:
                head = f.read(65536)
        except OSError:
            return True
    if ext == ".pdf":
        return b"%PDF" in head[:1024]
    if ext in (".heic", ".heif"):
        return head[4:8] == b"ftyp"
    if ext == ".webp":
        return head[:4] == b"RIFF" and head[8:12] == b"WEBP"
    if ext in MAGIC:
        return head.startswith(MAGIC[ext])
    if ext in TEXT_EXTS:
        if len(head) < 256 or head[:2] in (b"\xff\xfe", b"\xfe\xff"):      # short, or UTF-16 text
            return True
        return _entropy(head) <= 7.2 and head.count(b"\x00") * 20 < len(head)
    return True


def eligible_name(name: str) -> bool:
    low = name.lower()
    if low.startswith(("~", ".")) or low.endswith(".tmp"):
        return False
    return os.path.splitext(low)[1] in COPY_EXTS


# ---------------------------------------------------------------------------------------------
# folders, index
# ---------------------------------------------------------------------------------------------
def protected_folders(settings) -> tuple[list[str], list[str]]:
    """(folders that get safety copies, plain-English notes about folders that don't)."""
    from .ransom import KNOWN_FOLDERS, _known_folder, _label, in_onedrive
    configured = [p for p in (getattr(settings, "rollback_folders", None) or []) if isinstance(p, str) and p.strip()]
    if configured:
        cands = [(_label(p), p, True) for p in configured]
    elif os.environ.get("PYTEST_CURRENT_TEST"):
        return [], ["Tests never copy this PC's own documents: they name their own temp folders."]
    else:
        home = os.path.expanduser("~")
        cands = [(name, _known_folder(guid) or os.path.join(home, name), False)
                 for name, guid in KNOWN_FOLDERS if name != "Downloads"]
    out, notes, seen = [], [], set()
    try:
        own = winpath.norm_key(str(settings.root))
    except Exception:
        own = ""
    for label, path, chosen in cands:
        disp = winpath.to_display(os.path.abspath(winpath.to_display(path)))
        key = winpath.norm_key(disp)
        if key in seen:
            continue
        seen.add(key)
        if in_onedrive(disp):
            notes.append(f"{label} is inside OneDrive, which keeps its own earlier versions, so it gets "
                         "no safety copies here.")
            continue
        if own and winpath.is_under(disp, own):
            notes.append(f"{label} is TacoGuard's own folder, so it gets no safety copies.")
            continue
        try:
            st = os.lstat(winpath.to_long(disp))
        except OSError:
            if chosen:
                notes.append(f"{label} was not found, so it gets no safety copies.")
            continue
        if winpath.is_reparse(st) or not _stat.S_ISDIR(st.st_mode):
            notes.append(f"{label} is a link to another place, so it gets no safety copies.")
            continue
        out.append(disp)
    return out, notes


def copies_dir(settings) -> Path:
    return Path(settings.rollback_dir) / "copies"


def replaced_dir(settings) -> Path:
    return Path(settings.rollback_dir) / "replaced"


def index_path(settings) -> Path:
    return Path(settings.rollback_dir) / "index.db"


def _connect(settings) -> sqlite3.Connection:
    Path(settings.rollback_dir).mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(index_path(settings)), timeout=15, isolation_level=None)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
    con.executescript(SCHEMA)
    return con


def cap_bytes(settings) -> int:
    try:
        mb = int(getattr(settings, "rollback_max_mb", 2048))
    except (TypeError, ValueError):
        mb = 2048
    return max(256, min(mb, 65536)) * 1024 * 1024


def max_file_bytes(settings) -> int:
    try:
        mb = int(getattr(settings, "rollback_max_file_mb", 25))
    except (TypeError, ValueError):
        mb = 25
    return max(1, min(mb, 512)) * 1024 * 1024


# ---------------------------------------------------------------------------------------------
# Windows protection of the copies
# ---------------------------------------------------------------------------------------------
def _set_dacl(path, sddl: str) -> int:
    """Replace the whole DACL of a file or folder (0 = Windows accepted it)."""
    import ctypes
    from ctypes import wintypes

    from .. import selfprotect as sp
    k32, adv = sp._k32(), sp._adv()
    try:
        sd = sp._sd_from(sddl)
    except OSError as e:
        return e.errno or 1
    try:
        present, defaulted, dacl = wintypes.BOOL(), wintypes.BOOL(), ctypes.c_void_p()
        if not adv.GetSecurityDescriptorDacl(sd, ctypes.byref(present), ctypes.byref(dacl),
                                             ctypes.byref(defaulted)) or not present or not dacl:
            return 1
        adv.SetNamedSecurityInfoW.argtypes = [wintypes.LPWSTR, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p,
                                              ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        adv.SetNamedSecurityInfoW.restype = wintypes.DWORD
        return int(adv.SetNamedSecurityInfoW(str(path), sp.SE_FILE_OBJECT,
                                             sp.DACL_SECURITY_INFORMATION | sp.PROTECTED_DACL_SECURITY_INFORMATION,
                                             None, None, dacl, None))
    finally:
        k32.LocalFree(sd)


def _me() -> str:
    from .. import selfprotect as sp
    return sp.current_user_sid()


def protect_folder(folder) -> bool:
    """The copies folder: you may add files; nothing running as you may change or delete one."""
    if not PROTECT:
        return False
    try:
        me = _me()
        sddl = (f"D:P(D;;0x{_DENY_DIR:x};;;{me})(D;OIIO;0x{_DENY_FILE:x};;;{me})"
                f"(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{me})")
        return _set_dacl(folder, sddl) == 0
    except Exception:
        log.exception("Could not protect the safety copies folder")
        return False


def _open_up(path) -> bool:
    """Full control for you again on one copy (or the folder), so TacoGuard can remove it."""
    try:
        me = _me()
        return _set_dacl(path, f"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{me})"
                         if os.path.isdir(path) else f"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{me})") == 0
    except Exception:
        return False


def _remove_blob(settings, blob: str) -> bool:
    p = copies_dir(settings) / blob
    for attempt in (0, 1):
        try:
            os.remove(p)
            return True
        except FileNotFoundError:
            return True
        except PermissionError:
            if attempt or not _open_up(p):
                return False
        except OSError:
            return False
    return False


def unprotect_all(settings) -> None:
    """Lift every deny entry (uninstall, forget_all, tests cleaning up)."""
    folder = copies_dir(settings)
    if not folder.is_dir():
        return
    _open_up(folder)
    try:
        for entry in os.scandir(folder):
            _open_up(entry.path)
    except OSError:
        pass


# ---------------------------------------------------------------------------------------------
# reading the index (page + guard)
# ---------------------------------------------------------------------------------------------
def usage(settings, store=None) -> dict:
    try:
        con = _connect(settings)
        try:
            r = con.execute("SELECT COUNT(*), COALESCE(SUM(size), 0) FROM copies").fetchone()
            files = con.execute("SELECT COUNT(*) FROM copies WHERE previous=0").fetchone()[0]
        finally:
            con.close()
        return {"files": int(files), "copies": int(r[0]), "bytes": int(r[1]), "cap_bytes": cap_bytes(settings)}
    except Exception:
        return {"files": 0, "copies": 0, "bytes": 0, "cap_bytes": cap_bytes(settings)}


def _stat_of(path: str):
    try:
        st = os.lstat(winpath.to_long(path))
    except OSError:
        return None
    if winpath.is_reparse(st) or not _stat.S_ISREG(st.st_mode):
        return None
    return st


def damaged(settings, store=None, since: float | None = None) -> list[dict]:
    """Files that have a safety copy and look damaged now: gone (removed or renamed away, since
    `since` when given), or changed into something that no longer looks like their type.
    A file you simply edited is not listed."""
    out = []
    try:
        con = _connect(settings)
    except Exception:
        return out
    try:
        rows = con.execute("SELECT * FROM copies WHERE previous=0 ORDER BY path").fetchall()
    finally:
        con.close()
    for r in rows:
        st = _stat_of(r["path"])
        why = ""
        if st is None:
            if r["gone_at"] and (since is None or r["gone_at"] >= since):
                why = "It was removed or renamed."
        elif (st.st_size, st.st_mtime_ns) != (r["size"], r["mtime_ns"]):
            ext = os.path.splitext(r["path"])[1].lower()
            if (since is None or st.st_mtime >= since or r["refused_at"] >= since) and \
                    not (st.st_size and looks_like_type(r["path"], ext)):
                why = f"Its contents no longer look like a {ext.lstrip('.')} file."
        if why:
            out.append({"path": r["path"], "copy_id": int(r["id"]), "saved": float(r["saved"]),
                        "size": int(r["size"]), "why": why})
    return out


def _safe_target(settings, path: str) -> str | None:
    """None when the copy may be put back there, else why not: only inside a protected folder,
    and never through a link."""
    roots, _ = protected_folders(settings)
    root = next((r for r in roots if winpath.is_under(path, r)), None)
    if root is None:
        return "its folder is no longer one of the protected folders"
    cur = os.path.dirname(winpath.to_display(path))
    while True:
        try:
            st = os.lstat(winpath.to_long(cur))
            if winpath.is_reparse(st):
                return "a folder on the way there is a link to another place"
        except OSError:
            pass
        if winpath.norm_key(cur) == winpath.norm_key(root) or len(cur) <= 3:
            return None
        cur = os.path.dirname(cur)


class _NotPutBack(Exception):
    """Why one copy was not put back, in plain words."""


def restore(settings, store, copy_ids: list[int]) -> dict:
    """Puts copies back at their original paths. ONLY on a user click. A file in the way is moved
    to rollback_dir/replaced, never deleted."""
    restored, failed = 0, []
    try:
        con = _connect(settings)
    except Exception as e:
        return {"restored": 0, "failed": [{"path": "", "why": f"The list of safety copies could not be read ({plain_error(e)})."}]}
    try:
        for cid in copy_ids or []:
            r = con.execute("SELECT * FROM copies WHERE id=?", (int(cid),)).fetchone()
            if r is None:
                failed.append({"path": "", "why": "That safety copy no longer exists."})
                continue
            path = r["path"]
            try:
                bad = _safe_target(settings, path)
                if bad:
                    raise _NotPutBack(bad)
                src = copies_dir(settings) / r["blob"]
                long = winpath.to_long(path)
                os.makedirs(os.path.dirname(long), exist_ok=True)
                tmp = long + ".tacoguard-restore"
                h = hashlib.sha256()
                with open(src, "rb") as fi, open(tmp, "wb") as fo:
                    for block in iter(lambda: fi.read(1 << 20), b""):
                        h.update(block)
                        fo.write(block)
                if h.hexdigest() != r["sha256"]:
                    raise _NotPutBack("the safety copy itself is damaged")
                os.utime(tmp, ns=(time.time_ns(), int(r["mtime_ns"])))
                if os.path.lexists(long):
                    keep = replaced_dir(settings)
                    keep.mkdir(parents=True, exist_ok=True)
                    shutil.move(long, str(keep / f"{int(time.time())}-{_secrets.token_hex(3)}-{os.path.basename(path)}"))
                os.replace(tmp, long)
                st = os.stat(long)
                con.execute("UPDATE copies SET gone_at=0, refused_at=0, size=?, mtime_ns=? WHERE id=?",
                            (st.st_size, st.st_mtime_ns, int(cid)))
                restored += 1
            except Exception as e:
                try:
                    os.remove(winpath.to_long(path) + ".tacoguard-restore")
                except OSError:
                    pass
                why = str(e) if isinstance(e, _NotPutBack) else plain_error(e)
                failed.append({"path": path, "why": f"It could not be put back: {why.rstrip('.')}."})
    finally:
        con.close()
    if restored:
        log.info("Put back %s file(s) from their safety copies", restored)
    return {"restored": restored, "failed": failed}


def replaced_files(settings) -> dict:
    """The files restores moved out of the way: {"files": n, "bytes": n, "folder": display path}."""
    n = size = 0
    folder = replaced_dir(settings)
    try:
        for entry in os.scandir(folder):
            if entry.is_file(follow_symlinks=False):
                n += 1
                size += entry.stat(follow_symlinks=False).st_size
    except OSError:
        pass
    return {"files": n, "bytes": size, "folder": str(folder)}


def forget_all(settings, store=None) -> int:
    """Removes every safety copy and the list. On a user click only."""
    n = 0
    try:
        con = _connect(settings)
        try:
            n = int(con.execute("SELECT COUNT(*) FROM copies").fetchone()[0])
            con.execute("DELETE FROM copies")
        finally:
            con.close()
    except Exception:
        log.exception("Could not clear the list of safety copies")
    unprotect_all(settings)
    shutil.rmtree(copies_dir(settings), ignore_errors=True)
    return n


def alarm_open(store) -> bool:
    """A ransomware alert the user has not resolved yet."""
    try:
        return any(e.get("kind") == "ransomware" for e in store.list_guard_events(("new", "seen"), limit=200))
    except Exception:
        return False


# ---------------------------------------------------------------------------------------------
# the part
# ---------------------------------------------------------------------------------------------
class SafetyCopies:
    """start() / stop() / status() -> PART dict. One worker thread does all the copying."""

    def __init__(self, settings, store, hub=None, *, quiet_s: float = QUIET_S, first_pass: bool = True,
                 clock=time.time):
        self.settings, self.store, self.hub = settings, store, hub
        self.quiet_s, self.first_pass, self.clock = quiet_s, first_pass, clock
        self._stop = threading.Event()
        self._wake = threading.Event()
        self._thread: threading.Thread | None = None
        self._tokens: list = []
        self._lock = threading.Lock()
        self._pending: dict[str, tuple[float, str, int]] = {}     # key -> (due, display path, tries)
        self._events: queue.Queue = queue.Queue(50_000)
        self._con: sqlite3.Connection | None = None
        self._total = 0
        self._last_sweep = 0.0
        self._alarm_at = 0.0
        self._alarm = False
        self.roots: list[str] = []
        self.notes: list[str] = []
        self.copied = 0
        self.refused = 0
        self.pass_done = False
        self.error = ""

    # ---- part interface ------------------------------------------------------------------
    def start(self) -> None:
        self._stop.clear()
        self.error = ""
        self.roots, self.notes = protected_folders(self.settings)
        folder = copies_dir(self.settings)
        folder.mkdir(parents=True, exist_ok=True)
        protect_folder(folder)
        if self.hub is not None:
            for root in self.roots:
                try:
                    self._tokens.append(self.hub.subscribe(root, self._on_fs, recursive=True))
                except Exception:
                    log.exception("Could not watch %s for safety copies", root)
        self._thread = threading.Thread(target=self._run, name="tacoguard-rollback", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        for token in self._tokens:
            try:
                self.hub.unsubscribe(token)
            except Exception:
                pass
        self._tokens = []
        t, self._thread = self._thread, None
        if t is not None and t is not threading.current_thread():
            t.join(20)

    def status(self) -> dict:
        if self.error:
            return {"state": "error", "message": self.error, "watched": list(self.roots), "checked": self.copied}
        if not self.roots:
            msg = "No folder to keep safety copies of. " + " ".join(self.notes)
            return {"state": "off", "message": msg.strip(), "watched": [], "checked": 0}
        u = usage(self.settings)
        mb = u["bytes"] / 1024 / 1024
        msg = (f"Safety copies of {u['files']:,} documents and pictures ({mb:,.0f} MB of "
               f"{u['cap_bytes'] // 1024 // 1024:,} MB), so damaged files can be put back.")
        if not self.pass_done:
            msg += " Still making the first copies."
        if self._alarm:
            msg += " Paused while a ransomware alert is open: nothing new is copied."
        if self.notes:
            msg += " " + " ".join(self.notes)
        return {"state": "on", "message": msg, "watched": list(self.roots), "checked": self.copied}

    # ---- events from the folder watch -----------------------------------------------------
    def _on_fs(self, ev) -> None:
        try:
            self._events.put_nowait((ev.action, ev.path, ev.ts))
        except queue.Full:
            pass
        self._wake.set()

    def note(self, action: str, path: str, ts: float | None = None) -> None:
        """One change in a protected folder (the worker calls this; tests call it directly)."""
        ts = self.clock() if ts is None else ts
        if action == "overflow":
            self.pass_done = False            # too many changes at once: look at everything again
            return
        if not eligible_name(os.path.basename(path)):
            return
        key = winpath.norm_key(path)
        if action in ("removed", "renamed_from"):
            self._db().execute("UPDATE copies SET gone_at=? WHERE path_key=? AND previous=0 AND gone_at=0",
                               (ts, key))
            with self._lock:
                self._pending.pop(key, None)
            return
        with self._lock:
            if len(self._pending) < PENDING_MAX or key in self._pending:
                self._pending[key] = (ts + self.quiet_s, winpath.to_display(path), 0)

    # ---- worker --------------------------------------------------------------------------
    def _db(self) -> sqlite3.Connection:
        if self._con is None:
            self._con = _connect(self.settings)
            self._total = int(self._con.execute("SELECT COALESCE(SUM(size), 0) FROM copies").fetchone()[0])
        return self._con

    def _run(self) -> None:
        try:
            self._db()
            walker = None
            if not self.first_pass:
                self.pass_done = True
            while not self._stop.is_set():
                self.pump()
                if not self.pass_done:               # the first pass, or again after an overflow
                    if walker is None:
                        walker = self._first_pass()
                    try:
                        pause = next(walker)
                    except StopIteration:
                        walker, pause, self.pass_done = None, 0.0, True
                    if self._stop.wait(pause or 0.005):
                        break
                    continue
                self._wake.wait(self._next_wait())
                self._wake.clear()
        except Exception as e:
            log.exception("Safety copies stopped")
            self.error = f"Safety copies stopped because of an unexpected problem ({plain_error(e)})."
        finally:
            if self._con is not None:
                try:
                    self._con.close()
                except Exception:
                    pass
                self._con = None

    def _next_wait(self) -> float:
        with self._lock:
            due = min((d for d, _, _ in self._pending.values()), default=None)
        if due is None:
            return 30.0
        return max(0.2, min(30.0, due - self.clock()))

    def pump(self) -> int:
        """Takes in waiting folder events, copies the files that are due, and tidies up now and
        then. Returns how many files were copied."""
        while True:
            try:
                action, path, ts = self._events.get_nowait()
            except queue.Empty:
                break
            try:
                self.note(action, path, ts)
            except Exception:
                log.exception("Safety copies: could not note a change")
        now = self.clock()
        if now - self._alarm_at >= 5.0:
            self._alarm_at, self._alarm = now, alarm_open(self.store)
        with self._lock:
            due = [(k, v) for k, v in self._pending.items() if v[0] <= now]
        done = 0
        for key, (_, path, tries) in due:
            if self._stop.is_set():
                break
            result = "wait" if self._alarm else self.copy(path)
            with self._lock:
                cur = self._pending.get(key)
                if cur is None or cur[0] > now:
                    continue                  # changed again meanwhile: its new time stands
                if result in ("wait", "busy") and tries < MAX_TRIES:
                    self._pending[key] = (now + RETRY_S, path, tries + (result == "busy"))
                else:
                    self._pending.pop(key, None)
            done += result == "copied"
        if now - self._last_sweep >= SWEEP_S:
            self._last_sweep = now
            self.sweep()
        return done

    def _first_pass(self):
        """A generator: one file per step, newest first, throttled, until the cap is reached."""
        limit = max_file_bytes(self.settings)
        found = []
        for root in self.roots:
            stack = [root]
            while stack and not self._stop.is_set():
                folder = stack.pop()
                try:
                    entries = list(os.scandir(winpath.to_long(folder)))
                except OSError:
                    continue
                for e in entries:
                    try:
                        st = e.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    attrs = getattr(st, "st_file_attributes", 0)
                    if winpath.is_reparse(st) or attrs & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM):
                        continue
                    disp = os.path.join(folder, e.name)
                    if _stat.S_ISDIR(st.st_mode):
                        if e.name.lower() not in SKIP_DIRS and not e.name.startswith("."):
                            stack.append(disp)
                    elif eligible_name(e.name) and 0 < st.st_size <= limit:
                        found.append((st.st_mtime_ns, disp))
                yield 0.0
        found.sort(reverse=True)
        cap = cap_bytes(self.settings)
        for _, path in found:
            while self._alarm and not self._stop.is_set():
                yield 2.0                    # a ransomware alert is open: wait (pump() looks again)
            if self._stop.is_set():
                return
            if self._total >= cap:
                log.info("Safety copies: the size limit is reached; older files have no copy")
                return
            started = time.monotonic()
            before = self._total
            wait = 0.0
            if self.copy(path, evict=False) == "copied":
                wait = (self._total - before) / (THROTTLE_MB_S * 1024 * 1024) - (time.monotonic() - started)
            yield max(0.0, min(wait, 5.0))

    # ---- one file ------------------------------------------------------------------------
    def copy(self, path: str, evict: bool = True) -> str:
        """Makes the safety copy of one file if it needs one. Returns "copied", "same" (already
        has this version), "skip" (not eligible), "refused" (stopped looking like its type),
        "busy" (open in another program / changed while copying) or "gone"."""
        con = self._db()
        key = winpath.norm_key(path)
        st = _stat_of(path)
        if st is None:
            return "gone"
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM) or not eligible_name(os.path.basename(path)):
            return "skip"
        if not 0 < st.st_size <= max_file_bytes(self.settings):
            if st.st_size == 0:
                con.execute("UPDATE copies SET refused_at=? WHERE path_key=? AND previous=0", (self.clock(), key))
            return "skip"
        row = con.execute("SELECT * FROM copies WHERE path_key=? AND previous=0", (key,)).fetchone()
        if row is not None and (row["size"], row["mtime_ns"]) == (st.st_size, st.st_mtime_ns):
            if row["gone_at"]:
                con.execute("UPDATE copies SET gone_at=0 WHERE id=?", (row["id"],))
            return "same"
        ext = os.path.splitext(path)[1].lower()
        folder = copies_dir(self.settings)
        blob = _secrets.token_hex(16)
        dest = folder / blob
        h = hashlib.sha256()
        try:
            with open(winpath.to_long(path), "rb") as fi:
                head = fi.read(65536)
                if not looks_like_type(head, ext):
                    self.refused += 1
                    con.execute("UPDATE copies SET refused_at=? WHERE path_key=? AND previous=0",
                                (self.clock(), key))
                    log.info("Safety copies: %s no longer looks like a %s file; its last good copy is kept",
                             winpath.short_display(path), ext)
                    return "refused"
                with open(dest, "xb") as fo:      # the new file takes the folder's deny entry when closed
                    block = head
                    while block:
                        h.update(block)
                        fo.write(block)
                        block = fi.read(1 << 20)
        except FileExistsError:
            return "busy"
        except OSError:
            _remove_blob(self.settings, blob)
            return "busy"
        after = _stat_of(path)
        if after is None or (after.st_size, after.st_mtime_ns) != (st.st_size, st.st_mtime_ns):
            _remove_blob(self.settings, blob)
            return "busy"
        digest = h.hexdigest()
        if row is not None and row["sha256"] == digest:
            # same content, only its time changed: keep the copy we have
            _remove_blob(self.settings, blob)
            con.execute("UPDATE copies SET size=?, mtime_ns=?, gone_at=0, refused_at=0 WHERE id=?",
                        (st.st_size, st.st_mtime_ns, row["id"]))
            return "same"
        now = self.clock()
        con.execute("BEGIN IMMEDIATE")
        try:
            old_prev = con.execute("SELECT id, blob, size FROM copies WHERE path_key=? AND previous=1", (key,)).fetchall()
            if row is not None:
                for o in old_prev:
                    con.execute("DELETE FROM copies WHERE id=?", (o["id"],))
                con.execute("UPDATE copies SET previous=1 WHERE id=?", (row["id"],))
            con.execute("INSERT INTO copies(path_key, path, blob, size, mtime_ns, sha256, saved) VALUES(?,?,?,?,?,?,?)",
                        (key, winpath.to_display(path), blob, st.st_size, st.st_mtime_ns, digest, now))
            con.execute("COMMIT")
        except Exception:
            con.execute("ROLLBACK")
            _remove_blob(self.settings, blob)
            raise
        self._total += st.st_size
        if row is not None:
            for o in old_prev:
                if _remove_blob(self.settings, o["blob"]):
                    self._total -= o["size"]
        self.copied += 1
        if evict:
            self._make_room()
        return "copied"

    def _drop(self, row) -> None:
        self._db().execute("DELETE FROM copies WHERE id=?", (row["id"],))
        _remove_blob(self.settings, row["blob"])
        self._total -= row["size"]

    def _make_room(self) -> None:
        """Over the limit: earlier versions go first, then the copies of the files that changed
        longest ago."""
        cap = cap_bytes(self.settings)
        con = self._db()
        while self._total > cap:
            row = con.execute("SELECT * FROM copies ORDER BY previous DESC, mtime_ns ASC LIMIT 1").fetchone()
            if row is None:
                self._total = 0
                return
            self._drop(row)

    def sweep(self) -> int:
        """Removes earlier versions older than 3 days, copies of files gone for 30 days, and
        copies whose blob is missing. (Files a restore moved aside are yours: never removed here.)"""
        con, now, n = self._db(), self.clock(), 0
        old = con.execute("SELECT * FROM copies WHERE (previous=1 AND saved<?) OR (gone_at>0 AND gone_at<?)",
                          (now - PREVIOUS_KEEP_S, now - GONE_KEEP_S)).fetchall()
        for row in old:
            self._drop(row)
            n += 1
        folder = copies_dir(self.settings)
        for row in con.execute("SELECT * FROM copies").fetchall():
            if not (folder / row["blob"]).is_file():
                con.execute("DELETE FROM copies WHERE id=?", (row["id"],))
                self._total -= row["size"]
                n += 1
        self._make_room()
        return n
