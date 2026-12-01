"""Offline malware fingerprints: MalwareBazaar's (abuse.ch) list of SHA-256 hashes of known malware
(contract: tacoguard/phase5.py, "Offline malware fingerprints").

    refresh(settings, store, progress=None) -> dict
        {"state": "ok" | "offline" | "error" | "off" | "no_key", "message", "count", "updated",
         "changed"}. Never raises. Contacts abuse.ch at most every 4 hours.
    class BazaarHashDetector(settings)      a Detector (detect/base.py) named "bazaar"
    read_info(settings) -> dict             the small file next to the list ({} when there is none)
    current_file(settings) -> Path | None   the list file in use

Where the list comes from (abuse.ch's documentation, read 2026-11-29)
    https://mb-api.abuse.ch/v2/files/exports/<your Auth-Key>/sha256_full.txt.zip   every fingerprint,
        made once an hour, a zip with one text file
    https://mb-api.abuse.ch/v2/files/exports/<your Auth-Key>/sha256_recent.txt     the last 48 hours,
        made every 5 minutes, plain text
    A free abuse.ch Auth-Key is required (the addresses without a key answer "410 Gone"). The key
    sits in the download address (abuse.ch's own design), so it is never written to a log, an error
    or a status message, and it is never sent as a header (a header would follow a redirect).
    abuse.ch serves each "full" file at most 4 times per account per day and asks for one full
    download a day with the recent list in between. TacoGuard downloads the full list once, then
    only the recent list (at most every 4 hours), and the full list again only when the PC missed
    more than the recent list covers, or after 30 days (that also drops fingerprints abuse.ch
    withdrew as false alarms).
    abuse.ch terms: not-for-profit use, never for training an AI model. Only fingerprints are
    downloaded, never a malware file.

Files in settings.hashdb_dir
    malwarebazaar-<id>.bin   sorted, unique 32-byte SHA-256 records, nothing else
    malwarebazaar.json       which .bin is in use, count, size, checksum, updated, source, last full
    A new list is always written under a NEW name and malwarebazaar.json is switched to it: Windows
    does not let a file be replaced while a program has it mapped, and the guard keeps it mapped.
    Readers notice the switch within 30 seconds; old files are removed by a later refresh.

Memory: the detector maps the file (mmap) and does one binary search per file checked. Building the
list sorts 250,000 fingerprints at a time into small files and merges those, so a list of any size
needs about 40 MB; adding the recent list streams the old file once.
"""
from __future__ import annotations

import binascii
import hashlib
import heapq
import json
import logging
import mmap
import os
import re
import shutil
import threading
import time
import uuid
import zipfile
from pathlib import Path

from ..model import Confidence, Finding, ScanItem, plain_error
from .base import DetectorNote, DetectorUnavailable
from .hashsets import sha256_of

log = logging.getLogger("tacoguard.bazaar")

ENGINE = "bazaar"
RULE = "in MalwareBazaar's collection"
SOURCE = "MalwareBazaar (abuse.ch)"
SAMPLE_URL = "https://bazaar.abuse.ch/sample/{}/"

EXPORT_BASE = "https://mb-api.abuse.ch/v2/files/exports/"
FULL_NAME = "sha256_full.txt.zip"
RECENT_NAME = "sha256_recent.txt"

BASE_NAME = "malwarebazaar"
INFO_NAME = BASE_NAME + ".json"
META_KEY = "bazaar_hashes"                 # store meta: when abuse.ch was last asked
REC = 32

MIN_INTERVAL_S = 4 * 3600                  # never contact abuse.ch more often than this
FULL_MIN_INTERVAL_S = 24 * 3600            # the full list at most once a day (abuse.ch's request)
FULL_RETRY_S = 6 * 3600                    # ... or every 6 hours while there is no list at all
RECENT_COVERS_S = 44 * 3600                # the recent list holds 48 hours
FULL_EVERY_S = 30 * 24 * 3600              # a fresh full list drops withdrawn fingerprints
MAX_WAIT_S = 26 * 3600                     # the longest a "wait" answer from the server is honoured

MAX_FULL_DOWNLOAD = 512 * 1024**2          # the zip
MAX_FULL_TEXT = 1024**3                    # unpacked: room for about 15 million fingerprints
MAX_RECENT_DOWNLOAD = 32 * 1024**2
MIN_FULL_COUNT = 10_000                    # a real full list has far more; fewer is the wrong file
SHRINK_LIMIT = 0.5
MAX_LINE = 4096
CHUNK_RECORDS = 250_000                    # sorted in memory at a time (about 25 MB)
DOWNLOAD_LIMIT_S = 30 * 60
RELOAD_CHECK_S = 30.0                      # how often an open detector looks for a newer list
COPY_BLOCK = 4 * 1024**2

KEY_RX = re.compile(r"^[A-Za-z0-9_\-]{16,128}$")
NO_KEY_MSG = ("Add your free abuse.ch key in Settings to keep MalwareBazaar's fingerprints of known "
              "malware on this PC.")
OFF_MSG = "The offline malware fingerprints are turned off in Settings."
BUSY_MSG = ("The malware fingerprints are being updated right now (by another part of TacoGuard). "
            "Try again in a few minutes.")
KEPT = "TacoGuard kept the fingerprints it already had."

REFRESH_LOCK_NAME = "refresh.lock"
REFRESH_LOCK_STALE_S = 60 * 60
_refresh_lock = threading.Lock()


class ListRefused(Exception):
    """A download that failed a check; plain words (the list in use stays)."""


def _now() -> float:
    return time.time()


# ---------------------------------------------------------------------------------------------
# The small file next to the list
# ---------------------------------------------------------------------------------------------

def _dir(settings) -> Path:
    return Path(settings.hashdb_dir)


def _info_path(settings) -> Path:
    return _dir(settings) / INFO_NAME


def _read_json(path: Path) -> dict:
    try:
        d = json.loads(Path(path).read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=1), encoding="utf-8")
    for attempt in range(8):               # a reader may have the file open for a moment
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            if attempt == 7:
                raise
            time.sleep(0.05)


_FILE_RX = re.compile(r"^" + BASE_NAME + r"-[0-9a-f]{12}\.bin$")


def read_info(settings) -> dict:
    """{"file", "count", "size", "sha256", "updated", "source", "last_full", "added"} of the list in
    use, or {} when there is none or the small file does not fit the list file."""
    info = _read_json(_info_path(settings))
    name = str(info.get("file") or "")
    if not _FILE_RX.match(name):
        return {}
    try:
        count, size = int(info.get("count") or 0), int(info.get("size") or 0)
        if count <= 0 or size != count * REC or (_dir(settings) / name).stat().st_size != size:
            return {}
    except (OSError, TypeError, ValueError):
        return {}
    return info


def current_file(settings) -> Path | None:
    info = read_info(settings)
    return _dir(settings) / info["file"] if info else None


def _num(value) -> float:
    try:
        return float(value or 0)
    except (TypeError, ValueError):
        return 0.0


def _day(epoch) -> str:
    try:
        return time.strftime("%Y-%m-%d", time.localtime(float(epoch))) if epoch else "an earlier day"
    except (TypeError, ValueError, OverflowError, OSError):
        return "an earlier day"


def _clock(epoch: float) -> str:
    try:
        local = time.localtime(epoch)
    except (ValueError, OverflowError, OSError):
        return "later"
    if abs(epoch - _now()) > 20 * 3600:
        return time.strftime("%Y-%m-%d %H:%M", local)
    return time.strftime("%H:%M", local)


# ---------------------------------------------------------------------------------------------
# Sorted record files
# ---------------------------------------------------------------------------------------------

def _find(mm, count: int, rec: bytes, lo: int = 0) -> int:
    """Index of the first record >= rec (bisect_left over the mapped file)."""
    hi = count
    while lo < hi:
        mid = (lo + hi) // 2
        if mm[mid * REC:mid * REC + REC] < rec:
            lo = mid + 1
        else:
            hi = mid
    return lo


def _has(mm, count: int, rec: bytes) -> bool:
    i = _find(mm, count, rec)
    return i < count and mm[i * REC:i * REC + REC] == rec


def _take_lines(lines, chunk: list, label: str) -> None:
    for ln in lines:
        ln = ln.strip()
        if not ln or ln[:1] == b"#":
            continue
        if len(ln) != 64:
            raise ListRefused(f"The {label} wasn't a list of fingerprints (a line was not 64 "
                              f"characters long), so it was not used. {KEPT}")
        try:
            chunk.append(binascii.unhexlify(ln))
        except (binascii.Error, ValueError):
            raise ListRefused(f"The {label} wasn't a list of fingerprints (a line had other characters "
                              f"than 0-9 and a-f), so it was not used. {KEPT}") from None


def _write_run(chunk: list, workdir: Path, runs: list) -> None:
    chunk.sort()
    path = workdir / f"run-{len(runs):04d}.bin"
    with open(path, "wb") as f:
        f.write(b"".join(chunk))
    runs.append(path)
    chunk.clear()


def _parse_runs(stream, workdir: Path, max_bytes: int, label: str) -> list[Path]:
    """Reads the text from `stream` block by block, checks every line, and writes the fingerprints
    as sorted files of at most CHUNK_RECORDS records. Raises ListRefused."""
    runs: list[Path] = []
    chunk: list[bytes] = []
    tail = b""
    total = 0
    first = True
    while True:
        block = stream.read(1 << 20)
        if not block:
            break
        total += len(block)
        if total > max_bytes:
            raise ListRefused(f"The {label} was far bigger than expected, so it was not used. {KEPT}")
        if first:
            first = False
            if block[:3] == b"\xef\xbb\xbf":
                block = block[3:]
            if block.lstrip()[:1] == b"<":
                raise ListRefused(f"abuse.ch sent a web page instead of the {label}, so it was not "
                                  f"used. {KEPT}")
        parts = (tail + block).split(b"\n")
        tail = parts.pop()
        if len(tail) > MAX_LINE:
            raise ListRefused(f"The {label} wasn't a list of fingerprints, so it was not used. {KEPT}")
        _take_lines(parts, chunk, label)
        if len(chunk) >= CHUNK_RECORDS:
            _write_run(chunk, workdir, runs)
    _take_lines([tail], chunk, label)
    if chunk:
        _write_run(chunk, workdir, runs)
    return runs


def _records(path: Path):
    with open(path, "rb") as f:
        while True:
            block = f.read(REC * 8192)
            if not block:
                return
            for i in range(0, len(block), REC):
                yield block[i:i + REC]


def _merge_runs(runs: list[Path], out: Path) -> int:
    """The sorted run files as one sorted file without repeats. Returns the record count."""
    iters = [_records(p) for p in runs]
    count = 0
    prev = None
    buf: list[bytes] = []
    try:
        with open(out, "wb") as f:
            for rec in heapq.merge(*iters):
                if rec == prev:
                    continue
                prev = rec
                buf.append(rec)
                if len(buf) >= 16384:
                    f.write(b"".join(buf))
                    count += len(buf)
                    buf.clear()
            f.write(b"".join(buf))
            count += len(buf)
    finally:
        for it in iters:
            it.close()
    return count


def _open_map(path: Path):
    """(mmap, record count) of a record file, read-only. Raises OSError / ValueError."""
    with open(path, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        if size <= 0 or size % REC:
            raise ValueError("not a record file")
        return mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ), size // REC


def _write_final(out: Path, pieces) -> tuple[int, str]:
    """Writes the byte pieces to a .tmp file, flushes it to disk and renames it to `out` (a new
    name: nobody has it open). Returns (bytes written, sha256)."""
    tmp = out.with_name(out.name + ".tmp")
    h = hashlib.sha256()
    size = 0
    try:
        with open(tmp, "wb") as f:
            for piece in pieces:
                f.write(piece)
                h.update(piece)
                size += len(piece)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, out)
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return size, h.hexdigest()


def _slices(mm, start: int, end: int):
    """mm[start:end] (byte offsets) in pieces of at most COPY_BLOCK."""
    while start < end:
        stop = min(end, start + COPY_BLOCK)
        yield mm[start:stop]
        start = stop


def _union(base: Path | None, add: Path, counter: dict):
    """The byte pieces of `base` with the records of `add` put in at their places (both sorted and
    unique; `add` is the small one). counter["added"] = records that were not in base."""
    add_mm, add_n = _open_map(add)
    try:
        if base is None:
            counter["added"] = add_n
            yield from _slices(add_mm, 0, add_n * REC)
            return
        base_mm, base_n = _open_map(base)
        try:
            done = 0                                    # records of base already written
            new: list[bytes] = []
            for i in range(add_n):
                rec = add_mm[i * REC:i * REC + REC]
                pos = _find(base_mm, base_n, rec, done)
                if pos < base_n and base_mm[pos * REC:pos * REC + REC] == rec:
                    continue
                if pos > done:
                    if new:
                        yield b"".join(new)
                        new.clear()
                    yield from _slices(base_mm, done * REC, pos * REC)
                    done = pos
                new.append(rec)
                counter["added"] = counter.get("added", 0) + 1
            if new:
                yield b"".join(new)
            yield from _slices(base_mm, done * REC, base_n * REC)
        finally:
            base_mm.close()
    finally:
        add_mm.close()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


# ---------------------------------------------------------------------------------------------
# Reading a download (plain text, or a zip with exactly one text file)
# ---------------------------------------------------------------------------------------------

def _is_zip(path: Path) -> bool:
    try:
        with open(path, "rb") as f:
            return f.read(4) in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
    except OSError:
        return False


def _zip_member(z: zipfile.ZipFile, max_text: int, label: str) -> zipfile.ZipInfo:
    members = z.infolist()
    if len(members) != 1:
        raise ListRefused(f"The {label} should be a zip with one file in it but had {len(members)}, "
                          f"so it was not unpacked. {KEPT}")
    info = members[0]
    name = info.filename
    if info.is_dir() or not name or any(c in name for c in "/\\:") or name in (".", "..") \
            or name.startswith("."):
        raise ListRefused(f"The {label} had a file with an unsafe name in it, so it was not unpacked. "
                          f"{KEPT}")
    if info.flag_bits & 0x1:
        raise ListRefused(f"The {label} was locked with a password, so it was not unpacked. {KEPT}")
    if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        raise ListRefused(f"The {label} was packed in a way TacoGuard does not unpack, so it was not "
                          f"used. {KEPT}")
    if info.file_size > max_text:
        raise ListRefused(f"The {label} unpacks to far more than expected, so it was not unpacked. "
                          f"{KEPT}")
    return info


def build_from_download(download: Path, workdir: Path, out: Path, max_text: int, label: str) -> int:
    """Checks a downloaded list (text, or a zip with one text file; nothing is unpacked to disk as
    a file of its own name) and writes its fingerprints to `out` as sorted unique records. Returns
    the count. Raises ListRefused."""
    workdir.mkdir(parents=True, exist_ok=True)
    try:
        if _is_zip(download):
            try:
                with zipfile.ZipFile(download) as z:
                    info = _zip_member(z, max_text, label)
                    with z.open(info) as member:           # stops at the size the zip declares
                        runs = _parse_runs(member, workdir, max_text, label)
            except (zipfile.BadZipFile, zipfile.LargeZipFile, EOFError, NotImplementedError,
                    RuntimeError, ValueError):
                raise ListRefused(f"The {label} was damaged (the zip could not be read), so it was "
                                  f"not used. {KEPT}") from None
        else:
            with open(download, "rb") as f:
                runs = _parse_runs(f, workdir, max_text, label)
        if not runs:
            with open(out, "wb"):
                pass
            return 0
        return _merge_runs(runs, out)
    finally:
        for p in workdir.glob("run-*.bin"):
            try:
                p.unlink()
            except OSError:
                pass


# ---------------------------------------------------------------------------------------------
# Download
# ---------------------------------------------------------------------------------------------

def http_open(url: str, headers: dict | None = None):
    """setup_fetch's checked HTTPS opener (hosts limited to config.ENDPOINTS, timeouts, winroots).
    Tests replace this function; while pytest runs the real one never goes on the internet."""
    from .. import setup_fetch
    if os.environ.get("PYTEST_CURRENT_TEST"):
        raise setup_fetch.FetchError("Tests never download the malware fingerprints.", kind="offline")
    return setup_fetch._open(url, headers)


def _mask(text, key: str | None) -> str:
    text = str(text or "")
    if key:
        text = text.replace(key, "(your key)")
    return text


def _download(url: str, dest: Path, max_bytes: int, label: str) -> int:
    """Streams the download into `dest` (never held in memory). Raises setup_fetch.FetchError."""
    from .. import setup_fetch
    dest.parent.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    total = 0
    with http_open(url) as resp:
        with open(dest, "wb") as out:
            while True:
                block = resp.read(64 * 1024)
                if not block:
                    break
                total += len(block)
                if total > max_bytes:
                    raise setup_fetch.FetchError(
                        f"The {label} was bigger than {max_bytes // 1024**2} MB, so it was thrown "
                        f"away. {KEPT}", kind="too_big")
                if time.monotonic() - started > DOWNLOAD_LIMIT_S:
                    raise setup_fetch.FetchError(setup_fetch.TOO_SLOW_DOWNLOAD, kind="too_slow")
                out.write(block)
    return total


def _retry_after(err) -> float:
    """Seconds the server asked us to wait (a 429 answer's Retry-After), 0 when it didn't say."""
    try:
        headers = getattr(getattr(err, "__cause__", None), "headers", None)
        value = int(str(headers.get("Retry-After")).strip()) if headers is not None else 0
    except (TypeError, ValueError, AttributeError):
        return 0.0
    return float(max(0, min(value, MAX_WAIT_S)))


def _get_key(settings) -> str | None:
    try:
        from .. import secrets as tg_secrets
        key = tg_secrets.get_key(settings, "abusech")
    except Exception:
        return None
    key = (key or "").strip()
    return key or None


def _key_stamp(settings) -> str:
    """Changes when the key is saved again (no part of the key is in it)."""
    try:
        from .. import secrets as tg_secrets
        return str(tg_secrets.key_stamp(settings, "abusech"))
    except Exception:
        return ""


def _has_key(settings) -> bool:
    try:
        from .. import secrets as tg_secrets
        return bool(tg_secrets.has_key(settings, "abusech"))
    except Exception:
        return False


# ---------------------------------------------------------------------------------------------
# When abuse.ch was last asked (store meta; a small file when there is no store)
# ---------------------------------------------------------------------------------------------

def _load_state(settings, store) -> dict:
    if store is not None:
        try:
            d = json.loads(store.get_meta(META_KEY) or "null")
        except Exception:
            d = None
    else:
        d = _read_json(_dir(settings) / "state.json")
    return d if isinstance(d, dict) else {}


def _save_state(settings, store, state: dict) -> None:
    try:
        if store is not None:
            store.set_meta(META_KEY, json.dumps(state))
        else:
            _write_json(_dir(settings) / "state.json", state)
    except Exception:
        pass


def _take_file_lock(settings) -> Path | None:
    """One refresh at a time across TacoGuard's processes: a file made with O_CREAT | O_EXCL.
    One older than an hour was left by a run that died and is taken over."""
    path = _dir(settings) / REFRESH_LOCK_NAME
    for attempt in (1, 2):
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            try:
                age = time.time() - path.stat().st_mtime
            except OSError:
                continue
            if attempt == 1 and age > REFRESH_LOCK_STALE_S:
                try:
                    path.unlink()
                except OSError:
                    return None
                continue
            return None
        except OSError:
            return None
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps({"pid": os.getpid(), "time": time.time()}))
        return path
    return None


def _clean(settings, keep: str = "") -> None:
    """Removes list files that are no longer in use (one still mapped by a running reader stays
    until a later run) and what a run that died left behind."""
    folder = _dir(settings)
    now = time.time()
    try:
        entries = list(folder.iterdir())
    except OSError:
        return
    for p in entries:
        try:
            if p.name == "staging" and p.is_dir():
                for sub in p.iterdir():
                    if now - sub.stat().st_mtime > 3600:
                        shutil.rmtree(sub, ignore_errors=True) if sub.is_dir() else sub.unlink()
            elif keep and _FILE_RX.match(p.name) and p.name != keep:
                p.unlink()
            elif p.name.startswith(BASE_NAME + "-") and p.name.endswith(".bin.tmp") \
                    and now - p.stat().st_mtime > 3600:
                p.unlink()
        except OSError:
            pass


# ---------------------------------------------------------------------------------------------
# Refresh (the updater's component "malware_hashes")
# ---------------------------------------------------------------------------------------------

def _result(state: str, message: str, info: dict | None = None, changed: bool = False) -> dict:
    info = info or {}
    return {"state": state, "message": message, "count": int(info.get("count") or 0),
            "updated": _num(info.get("updated")), "changed": bool(changed)}


def _have_words(info: dict) -> str:
    return f"{int(info['count']):,} MalwareBazaar fingerprints of known malware on this PC. " if info else ""


def refresh(settings, store=None, progress=None) -> dict:
    """Downloads, checks and switches to the newest list (see the module text). Never raises."""
    key = None
    try:
        if not getattr(settings, "malware_hashes", True):
            return _result("off", OFF_MSG, read_info(settings))
        key = _get_key(settings)
        if not key:
            return _result("no_key", NO_KEY_MSG, read_info(settings))
        if not KEY_RX.match(key):
            return _result("error", "Your abuse.ch key doesn't look right (it should be letters and "
                                    "numbers only). Check it in Settings.", read_info(settings))
        if not _refresh_lock.acquire(blocking=False):
            return _result("ok", BUSY_MSG, read_info(settings))
        try:
            _dir(settings).mkdir(parents=True, exist_ok=True)
            lock = _take_file_lock(settings)
            if lock is None:
                return _result("ok", BUSY_MSG, read_info(settings))
            try:
                res = _refresh_locked(settings, store, progress or (lambda msg: None), key)
            finally:
                try:
                    lock.unlink(missing_ok=True)
                except OSError:
                    pass
        finally:
            _refresh_lock.release()
        res["message"] = _mask(res["message"], key)
        return res
    except OSError as e:
        return _result("error", f"Could not save the malware fingerprints ({plain_error(e)}). {KEPT}",
                       _safe_info(settings))
    except Exception as e:                               # never raise, never show raw text
        log.warning("malware fingerprints refresh failed: %s", _mask(type(e).__name__, key))
        return _result("error", f"Something unexpected went wrong with the malware fingerprints. {KEPT}",
                       _safe_info(settings))


def _safe_info(settings) -> dict:
    try:
        return read_info(settings)
    except Exception:
        return {}


def _refresh_locked(settings, store, progress, key: str) -> dict:
    from .. import setup_fetch
    now = _now()
    info = read_info(settings)
    state = _load_state(settings, store)
    _clean(settings, keep=str(info.get("file") or ""))

    wait_until = _num(state.get("retry_at"))
    if now < wait_until <= now + MAX_WAIT_S:
        return _result("ok" if info else "error", _have_words(info) + "abuse.ch asked TacoGuard to wait; "
                       f"the next check is after {_clock(wait_until)}.", info)
    last = _num(state.get("last_contact"))
    # a key that was refused and has been saved again since is tried at once
    stamp = _key_stamp(settings)
    new_key = bool(state.get("refused_key")) and bool(stamp) and state.get("refused_key") != stamp
    if 0 <= now - last < MIN_INTERVAL_S and not new_key:
        return _result("ok" if info else "error", _have_words(info) + "abuse.ch was asked less than 4 "
                       f"hours ago; the next check is after {_clock(last + MIN_INTERVAL_S)}.", info)

    if info and _sha256_file(_dir(settings) / info["file"]) != info.get("sha256"):
        log.warning("the malware fingerprint file does not match its checksum; downloading it again")
        info = {}
    want_full = (not info or now - _num(info.get("updated")) > RECENT_COVERS_S
                 or now - _num(info.get("last_full")) > FULL_EVERY_S)
    if want_full:
        since_try = now - _num(state.get("last_full_try"))
        full_wait = _num(state.get("full_retry_at"))
        if 0 <= since_try < (FULL_MIN_INTERVAL_S if info else FULL_RETRY_S) or \
                now < full_wait <= now + MAX_WAIT_S:
            if not info:
                nxt = max(full_wait, _num(state.get("last_full_try")) + FULL_RETRY_S)
                return _result("error", "The full list of malware fingerprints could not be downloaded "
                               f"a short while ago; TacoGuard tries again after {_clock(nxt)}.", info)
            want_full = False                            # the recent list still helps meanwhile

    label = "full list of malware fingerprints" if want_full else "list of new malware fingerprints"
    name = FULL_NAME if want_full else RECENT_NAME
    work = _dir(settings) / "staging" / uuid.uuid4().hex[:12]
    work.mkdir(parents=True)
    try:
        progress(f"Downloading MalwareBazaar's {label}...")
        if want_full:
            state["last_full_try"] = now
            _save_state(settings, store, state)          # a download cut short counts at abuse.ch too
        try:
            _download(EXPORT_BASE + key + "/" + name, work / "download",
                      MAX_FULL_DOWNLOAD if want_full else MAX_RECENT_DOWNLOAD, label)
        except setup_fetch.FetchError as e:
            return _fetch_failed(settings, store, state, info, e, want_full, now, key)
        state["last_contact"] = now
        state.pop("retry_at", None)
        state.pop("refused_key", None)
        _save_state(settings, store, state)
        progress(f"Checking the {label}...")
        try:
            return _install(settings, info, work, want_full, now, label)
        except ListRefused as e:
            return _result("error", str(e), info)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _fetch_failed(settings, store, state: dict, info: dict, e, want_full: bool, now: float,
                  key: str) -> dict:
    if e.kind == "offline":
        if want_full:
            state.pop("last_full_try", None)             # nothing was served: try again next time
            _save_state(settings, store, state)
        msg = (f"No internet: using the malware fingerprints from {_day(info.get('updated'))}." if info
               else "No internet: the malware fingerprints have not been downloaded yet.")
        return _result("offline", msg, info)
    state["last_contact"] = now                          # the server answered: counts for the limit
    code = e.code if e.kind == "http" else 0
    if code in (401, 403):
        state["refused_key"] = _key_stamp(settings)
        if want_full:
            state.pop("last_full_try", None)             # nothing was served
        msg = "abuse.ch did not accept your key. Check it in Settings (auth.abuse.ch shows your key)."
    elif code == 429:
        until = now + (_retry_after(e) or MIN_INTERVAL_S)
        state["full_retry_at" if want_full else "retry_at"] = until
        msg = ("abuse.ch has served today's share of the full list to your account already; TacoGuard "
               f"tries again after {_clock(until)}." if want_full else
               f"abuse.ch asked TacoGuard to wait; it tries again after {_clock(until)}.")
    elif code == 404:
        msg = ("abuse.ch says the list of malware fingerprints is not at its usual address. "
               f"{KEPT if info else 'TacoGuard tries again later.'}")
    else:
        msg = _mask(str(e), key)
    _save_state(settings, store, state)
    return _result("error", msg, info)


def _install(settings, info: dict, work: Path, full: bool, now: float, label: str) -> dict:
    folder = _dir(settings)
    fresh = work / "fresh.bin"
    count = build_from_download(work / "download", work, fresh,
                                MAX_FULL_TEXT if full else MAX_RECENT_DOWNLOAD, label)
    old_count = int(info.get("count") or 0)
    if full:
        if count < MIN_FULL_COUNT:
            raise ListRefused(f"The {label} had only {count:,} fingerprints in it (far fewer than "
                              f"MalwareBazaar holds), so it was not used. {KEPT}")
        if old_count and count < SHRINK_LIMIT * old_count:
            raise ListRefused(f"The new {label} has far fewer fingerprints than the last one "
                              f"({count:,} instead of {old_count:,}), so it was not used. {KEPT}")
        base = None
    else:
        base = folder / info["file"]
        if count == 0:
            _write_json(_info_path(settings), {**info, "updated": now})
            return _result("ok", f"MalwareBazaar's fingerprints are up to date ({old_count:,} "
                                 "fingerprints of known malware).", {**info, "updated": now})
    name = f"{BASE_NAME}-{uuid.uuid4().hex[:12]}.bin"
    counter = {"added": 0}
    size, sha = _write_final(folder / name, _union(base, fresh, counter))
    added = counter["added"]
    if not full and not added:
        (folder / name).unlink(missing_ok=True)
        _write_json(_info_path(settings), {**info, "updated": now})
        return _result("ok", f"MalwareBazaar's fingerprints are up to date ({old_count:,} fingerprints "
                             "of known malware).", {**info, "updated": now})
    new = {"file": name, "count": size // REC, "size": size, "sha256": sha, "updated": now,
           "source": SOURCE, "last_full": now if full else _num(info.get("last_full")),
           "added": added if not full else 0}
    try:
        _write_json(_info_path(settings), new)
    except BaseException:
        (folder / name).unlink(missing_ok=True)
        raise
    _clean(settings, keep=name)
    if full:
        msg = (f"MalwareBazaar's fingerprints of known malware were downloaded: {new['count']:,} "
               "fingerprints.")
    else:
        msg = (f"MalwareBazaar's fingerprints were updated: {added:,} new, {new['count']:,} in all.")
    return _result("ok", msg, new, changed=True)


# ---------------------------------------------------------------------------------------------
# The detector
# ---------------------------------------------------------------------------------------------

EMPTY_SHA256 = hashlib.sha256(b"").hexdigest()           # an empty file is never "known malware"


class BazaarHashDetector:
    name = ENGINE
    scans_members = True

    def __init__(self, settings):
        self.settings = settings
        self._mm = None
        self._count = 0
        self._file = ""
        self._stamp = None                               # the small file's (mtime_ns, size) when mapped
        self._checked = 0.0
        self._lock = threading.Lock()

    # ---- status ------------------------------------------------------------------------------
    def version(self) -> str:
        try:
            info = read_info(self.settings)
        except Exception:
            info = {}
        return f"bazaar-{str(info.get('sha256') or '')[:12]}" if info.get("sha256") else "bazaar-none"

    def status(self) -> dict:
        try:
            info = read_info(self.settings)
            if not info:
                msg = ("MalwareBazaar's fingerprints of known malware have not been downloaded yet "
                       "(they come with the next update check)." if _has_key(self.settings) else NO_KEY_MSG)
                return {"ready": False, "message": msg, "version": "bazaar-none", "updated": 0.0, "count": 0}
            count = int(info["count"])
            return {"ready": True, "version": self.version(), "updated": _num(info.get("updated")),
                    "count": count,
                    "message": f"MalwareBazaar: {count:,} fingerprints of known malware, checked on "
                               f"{_day(info.get('updated'))}."}
        except Exception as e:                           # status must never raise
            return {"ready": False, "version": "bazaar-none", "updated": 0.0, "count": 0,
                    "message": f"Could not read the malware fingerprints: {plain_error(e)}"}

    # ---- open / close ------------------------------------------------------------------------
    def _info_stamp(self):
        try:
            st = os.stat(_info_path(self.settings))
            return (st.st_mtime_ns, st.st_size)
        except OSError:
            return None

    def _map(self) -> bool:
        """Maps the list in use. False when there is none. Raises OSError / ValueError when the
        file is there but cannot be used."""
        stamp = self._info_stamp()
        info = read_info(self.settings)
        if not info:
            self._stamp = stamp
            return False
        if info["file"] == self._file and self._mm is not None:
            self._stamp = stamp
            return True
        mm, count = _open_map(_dir(self.settings) / info["file"])
        try:
            if count != int(info["count"]) or not _looks_sorted(mm, count):
                raise ValueError("not a sorted record file")
        except BaseException:
            mm.close()
            raise
        old = self._mm
        self._mm, self._count, self._file, self._stamp = mm, count, info["file"], stamp
        if old is not None:
            old.close()
        return True

    def open(self) -> None:
        """Maps the list. No list yet (no key, first download not done): opens with nothing to
        match, like the known-bad lists when they are empty (has_signatures() says False)."""
        with self._lock:
            self._close()
            try:
                self._map()
            except (OSError, ValueError) as e:
                raise DetectorUnavailable("The malware fingerprints could not be read "
                                          f"({plain_error(e)}); the next update check downloads them "
                                          "again.") from None
            self._checked = time.monotonic()

    def has_signatures(self) -> bool:
        return self._mm is not None and self._count > 0

    def _close(self) -> None:
        mm, self._mm = self._mm, None
        self._count, self._file, self._stamp = 0, "", None
        if mm is not None:
            try:
                mm.close()
            except (OSError, ValueError, BufferError):
                pass

    def close(self) -> None:
        with self._lock:
            self._close()

    def _reload_if_newer(self) -> None:
        now = time.monotonic()
        if now - self._checked < RELOAD_CHECK_S:
            return
        self._checked = now
        if self._info_stamp() == self._stamp:
            return
        try:
            self._map()                                  # a failed switch keeps the old mapping
        except (OSError, ValueError):
            pass

    # ---- scan --------------------------------------------------------------------------------
    # The list changes every few hours. Its version is NOT part of the "already checked" memory
    # (the clean cache): on 2026-11-29 a new list made the guard read every running program again
    # at once, and it ran out of its 512 MB allowance. Instead the scan engine asks contains()
    # with the fingerprint it remembered for an already-checked file (microseconds, no reading).
    cache_neutral = True

    def contains(self, sha256_hex: str) -> bool:
        """True when this fingerprint is in the list. Never raises."""
        try:
            rec = bytes.fromhex(sha256_hex or "")
        except ValueError:
            return False
        if len(rec) != REC or sha256_hex.lower() == EMPTY_SHA256:
            return False
        try:
            with self._lock:
                self._reload_if_newer()
                return self._mm is not None and _has(self._mm, self._count, rec)
        except Exception:
            return False

    def scan(self, item: ScanItem) -> list[Finding]:
        with self._lock:
            self._reload_if_newer()
            if self._mm is None:
                return []
            sha = sha256_of(item)
            if sha == EMPTY_SHA256:
                return []
            try:
                rec = bytes.fromhex(sha)
            except ValueError:
                return []
            if len(rec) != REC or not _has(self._mm, self._count, rec):
                return []
        # A copy in the collection is a hint, not proof: it also holds harmless files that malware
        # brought along (found 2026-11-29: Google's signed AdbWinApi.dll from Android's tools made a
        # zip of the user's own program "malware"). So: MEDIUM ("suspicious" on its own); a file
        # inside an archive that carries a valid digital signature is not counted at all (for the
        # file on disk the scan engine's signed-program rule does the same); and the MalwareBazaar
        # lookup, which knows the malware's name, replaces this finding when it can be asked.
        signer = self._member_signer(item)
        if signer:
            raise DetectorNote(f"MalwareBazaar's collection has a copy of '{item.member}', but that file has a "
                               f"valid digital signature from {signer}, so it was not counted. (The collection "
                               "also holds harmless files that malware brought along.)")
        return [Finding(ENGINE, RULE, Confidence.MEDIUM, SOURCE,
                        detail="MalwareBazaar keeps a copy of this exact file; not proof on its own, because "
                               "the collection also holds harmless files that malware brought along",
                        member=item.member, author="abuse.ch", license="abuse.ch terms of use",
                        reference=SAMPLE_URL.format(sha))]

    def _member_signer(self, item: ScanItem) -> str:
        """The signer of a program found INSIDE an archive (its bytes are in memory), "" when it
        has no valid signature or is not a program. The bytes are written to TacoGuard's own tmp
        folder for the moment Windows needs to check them, then removed."""
        data = item.data
        if not item.member or not data or data[:2] != b"MZ" or len(data) > 256 * 1024 * 1024:
            return ""
        tmp = None
        try:
            from .. import signing, winpath
            folder = Path(self.settings.tmp_dir)
            folder.mkdir(parents=True, exist_ok=True)
            tmp = folder / f"sig-{uuid.uuid4().hex}.bin"
            tmp.write_bytes(data)
            info = signing.check_signature(winpath.to_long(str(tmp)))
            return (info.signer or "a publisher Windows trusts") if info.valid else ""
        except Exception:
            return ""
        finally:
            if tmp is not None:
                try:
                    tmp.unlink()
                except OSError:
                    pass


def _looks_sorted(mm, count: int) -> bool:
    """A quick look (about 256 records spread over the file must rise, and so must the last
    two), not a full check: the refresh verifies the whole file's checksum before it adds to it."""
    if count < 2:
        return count == 1
    step = max(1, (count - 1) // 256)
    prev = mm[0:REC]
    for i in range(step, count, step):
        rec = mm[i * REC:i * REC + REC]
        if not prev < rec:
            return False
        prev = rec
    return mm[(count - 2) * REC:(count - 1) * REC] < mm[(count - 1) * REC:count * REC]
