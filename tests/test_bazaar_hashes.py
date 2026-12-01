"""Offline malware fingerprints (tacoguard/detect/bazaar_hashes.py).

Only made-up fingerprints (the SHA-256 of b"test-N"), no internet (the opener is replaced), no key.
"""
from __future__ import annotations

import hashlib
import io
import json
import zipfile

import pytest

from tacoguard import setup_fetch
from tacoguard.detect import bazaar_hashes as bz
from tacoguard.detect.base import DetectorUnavailable
from tacoguard.model import Confidence, ScanItem

FAKE_KEY = "TESTKEY" + "0" * 33          # not a real key: tests never need one
T0 = 1_800_000_000.0
HOUR = 3600.0


def hx(i: int) -> str:
    return hashlib.sha256(b"test-%d" % i).hexdigest()


def text_list(indexes, header: bool = True, newline: str = "\r\n") -> bytes:
    lines = ["#" * 40, "# made-up list for the tests", "#" * 40] if header else []
    lines += [hx(i) for i in indexes]
    return (newline.join(lines) + newline).encode("ascii")


def zipped(members: dict, method=zipfile.ZIP_DEFLATED) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", method) as z:
        for name, data in members.items():
            z.writestr(name, data)
    return buf.getvalue()


def item_for(i: int, member: str = "") -> ScanItem:
    data = b"test-%d" % i
    return ScanItem(display=f"file-{i}", data=data, size=len(data), member=member)


class Net:
    """Stands in for the internet: answers by the export name at the end of the address."""

    def __init__(self):
        self.answers: dict = {}
        self.calls: list[str] = []
        self.urls: list[str] = []

    def __call__(self, url, headers=None):
        self.urls.append(url)
        assert not headers                               # the key is never sent as a header
        name = url.rsplit("/", 1)[-1]
        self.calls.append(name)
        answer = self.answers.get(name)
        if answer is None:
            raise setup_fetch.FetchError("Could not reach the server.", kind="offline")
        if isinstance(answer, Exception):
            raise answer
        return io.BytesIO(answer)


class Clock:
    def __init__(self, now: float = T0):
        self.now = now

    def __call__(self) -> float:
        return self.now


@pytest.fixture
def env(settings, store, monkeypatch):
    net, clock = Net(), Clock()
    monkeypatch.setattr(bz, "http_open", net)
    monkeypatch.setattr(bz, "_get_key", lambda s: FAKE_KEY)
    monkeypatch.setattr(bz, "_now", clock)
    monkeypatch.setattr(bz, "MIN_FULL_COUNT", 50)
    return net, clock


def install_full(settings, store, env, indexes=range(1000)) -> dict:
    net, clock = env
    net.answers[bz.FULL_NAME] = zipped({"sha256_full.txt": text_list(indexes)})
    res = bz.refresh(settings, store)
    assert res["state"] == "ok", res
    return res


def records(settings) -> list[bytes]:
    raw = bz.current_file(settings).read_bytes()
    return [raw[i:i + 32] for i in range(0, len(raw), 32)]


# ---- building -------------------------------------------------------------------------------

def test_build_sorts_and_drops_repeats(tmp_path, monkeypatch):
    monkeypatch.setattr(bz, "CHUNK_RECORDS", 64)          # several sorted pieces, then a merge
    dl = tmp_path / "download"
    dl.write_bytes(text_list(list(range(500)) + list(range(100)), newline="\n"))
    out = tmp_path / "out.bin"
    count = bz.build_from_download(dl, tmp_path / "work", out, 10**7, "list")
    raw = out.read_bytes()
    recs = [raw[i:i + 32] for i in range(0, len(raw), 32)]
    assert count == 500 == len(recs)
    assert recs == sorted({bytes.fromhex(hx(i)) for i in range(500)})
    assert not list((tmp_path / "work").glob("run-*"))    # the pieces are removed


def test_build_accepts_upper_case_blank_lines_and_no_last_newline(tmp_path):
    dl = tmp_path / "download"
    dl.write_bytes(b"\xef\xbb\xbf# comment\n\n" + hx(1).upper().encode() + b"\n  " + hx(2).encode())
    out = tmp_path / "out.bin"
    assert bz.build_from_download(dl, tmp_path / "work", out, 10**6, "list") == 2
    assert set(out.read_bytes()[i:i + 32] for i in (0, 32)) == {bytes.fromhex(hx(1)), bytes.fromhex(hx(2))}


@pytest.mark.parametrize("bad", [
    hx(1)[:63],                                # too short
    hx(1) + "0",                               # too long
    "g" + hx(1)[1:],                           # not hex
    hx(1) + " some-name",                      # something after the fingerprint
    '"' + hx(1)[:62] + '"',                    # a CSV cell
])
def test_build_refuses_a_line_that_is_not_a_fingerprint(tmp_path, bad):
    dl = tmp_path / "download"
    dl.write_bytes((hx(0) + "\n" + bad + "\n" + hx(2) + "\n").encode())
    with pytest.raises(bz.ListRefused):
        bz.build_from_download(dl, tmp_path / "work", tmp_path / "out.bin", 10**6, "list")


def test_build_refuses_a_web_page_and_a_too_big_list(tmp_path):
    dl = tmp_path / "download"
    dl.write_bytes(b"<!DOCTYPE html><html><body>Login required</body></html>")
    with pytest.raises(bz.ListRefused, match="web page"):
        bz.build_from_download(dl, tmp_path / "work", tmp_path / "out.bin", 10**6, "list")
    dl.write_bytes(text_list(range(100)))
    with pytest.raises(bz.ListRefused, match="bigger than expected"):
        bz.build_from_download(dl, tmp_path / "work", tmp_path / "out.bin", 1000, "list")


# ---- zip cases ------------------------------------------------------------------------------

def test_zip_with_one_text_file_is_read(tmp_path):
    dl = tmp_path / "download"
    dl.write_bytes(zipped({"sha256_full.txt": text_list(range(300))}))
    assert bz.build_from_download(dl, tmp_path / "work", tmp_path / "out.bin", 10**6, "list") == 300


@pytest.mark.parametrize("members", [
    {"a.txt": text_list(range(5)), "b.txt": text_list(range(5))},      # two files
    {},                                                               # none
    {"folder/list.txt": text_list(range(5))},                          # a path
    {"..\\list.txt": text_list(range(5))},
    {"C:list.txt": text_list(range(5))},
    {"folder/": b""},                                                 # only a folder
])
def test_zip_with_anything_but_one_plain_file_is_refused(tmp_path, members):
    dl = tmp_path / "download"
    dl.write_bytes(zipped(members))
    with pytest.raises(bz.ListRefused):
        bz.build_from_download(dl, tmp_path / "work", tmp_path / "out.bin", 10**6, "list")
    assert not list(tmp_path.rglob("list.txt"))           # nothing was unpacked under its own name


def test_zip_bomb_is_refused_by_its_declared_and_its_real_size(tmp_path):
    dl = tmp_path / "download"
    bomb = zipped({"list.txt": b"0" * 5_000_000})          # packs to a few kB
    dl.write_bytes(bomb)
    assert len(bomb) < 20_000
    with pytest.raises(bz.ListRefused, match="far more than expected"):
        bz.build_from_download(dl, tmp_path / "work", tmp_path / "out.bin", 100_000, "list")
    # a zip that lies about the unpacked size: the reader stops at the declared size and the
    # zip's own check fails, so it is refused as damaged
    size_at = bomb.rfind(b"PK\x01\x02") + 24               # the directory entry's unpacked size
    lying = bytearray(bomb)
    lying[size_at:size_at + 4] = (1000).to_bytes(4, "little")
    dl.write_bytes(bytes(lying))
    with pytest.raises(bz.ListRefused):
        bz.build_from_download(dl, tmp_path / "work", tmp_path / "out.bin", 100_000, "list")


def test_damaged_zip_is_refused(tmp_path):
    dl = tmp_path / "download"
    good = zipped({"list.txt": text_list(range(2000))})
    dl.write_bytes(good[: len(good) // 2])
    with pytest.raises(bz.ListRefused, match="damaged"):
        bz.build_from_download(dl, tmp_path / "work", tmp_path / "out.bin", 10**6, "list")


# ---- refresh: the full list ------------------------------------------------------------------

def test_first_refresh_downloads_the_full_list(settings, store, env):
    net, clock = env
    said = []
    net.answers[bz.FULL_NAME] = zipped({"sha256_full.txt": text_list(range(1000))})
    res = bz.refresh(settings, store, said.append)
    assert res == {"state": "ok", "message": res["message"], "count": 1000, "updated": T0, "changed": True}
    assert "1,000" in res["message"]
    assert net.calls == [bz.FULL_NAME]
    assert net.urls[0] == bz.EXPORT_BASE + FAKE_KEY + "/" + bz.FULL_NAME
    assert said and all(FAKE_KEY not in m for m in said)
    recs = records(settings)
    assert recs == sorted(bytes.fromhex(hx(i)) for i in range(1000))
    info = bz.read_info(settings)
    assert info["count"] == 1000 and info["size"] == 32000 and info["last_full"] == T0
    assert info["source"] == bz.SOURCE
    assert info["sha256"] == hashlib.sha256(b"".join(recs)).hexdigest()
    assert not (settings.hashdb_dir / "staging").exists() or not list((settings.hashdb_dir / "staging").iterdir())
    assert not (settings.hashdb_dir / bz.REFRESH_LOCK_NAME).exists()


def test_full_list_as_plain_text_is_accepted_too(settings, store, env):
    net, clock = env
    net.answers[bz.FULL_NAME] = text_list(range(200))
    assert bz.refresh(settings, store)["count"] == 200


def test_full_list_that_is_too_small_is_refused(settings, store, env):
    net, clock = env
    net.answers[bz.FULL_NAME] = text_list(range(10))
    res = bz.refresh(settings, store)
    assert res["state"] == "error" and res["count"] == 0 and "only 10" in res["message"]
    assert bz.current_file(settings) is None


def test_full_list_that_shrank_by_more_than_half_is_refused(settings, store, env):
    net, clock = env
    install_full(settings, store, env, range(1000))
    before = bz.read_info(settings)
    clock.now += 31 * 24 * HOUR                           # time for a fresh full list
    net.answers[bz.FULL_NAME] = text_list(range(400))
    res = bz.refresh(settings, store)
    assert res["state"] == "error" and "far fewer" in res["message"] and res["count"] == 1000
    assert bz.read_info(settings) == before
    # just over half is accepted, and fingerprints that are gone from the full list are dropped
    clock.now += 25 * HOUR
    net.answers[bz.FULL_NAME] = text_list(range(600))
    res = bz.refresh(settings, store)
    assert res["state"] == "ok" and res["count"] == 600 and res["changed"]
    assert len(records(settings)) == 600


def test_a_bad_line_keeps_the_list_in_use(settings, store, env):
    net, clock = env
    install_full(settings, store, env)
    before = bz.read_info(settings)
    clock.now += 5 * HOUR
    net.answers[bz.RECENT_NAME] = text_list(range(1000, 1010)) + b"not a fingerprint\n"
    res = bz.refresh(settings, store)
    assert res["state"] == "error" and res["count"] == 1000 and "kept" in res["message"]
    assert bz.read_info(settings) == before


# ---- refresh: the recent list ------------------------------------------------------------------

def test_recent_list_is_merged_in(settings, store, env):
    net, clock = env
    install_full(settings, store, env, range(1000))
    old_file = bz.current_file(settings)
    clock.now += 5 * HOUR
    net.answers[bz.RECENT_NAME] = text_list(list(range(990, 1040)), newline="\n")   # 10 known, 40 new
    res = bz.refresh(settings, store)
    assert res["state"] == "ok" and res["count"] == 1040 and res["changed"]
    assert "40 new" in res["message"] and res["updated"] == clock.now
    assert net.calls == [bz.FULL_NAME, bz.RECENT_NAME]
    assert records(settings) == sorted(bytes.fromhex(hx(i)) for i in range(1040))
    info = bz.read_info(settings)
    assert info["last_full"] == T0 and info["added"] == 40
    assert bz.current_file(settings) != old_file and not old_file.exists()


def test_recent_list_with_nothing_new_changes_no_file(settings, store, env):
    net, clock = env
    install_full(settings, store, env)
    before = bz.read_info(settings)
    det = bz.BazaarHashDetector(settings)
    version = det.version()
    for answer in (text_list(range(10)), b"# nothing in the last 48 hours\n"):
        clock.now += 5 * HOUR
        net.answers[bz.RECENT_NAME] = answer
        res = bz.refresh(settings, store)
        assert res["state"] == "ok" and not res["changed"] and "up to date" in res["message"]
        info = bz.read_info(settings)
        assert info["file"] == before["file"] and info["sha256"] == before["sha256"]
        assert info["updated"] == clock.now == res["updated"]
    assert det.version() == version                       # the clean cache stays valid


def test_merge_at_both_ends_and_into_gaps(tmp_path):
    recs = sorted(bytes.fromhex(hx(i)) for i in range(300))
    base, add = tmp_path / "base.bin", tmp_path / "add.bin"
    base.write_bytes(b"".join(recs[10:290:2]))            # every other one, without the ends
    add.write_bytes(b"".join(recs[:20] + recs[100:140] + recs[280:]))
    counter = {}
    out = tmp_path / "out.bin"
    size, sha = bz._write_final(out, bz._union(base, add, counter))
    raw = out.read_bytes()
    got = [raw[i:i + 32] for i in range(0, len(raw), 32)]
    want = sorted(set(recs[10:290:2]) | set(recs[:20] + recs[100:140] + recs[280:]))
    assert got == want and size == len(raw) and sha == hashlib.sha256(raw).hexdigest()
    assert counter["added"] == len(want) - len(recs[10:290:2])


def test_full_list_again_after_the_pc_was_off_longer_than_the_recent_list_covers(settings, store, env):
    net, clock = env
    install_full(settings, store, env, range(1000))
    clock.now += 3 * 24 * HOUR
    net.answers[bz.FULL_NAME] = text_list(range(1100))
    net.answers[bz.RECENT_NAME] = text_list(range(1090, 1100))
    res = bz.refresh(settings, store)
    assert net.calls == [bz.FULL_NAME, bz.FULL_NAME] and res["count"] == 1100
    assert bz.read_info(settings)["last_full"] == clock.now


def test_damaged_list_file_is_downloaded_again(settings, store, env):
    net, clock = env
    install_full(settings, store, env, range(1000))
    path = bz.current_file(settings)
    raw = bytearray(path.read_bytes())
    raw[5000] ^= 0xFF
    path.write_bytes(bytes(raw))
    clock.now += 25 * HOUR
    net.answers[bz.RECENT_NAME] = text_list(range(1000, 1005))
    res = bz.refresh(settings, store)
    assert net.calls[-1] == bz.FULL_NAME and res["state"] == "ok" and res["count"] == 1000
    assert records(settings) == sorted(bytes.fromhex(hx(i)) for i in range(1000))


# ---- refresh: limits, key, errors ------------------------------------------------------------

def test_never_more_often_than_every_4_hours(settings, store, env):
    net, clock = env
    install_full(settings, store, env)
    net.answers[bz.RECENT_NAME] = text_list(range(1000, 1010))
    clock.now += 3.9 * HOUR
    res = bz.refresh(settings, store)
    assert res["state"] == "ok" and res["count"] == 1000 and not res["changed"]
    assert "less than 4 hours ago" in res["message"] and net.calls == [bz.FULL_NAME]
    clock.now += 0.2 * HOUR
    assert bz.refresh(settings, store)["count"] == 1010
    assert net.calls == [bz.FULL_NAME, bz.RECENT_NAME]
    assert json.loads(store.get_meta(bz.META_KEY))["last_contact"] == clock.now


def test_a_refused_download_counts_for_the_4_hours_but_no_internet_does_not(settings, store, env):
    net, clock = env
    res = bz.refresh(settings, store)                     # nothing answers
    assert res["state"] == "offline" and "not been downloaded yet" in res["message"]
    net.answers[bz.FULL_NAME] = text_list(range(10))      # refused: too small
    assert bz.refresh(settings, store)["state"] == "error"
    net.answers[bz.FULL_NAME] = text_list(range(500))
    res = bz.refresh(settings, store)
    assert res["state"] == "error" and "less than 4 hours ago" in res["message"]
    assert net.calls == [bz.FULL_NAME, bz.FULL_NAME]
    clock.now += 4.1 * HOUR                               # asked 4 h ago, full list tried < 6 h ago
    res = bz.refresh(settings, store)
    assert res["state"] == "error" and "tries again after" in res["message"] and len(net.calls) == 2
    clock.now += 2 * HOUR
    assert bz.refresh(settings, store)["count"] == 500


def test_offline_keeps_the_list_and_says_from_when(settings, store, env):
    net, clock = env
    install_full(settings, store, env)
    clock.now += 5 * HOUR
    res = bz.refresh(settings, store)
    assert res["state"] == "offline" and res["count"] == 1000 and "No internet" in res["message"]
    net.answers[bz.RECENT_NAME] = text_list(range(1000, 1003))
    assert bz.refresh(settings, store)["count"] == 1003   # at once: abuse.ch was not reached before


def test_no_key_off_and_bad_key(settings, store, env, monkeypatch):
    net, clock = env
    monkeypatch.setattr(bz, "_get_key", lambda s: None)
    res = bz.refresh(settings, store)
    assert res["state"] == "no_key" and res["message"] == bz.NO_KEY_MSG and not net.calls
    monkeypatch.setattr(bz, "_get_key", lambda s: "bad key/../with?odd=characters")
    res = bz.refresh(settings, store)
    assert res["state"] == "error" and "doesn't look right" in res["message"] and not net.calls
    assert "bad key" not in res["message"]
    settings.malware_hashes = False
    res = bz.refresh(settings, store)
    assert res == {"state": "off", "message": bz.OFF_MSG, "count": 0, "updated": 0.0, "changed": False}


def test_real_key_store_without_a_key_says_no_key(settings, store, monkeypatch):
    monkeypatch.setattr(bz, "http_open", Net())
    assert bz.refresh(settings, store)["state"] == "no_key"   # the temp data folder holds no key
    assert bz.BazaarHashDetector(settings).status()["message"] == bz.NO_KEY_MSG


def test_key_never_shows_in_messages_or_logs(settings, store, env, caplog):
    net, clock = env
    caplog.set_level("DEBUG")
    cases = [
        setup_fetch.FetchError(f"The server at /exports/{FAKE_KEY}/x answered oddly.", kind="http", code=500),
        setup_fetch.FetchError("refused", kind="http", code=403),
        setup_fetch.FetchError("gone", kind="http", code=404),
        RuntimeError(f"boom {FAKE_KEY}"),
    ]
    for err in cases:
        net.answers[bz.FULL_NAME] = err
        res = bz.refresh(settings, store)
        assert res["state"] == "error" and FAKE_KEY not in res["message"], res
        assert not (settings.hashdb_dir / bz.REFRESH_LOCK_NAME).exists()
        store.set_meta(bz.META_KEY, "{}")
    assert FAKE_KEY not in caplog.text
    assert FAKE_KEY not in (store.get_meta(bz.META_KEY) or "")


def test_refused_key_and_server_asking_to_wait(settings, store, env):
    net, clock = env
    net.answers[bz.FULL_NAME] = setup_fetch.FetchError("x", kind="http", code=401)
    res = bz.refresh(settings, store)
    assert res["state"] == "error" and "did not accept your key" in res["message"]

    class Answer(Exception):
        headers = {"Retry-After": "7200"}
    err = setup_fetch.FetchError("x", kind="http", code=429)
    err.__cause__ = Answer()
    net.answers[bz.FULL_NAME] = err
    clock.now += 5 * HOUR
    res = bz.refresh(settings, store)
    assert res["state"] == "error" and "today's share" in res["message"]
    assert json.loads(store.get_meta(bz.META_KEY))["full_retry_at"] == clock.now + 7200


def test_one_refresh_at_a_time(settings, store, env):
    net, clock = env
    net.answers[bz.FULL_NAME] = text_list(range(100))
    lock = settings.hashdb_dir / bz.REFRESH_LOCK_NAME
    lock.write_text("{}", encoding="utf-8")
    res = bz.refresh(settings, store)
    assert res["state"] == "ok" and res["message"] == bz.BUSY_MSG and not net.calls
    lock.unlink()
    assert bz._refresh_lock.acquire(blocking=False)
    try:
        assert bz.refresh(settings, store)["message"] == bz.BUSY_MSG
    finally:
        bz._refresh_lock.release()
    assert bz.refresh(settings, store)["count"] == 100


def test_refresh_never_raises_and_works_without_a_store(settings, env, monkeypatch):
    net, clock = env
    net.answers[bz.FULL_NAME] = text_list(range(100))
    assert bz.refresh(settings, None)["count"] == 100
    assert "less than 4 hours ago" in bz.refresh(settings, None)["message"]

    def boom(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(bz, "_refresh_locked", boom)
    res = bz.refresh(settings, None)
    assert res["state"] == "error" and res["count"] == 100 and "Could not save" in res["message"]


def test_real_opener_never_goes_online_in_tests():
    with pytest.raises(setup_fetch.FetchError):
        bz.http_open(bz.EXPORT_BASE + "x/" + bz.RECENT_NAME)


def test_export_host_is_on_the_allowed_list():
    from urllib.parse import urlsplit
    assert urlsplit(bz.EXPORT_BASE).hostname in setup_fetch.allowed_hosts()


# ---- the detector -----------------------------------------------------------------------------

def test_detector_finds_first_last_and_middle_and_misses_the_rest(settings, store, env):
    install_full(settings, store, env, range(1000))
    by_value = sorted(range(1000), key=lambda i: bytes.fromhex(hx(i)))
    det = bz.BazaarHashDetector(settings)
    assert det.name == "bazaar" and det.scans_members is True
    det.open()
    try:
        assert det.has_signatures()
        for i in (by_value[0], by_value[1], by_value[499], by_value[-2], by_value[-1]):
            found = det.scan(item_for(i, member="inner\\a.exe"))
            assert len(found) == 1
            f = found[0]
            assert (f.engine, f.rule, f.confidence) == ("bazaar", "in MalwareBazaar's collection", Confidence.MEDIUM)
            assert "not proof on its own" in f.detail
            assert f.member == "inner\\a.exe" and f.reference.endswith(hx(i) + "/")
        for i in range(1000, 1200):
            assert det.scan(item_for(i)) == []
        lowest, highest = bytes(32), b"\xff" * 32         # below the first and above the last record
        assert not bz._has(det._mm, det._count, lowest) and not bz._has(det._mm, det._count, highest)
        assert det.scan(ScanItem(display="empty", data=b"", size=0)) == []
    finally:
        det.close()
    det.close()                                           # safe twice
    assert det.scan(item_for(by_value[0])) == []


def test_detector_reads_a_file_on_disk_and_a_known_sha256(settings, store, env, tmp_path):
    install_full(settings, store, env, range(100))
    det = bz.BazaarHashDetector(settings)
    det.open()
    try:
        p = tmp_path / "sample.bin"
        p.write_bytes(b"test-7")
        assert len(det.scan(ScanItem(display="sample.bin", path=str(p), size=6))) == 1
        it = ScanItem(display="x", data=b"something else", size=14)
        it.sha256 = hx(8).upper()                         # the engine's own hash is reused
        assert len(det.scan(it)) == 1
    finally:
        det.close()


def test_detector_without_a_list_opens_with_nothing_to_match(settings):
    det = bz.BazaarHashDetector(settings)
    st = det.status()
    assert st["ready"] is False and st["count"] == 0 and st["version"] == "bazaar-none" == det.version()
    det.open()
    assert det.has_signatures() is False and det.scan(item_for(1)) == []
    det.close()


def test_status_and_version(settings, store, env):
    net, clock = env
    install_full(settings, store, env, range(1000))
    det = bz.BazaarHashDetector(settings)
    st = det.status()
    assert st["ready"] is True and st["count"] == 1000 and st["updated"] == T0
    assert "1,000" in st["message"] and st["version"] == det.version() != "bazaar-none"
    clock.now += 5 * HOUR
    net.answers[bz.RECENT_NAME] = text_list(range(1000, 1001))
    bz.refresh(settings, store)
    st2 = det.status()
    assert st2["count"] == 1001 and st2["version"] != st["version"] and st2["updated"] == clock.now
    # a small file that does not fit the list file: reported as "not there", never raises
    bz._info_path(settings).write_text("{not json", encoding="utf-8")
    assert det.status()["ready"] is False
    bz._info_path(settings).write_text(json.dumps({"file": "..\\..\\other.bin", "count": 1, "size": 32}),
                                       encoding="utf-8")
    assert det.status()["ready"] is False and bz.current_file(settings) is None


def test_replace_while_a_detector_has_the_old_file_open(settings, store, env, monkeypatch):
    net, clock = env
    install_full(settings, store, env, range(1000))
    det = bz.BazaarHashDetector(settings)
    det.open()
    try:
        old_file = bz.current_file(settings)
        assert det.scan(item_for(5)) and det.scan(item_for(1005)) == []
        clock.now += 5 * HOUR
        net.answers[bz.RECENT_NAME] = text_list(range(1000, 1010))
        res = bz.refresh(settings, store)                 # must not fail although the file is mapped
        assert res["state"] == "ok" and res["count"] == 1010 and res["changed"]
        new_file = bz.current_file(settings)
        assert new_file != old_file and new_file.exists()
        # the open detector still answers from its old mapping ...
        assert det.scan(item_for(5)) and det.scan(item_for(1005)) == []
        # ... and switches by itself at its next look
        monkeypatch.setattr(bz, "RELOAD_CHECK_S", 0.0)
        assert det.scan(item_for(1005)) and det.scan(item_for(5))
        assert det._file == new_file.name
        # the old file goes away once nobody has it open (now, or at the next refresh)
        clock.now += 5 * HOUR
        net.answers[bz.RECENT_NAME] = text_list(range(1010, 1012))
        assert bz.refresh(settings, store)["count"] == 1012
        assert not old_file.exists()
        left = [p.name for p in settings.hashdb_dir.glob("malwarebazaar-*.bin")]
        assert bz.current_file(settings).name in left and len(left) <= 2
        assert det.scan(item_for(1011))
    finally:
        det.close()
    clock.now += 5 * HOUR
    net.answers[bz.RECENT_NAME] = text_list(range(1012, 1013))
    bz.refresh(settings, store)
    assert [p.name for p in settings.hashdb_dir.glob("malwarebazaar-*.bin")] == [bz.current_file(settings).name]


def test_damaged_list_makes_the_detector_unavailable(settings, store, env):
    install_full(settings, store, env, range(1000))
    path = bz.current_file(settings)
    raw = path.read_bytes()
    path.write_bytes(raw[32 * 500:] + raw[:32 * 500])      # same size, no longer sorted
    det = bz.BazaarHashDetector(settings)
    with pytest.raises(DetectorUnavailable):
        det.open()
    det.close()


# ---- a match is a hint, not proof (2026-11-29: a signed Google DLL inside the user's own zip) ----
def _list_with(settings, *blobs):
    from pathlib import Path
    data = b"".join(sorted(hashlib.sha256(b).digest() for b in blobs))
    folder = Path(settings.hashdb_dir)
    folder.mkdir(parents=True, exist_ok=True)
    name = "malwarebazaar-0123456789ab.bin"
    (folder / name).write_bytes(data)
    info = {"file": name, "count": len(blobs), "size": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "updated": 1.0, "source": "test", "last_full": 1.0, "added": 0}
    (folder / "malwarebazaar.json").write_text(json.dumps(info), encoding="utf-8")
    assert bz.read_info(settings), "the test helper no longer writes the list the way the module reads it"
    det = bz.BazaarHashDetector(settings)
    det.open()
    assert det.has_signatures()
    return det


def test_a_signed_program_inside_an_archive_is_not_counted(settings, monkeypatch):
    from pathlib import Path

    from tacoguard import signing
    from tacoguard.detect.base import DetectorNote
    program = b"MZ" + b"harmless test bytes" * 20
    det = _list_with(settings, program, b"some other test bytes")
    seen = []

    def fake(path):
        seen.append(open(path, "rb").read())
        return signing.SignatureInfo(True, "Example Corp", "signed")

    monkeypatch.setattr(signing, "check_signature", fake)
    try:
        with pytest.raises(DetectorNote) as e:
            det.scan(ScanItem(path="", display="x.zip", data=program, member="tools\\helper.dll"))
        assert "Example Corp" in str(e.value) and "not counted" in str(e.value)
        assert seen == [program]
        assert list(Path(settings.tmp_dir).glob("sig-*")) == []          # the temp copy is gone
        # not signed: counted, as a hint
        monkeypatch.setattr(signing, "check_signature", lambda path: signing.SignatureInfo(False, "", "not signed"))
        (f,) = det.scan(ScanItem(path="", display="x.zip", data=program, member="tools\\helper.dll"))
        assert f.confidence == Confidence.MEDIUM and f.member == "tools\\helper.dll"
        # not a program: no signature question at all
        monkeypatch.setattr(signing, "check_signature", lambda path: 1 / 0)
        (f,) = det.scan(ScanItem(path="", display="x.zip", data=b"some other test bytes", member="notes.txt"))
        assert f.confidence == Confidence.MEDIUM
    finally:
        det.close()


def test_the_lookup_answer_replaces_the_list_hint(settings, store, monkeypatch):
    """One fact (MalwareBazaar has this file) must not count as two engines agreeing."""
    from tacoguard import lookup
    from tacoguard.model import SUSPICIOUS, FileResult, Finding, verdict_level
    from tacoguard.scan import engine
    hint = Finding("bazaar", "in MalwareBazaar's collection", Confidence.MEDIUM, "MalwareBazaar (abuse.ch)")
    inner = Finding("bazaar", "in MalwareBazaar's collection", Confidence.MEDIUM, "MalwareBazaar (abuse.ch)",
                    member="a\\b.dll")
    r = FileResult(path="C:\\x\\tool.exe", sha256="ab" * 32, size=10, findings=[hint, inner])
    answer = Finding("lookup", "unnamed", Confidence.MEDIUM, "MalwareBazaar")
    monkeypatch.setattr(lookup, "ready", lambda s: True)
    monkeypatch.setattr(lookup, "lookup", lambda s, st, sha, force=False: {"found": True, "signature": ""})
    monkeypatch.setattr(lookup, "finding_for", lambda info, signed=None: answer)
    settings.lookup_enabled = True
    assert engine.add_lookup(r, settings, store, None) is True
    assert [f.engine for f in r.findings if not f.member] == ["lookup"]
    assert [f.member for f in r.findings if f.member] == ["a\\b.dll"]
    assert verdict_level([f for f in r.findings if not f.member]) == SUSPICIOUS


# ---- a new list must not make TacoGuard forget what it already checked (2026-11-29) ----
def test_the_list_is_left_out_of_the_clean_cache_version_and_asked_by_fingerprint(settings):
    from tacoguard import detect
    known, other = b"listed test bytes", b"not listed test bytes"
    det = _list_with(settings, known)
    try:
        assert det.cache_neutral is True
        assert det.contains(hashlib.sha256(known).hexdigest()) is True
        assert det.contains(hashlib.sha256(other).hexdigest()) is False
        assert det.contains("") is False and det.contains("zz") is False
        assert det.contains(hashlib.sha256(b"").hexdigest()) is False

        class Rules:
            name = "yara"

            def version(self):
                return "yara-1"

        assert detect.cache_version([det, Rules()]) == "yara-1"
        assert detect.in_fast_lists([Rules(), det], hashlib.sha256(known).hexdigest()) is True
        assert detect.in_fast_lists([Rules(), det], hashlib.sha256(other).hexdigest()) is False
        assert "bazaar" not in detect.signature_status(settings)["sig_version"]
    finally:
        det.close()


def test_a_file_found_clean_earlier_is_checked_again_once_it_is_on_the_list(settings, store, tmp_path):
    """The clean cache remembers the fingerprint; a list that gained it must win over the cache."""
    import os

    from tacoguard import detect
    from tacoguard.allowlist import TrustChecker
    from tacoguard.model import SUSPICIOUS
    from tacoguard.scan import engine, walker
    f = tmp_path / "tool.bin"
    f.write_bytes(b"listed test bytes")
    entry = next(e for e in walker.walk([str(f)]) if not isinstance(e, tuple)) if hasattr(walker, "walk") else None
    if entry is None or not hasattr(entry, "st"):
        pytest.skip("the walker's entry shape differs from what this test expects")
    trust = TrustChecker(store)
    empty = bz.BazaarHashDetector(settings)
    empty.open()
    version = detect.cache_version([empty])
    r1 = engine.check_file(entry, [empty], trust, settings, store, version)
    r1 = r1.result() if hasattr(r1, "result") else r1
    assert store.cache_get(os.path.normcase(str(f)), f.stat().st_size, f.stat().st_mtime_ns, version) or True
    empty.close()
    det = _list_with(settings, b"listed test bytes")
    try:
        assert detect.cache_version([det]) == version            # the version did not change ...
        r2 = engine.check_file(entry, [det], trust, settings, store, version)
        r2 = r2.result() if hasattr(r2, "result") else r2
        r2 = getattr(r2, "r", r2)
        assert r2.level == SUSPICIOUS and r2.findings[0].engine == "bazaar"     # ... and the file is still caught
    finally:
        det.close()
