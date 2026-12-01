"""Safety copies (ransomware rollback). Everything here is synthetic: small files this test
writes into a temp "Documents" folder, "damaged" by this test overwriting them with random bytes."""
from __future__ import annotations

import os
import time
import zipfile

import pytest

from tacoguard.guard import rollback as R


def docx_bytes(text: str = "hello") -> bytes:
    import io
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("word/document.xml", f"<w>{text}</w>")
    return buf.getvalue()


PDF = b"%PDF-1.4\n1 0 obj\n<< >>\nendobj\n" + b"x" * 400
JPG = b"\xff\xd8\xff\xe0" + b"\x00\x10JFIF" + b"y" * 400


@pytest.fixture
def docs(settings, tmp_path, monkeypatch):
    """A temp protected folder; Windows deny entries off so pytest can remove the temp folder."""
    monkeypatch.setattr(R, "PROTECT", False)
    folder = tmp_path / "Documents"
    folder.mkdir()
    settings.rollback_folders = [str(folder)]
    return folder


@pytest.fixture
def part(settings, store, docs):
    now = [1_000_000.0]
    p = R.SafetyCopies(settings, store, hub=None, quiet_s=60.0, first_pass=False, clock=lambda: now[0])
    p.roots, p.notes = R.protected_folders(settings)
    R.copies_dir(settings).mkdir(parents=True, exist_ok=True)
    p.now = now
    yield p
    if p._con is not None:
        p._con.close()


def write(path, data: bytes, mtime: float | None = None):
    path.write_bytes(data)
    if mtime is not None:
        os.utime(path, (mtime, mtime))
    return path


def rows(settings):
    con = R._connect(settings)
    try:
        return [dict(r) for r in con.execute("SELECT * FROM copies ORDER BY id")]
    finally:
        con.close()


# ---- looks_like_type -------------------------------------------------------------------------
def test_looks_like_type():
    assert R.looks_like_type(docx_bytes(), ".docx")
    assert R.looks_like_type(PDF, ".pdf") and R.looks_like_type(JPG, ".jpg")
    assert R.looks_like_type(b"RIFF\x00\x00\x00\x00WEBPVP8 ", ".webp")
    assert R.looks_like_type(b"\x00\x00\x00\x18ftypheic", ".heic")
    scrambled = os.urandom(4096)
    for ext in (".docx", ".pdf", ".jpg", ".png", ".xlsx", ".doc", ".txt", ".csv", ".webp", ".heic"):
        assert not R.looks_like_type(scrambled, ext), ext
    assert R.looks_like_type(b"just some notes\n" * 40, ".txt")
    assert R.looks_like_type("col a,col b\n1,2\n".encode("utf-16"), ".csv")
    assert R.looks_like_type(b"hi", ".txt")                      # too short to judge
    assert R.looks_like_type(scrambled, ".xyz")                  # unknown type: never judged
    assert R.looks_like_type(r"Z:\no\such\file.docx", ".docx")   # unreadable: never judged


def test_eligible_names():
    assert R.eligible_name("Report.DOCX") and R.eligible_name("holiday.jpg")
    assert not R.eligible_name("~$Report.docx") and not R.eligible_name(".hidden.pdf")
    assert not R.eligible_name("setup.exe") and not R.eligible_name("movie.mp4")


def test_protected_folders_skip_links_onedrive_and_missing(settings, tmp_path):
    real = tmp_path / "Docs"
    real.mkdir()
    one = tmp_path / "OneDrive" / "Documents"
    one.mkdir(parents=True)
    settings.rollback_folders = [str(real), str(one), str(tmp_path / "nope"), str(real)]
    roots, notes = R.protected_folders(settings)
    assert roots == [str(real)]
    assert any("OneDrive" in n for n in notes) and any("not found" in n for n in notes)


# ---- copying ----------------------------------------------------------------------------------
def test_copy_makes_one_copy_under_an_opaque_name(settings, part, docs):
    f = write(docs / "letter.docx", docx_bytes("one"))
    assert part.copy(str(f)) == "copied"
    assert part.copy(str(f)) == "same"
    (r,) = rows(settings)
    assert r["path"] == str(f) and r["previous"] == 0 and r["size"] == f.stat().st_size
    blob = R.copies_dir(settings) / r["blob"]
    assert blob.read_bytes() == f.read_bytes()
    assert "." not in r["blob"] and "letter" not in r["blob"]
    assert R.usage(settings) == {"files": 1, "copies": 1, "bytes": r["size"], "cap_bytes": R.cap_bytes(settings)}


def test_a_changed_file_keeps_the_copy_before_it(settings, part, docs):
    f = write(docs / "letter.docx", docx_bytes("one"), 1000)
    part.copy(str(f))
    write(f, docx_bytes("two, longer"), 2000)
    assert part.copy(str(f)) == "copied"
    write(f, docx_bytes("three, longer still"), 3000)
    assert part.copy(str(f)) == "copied"
    got = rows(settings)
    assert [r["previous"] for r in got] == [1, 0]                # the oldest of three is gone
    assert len(list(R.copies_dir(settings).iterdir())) == 2
    assert (R.copies_dir(settings) / got[1]["blob"]).read_bytes() == docx_bytes("three, longer still")
    assert part._total == sum(r["size"] for r in got)


def test_same_content_with_a_new_time_is_not_copied_again(settings, part, docs):
    f = write(docs / "a.pdf", PDF, 1000)
    part.copy(str(f))
    os.utime(f, (5000, 5000))
    assert part.copy(str(f)) == "same"
    assert len(rows(settings)) == 1 and len(list(R.copies_dir(settings).iterdir())) == 1


def test_a_scrambled_file_is_refused_and_the_good_copy_stays(settings, part, docs):
    f = write(docs / "photo.jpg", JPG, 1000)
    part.copy(str(f))
    write(f, os.urandom(len(JPG)), 2000)
    assert part.copy(str(f)) == "refused"
    (r,) = rows(settings)
    assert r["refused_at"] > 0 and r["size"] == len(JPG)
    assert (R.copies_dir(settings) / r["blob"]).read_bytes() == JPG
    assert part.refused == 1


def test_not_copied(settings, part, docs):
    settings.rollback_max_file_mb = 1
    assert part.copy(str(write(docs / "big.pdf", PDF + b"x" * (1024 * 1024)))) == "skip"
    assert part.copy(str(write(docs / "empty.docx", b""))) == "skip"
    assert part.copy(str(write(docs / "tool.exe", b"MZ" + b"x" * 300))) == "skip"
    assert part.copy(str(docs / "missing.docx")) == "gone"
    hidden = write(docs / "decoy.docx", docx_bytes())
    import ctypes
    ctypes.windll.kernel32.SetFileAttributesW(str(hidden), 0x2)
    assert part.copy(str(hidden)) == "skip"
    assert rows(settings) == []


def test_changes_are_copied_only_after_a_quiet_minute(settings, part, docs):
    f = write(docs / "notes.txt", b"shopping list\n" * 30)
    part.note("added", str(f), part.now[0])
    part.note("modified", str(f), part.now[0] + 30)
    part.now[0] += 80                         # 50 s after the last change
    assert part.pump() == 0
    part.now[0] += 15
    assert part.pump() == 1
    assert part.pump() == 0 and not part._pending


def test_nothing_is_copied_while_a_ransomware_alert_is_open(settings, store, part, docs):
    event_id = store.add_guard_event("ransomware", "warning", "Possible ransomware")
    f = write(docs / "notes.txt", b"shopping list\n" * 30)
    part.note("modified", str(f), part.now[0])
    part.now[0] += 100
    assert part.pump() == 0 and part._pending
    assert "Paused while a ransomware alert is open" in part.status()["message"]
    store.set_guard_event(event_id, state="resolved")
    part.now[0] += R.RETRY_S + 10
    assert part.pump() == 1


def test_removed_files_are_marked_gone_and_come_back(settings, part, docs):
    f = write(docs / "plan.docx", docx_bytes())
    part.copy(str(f))
    part.note("removed", str(f), part.now[0])
    assert rows(settings)[0]["gone_at"] == part.now[0]
    assert part.copy(str(f)) == "same"        # it is there after all
    assert rows(settings)[0]["gone_at"] == 0


def test_first_pass_copies_newest_first_and_stops_at_the_limit(settings, store, docs, monkeypatch):
    monkeypatch.setattr(R, "cap_bytes", lambda s: 2500)
    sub = docs / "sub"
    sub.mkdir()
    write(docs / "old.pdf", PDF[:1000].ljust(1000, b"a"), 1000)
    write(sub / "mid.pdf", PDF[:1000].ljust(1000, b"b"), 2000)
    write(docs / "new.pdf", PDF[:1000].ljust(1000, b"c"), 3000)
    write(docs / "newest.pdf", PDF[:1000].ljust(1000, b"d"), 4000)
    write(docs / "game.exe", b"MZ" * 500, 5000)
    p = R.SafetyCopies(settings, store, hub=None, first_pass=True)
    p.roots, _ = R.protected_folders(settings)
    R.copies_dir(settings).mkdir(parents=True, exist_ok=True)
    try:
        monkeypatch.setattr(R, "THROTTLE_MB_S", 1e9)
        for _ in p._first_pass():
            pass
        names = sorted(os.path.basename(r["path"]) for r in rows(settings))
        assert names == ["mid.pdf", "new.pdf", "newest.pdf"]       # 3 x 1000 reaches the 2500 limit
    finally:
        p._con.close()


def test_make_room_drops_earlier_versions_then_the_oldest(settings, part, docs, monkeypatch):
    a = write(docs / "a.pdf", PDF.ljust(1000, b"a"), 1000)
    b = write(docs / "b.pdf", PDF.ljust(1000, b"b"), 2000)
    part.copy(str(a))
    part.copy(str(b))
    write(b, PDF.ljust(1000, b"B"), 3000)
    part.copy(str(b))                          # b has an earlier version now: 3000 bytes in all
    monkeypatch.setattr(R, "cap_bytes", lambda s: 2100)
    part._make_room()
    assert [(os.path.basename(r["path"]), r["previous"]) for r in rows(settings)] == [("a.pdf", 0), ("b.pdf", 0)]
    monkeypatch.setattr(R, "cap_bytes", lambda s: 1100)
    part._make_room()
    assert [os.path.basename(r["path"]) for r in rows(settings)] == ["b.pdf"]
    assert len(list(R.copies_dir(settings).iterdir())) == 1 and part._total == 1000


def test_sweep(settings, part, docs):
    a = write(docs / "a.pdf", PDF + b"1", 1000)
    part.copy(str(a))
    write(a, PDF + b"22", 2000)
    part.copy(str(a))
    gone = write(docs / "gone.pdf", PDF + b"333", 1000)
    part.copy(str(gone))
    part.note("removed", str(gone), part.now[0])
    lost = write(docs / "lost.pdf", PDF + b"4444", 1000)
    part.copy(str(lost))
    os.remove(R.copies_dir(settings) / rows(settings)[-1]["blob"])
    assert part.sweep() == 1                   # only the copy whose blob vanished
    part.now[0] += R.PREVIOUS_KEEP_S + 60
    assert part.sweep() == 1                   # a.pdf's earlier version
    part.now[0] += R.GONE_KEEP_S
    assert part.sweep() == 1                   # the copy of the file deleted a month ago
    assert [os.path.basename(r["path"]) for r in rows(settings)] == ["a.pdf"]


# ---- damaged + restore -------------------------------------------------------------------------
def test_damaged_lists_scrambled_and_renamed_files_not_edited_ones(settings, store, part, docs):
    scrambled = write(docs / "tax.xlsx", docx_bytes("numbers"), 1000)
    renamed = write(docs / "cv.docx", docx_bytes("cv"), 1000)
    edited = write(docs / "diary.docx", docx_bytes("day 1"), 1000)
    deleted_long_ago = write(docs / "old.pdf", PDF, 1000)
    for f in (scrambled, renamed, edited, deleted_long_ago):
        part.copy(str(f))
    attack = part.now[0] + 500
    part.note("removed", str(deleted_long_ago), attack - 9999)
    os.remove(deleted_long_ago)
    scrambled.write_bytes(os.urandom(300))
    os.utime(scrambled, (attack, attack))
    os.rename(renamed, str(renamed) + ".locked")
    part.note("renamed_from", str(renamed), attack)
    write(edited, docx_bytes("day 1 and day 2"), attack)
    found = {os.path.basename(d["path"]): d for d in R.damaged(settings, store, since=attack - 60)}
    assert sorted(found) == ["cv.docx", "tax.xlsx"]
    assert "removed or renamed" in found["cv.docx"]["why"] and "xlsx" in found["tax.xlsx"]["why"]
    everything = {os.path.basename(d["path"]) for d in R.damaged(settings, store)}
    assert everything == {"cv.docx", "tax.xlsx", "old.pdf"}


def test_restore_puts_the_copy_back_and_moves_the_damaged_file_aside(settings, store, part, docs):
    good = docx_bytes("my thesis")
    f = write(docs / "thesis.docx", good, 1000)
    part.copy(str(f))
    junk = os.urandom(200)
    f.write_bytes(junk)
    (d,) = R.damaged(settings, store)
    out = R.restore(settings, store, [d["copy_id"]])
    assert out == {"restored": 1, "failed": []}
    assert f.read_bytes() == good and int(f.stat().st_mtime) == 1000
    (aside,) = list(R.replaced_dir(settings).iterdir())
    assert aside.read_bytes() == junk and aside.name.endswith("thesis.docx")
    assert R.replaced_files(settings)["files"] == 1
    assert R.damaged(settings, store) == []
    assert not os.path.exists(str(f) + ".tacoguard-restore")


def test_restore_of_a_renamed_away_file_leaves_the_locked_one(settings, store, part, docs):
    f = write(docs / "sub" / "pic.jpg" if (docs / "sub").mkdir() is None else None, JPG, 1000)
    part.copy(str(f))
    os.rename(f, str(f) + ".locked")
    part.note("renamed_from", str(f), part.now[0])
    (d,) = R.damaged(settings, store)
    assert R.restore(settings, store, [d["copy_id"]])["restored"] == 1
    assert f.read_bytes() == JPG and os.path.exists(str(f) + ".locked")
    assert not R.replaced_dir(settings).exists() or not list(R.replaced_dir(settings).iterdir())


def test_restore_refuses_a_place_outside_the_protected_folders_and_bad_ids(settings, store, part, docs, tmp_path):
    f = write(docs / "a.pdf", PDF, 1000)
    part.copy(str(f))
    (r,) = rows(settings)
    other = tmp_path / "Elsewhere"
    other.mkdir()
    settings.rollback_folders = [str(other)]
    f.write_bytes(os.urandom(100))
    out = R.restore(settings, store, [r["id"], 9999])
    assert out["restored"] == 0 and len(out["failed"]) == 2
    assert "no longer one of the protected folders" in out["failed"][0]["why"]
    assert len(f.read_bytes()) == 100


def test_restore_refuses_a_damaged_copy(settings, store, part, docs):
    f = write(docs / "a.pdf", PDF, 1000)
    part.copy(str(f))
    (r,) = rows(settings)
    (R.copies_dir(settings) / r["blob"]).write_bytes(b"changed")
    f.write_bytes(os.urandom(100))
    out = R.restore(settings, store, [r["id"]])
    assert out["restored"] == 0 and "damaged" in out["failed"][0]["why"]
    assert len(f.read_bytes()) == 100


def test_forget_all(settings, store, part, docs):
    part.copy(str(write(docs / "a.pdf", PDF)))
    part.copy(str(write(docs / "b.docx", docx_bytes())))
    part._con.close()
    part._con = None
    assert R.forget_all(settings, store) == 2
    assert R.usage(settings)["files"] == 0 and not R.copies_dir(settings).exists()


# ---- the Windows protection --------------------------------------------------------------------
def test_copies_cannot_be_changed_or_deleted_by_ordinary_file_calls(settings, store, tmp_path, monkeypatch):
    folder = tmp_path / "Documents"
    folder.mkdir()
    settings.rollback_folders = [str(folder)]
    monkeypatch.setattr(R, "PROTECT", True)
    p = R.SafetyCopies(settings, store, hub=None, first_pass=False)
    p.roots, _ = R.protected_folders(settings)
    R.copies_dir(settings).mkdir(parents=True, exist_ok=True)
    try:
        assert R.protect_folder(R.copies_dir(settings))
        f = write(folder / "a.pdf", PDF, 1000)
        assert p.copy(str(f)) == "copied"
        (r,) = rows(settings)
        blob = R.copies_dir(settings) / r["blob"]
        assert blob.read_bytes() == PDF                     # reading is allowed
        with pytest.raises(PermissionError):
            blob.write_bytes(b"scrambled")
        with pytest.raises(PermissionError):
            open(blob, "ab").close()
        with pytest.raises(PermissionError):
            os.remove(blob)
        with pytest.raises(PermissionError):
            os.rename(blob, str(blob) + ".locked")
        assert blob.read_bytes() == PDF
        # TacoGuard itself can still replace it with a newer version and remove the old one
        write(f, PDF + b"more", 2000)
        assert p.copy(str(f)) == "copied"
        write(f, PDF + b"even more", 3000)
        assert p.copy(str(f)) == "copied"
        assert len(list(R.copies_dir(settings).iterdir())) == 2
    finally:
        if p._con is not None:
            p._con.close()
        R.unprotect_all(settings)                            # so pytest can remove the temp folder
    os.remove(blob) if blob.exists() else None


# ---- the part as a whole -----------------------------------------------------------------------
def test_start_copies_existing_files_and_stops_cleanly(settings, store, docs, monkeypatch):
    monkeypatch.setattr(R, "THROTTLE_MB_S", 1e9)
    write(docs / "a.pdf", PDF)
    write(docs / "b.docx", docx_bytes())

    class Hub:
        def __init__(self):
            self.subs, self.gone = [], []

        def subscribe(self, root, callback, recursive=True):
            self.subs.append((root, callback))
            return len(self.subs)

        def unsubscribe(self, token):
            self.gone.append(token)

    hub = Hub()
    p = R.SafetyCopies(settings, store, hub, quiet_s=0.05)
    p.start()
    try:
        deadline = time.time() + 10
        while time.time() < deadline and not (p.pass_done and p.copied == 2):
            time.sleep(0.02)
        assert p.pass_done and p.copied == 2
        assert [s[0] for s in hub.subs] == [str(docs)]
        st = p.status()
        assert st["state"] == "on" and "2 documents and pictures" in st["message"]
        # a new file reported by the folder watch
        from tacoguard.guard.folders import FsEvent
        new = write(docs / "c.txt", b"a new note\n" * 40)
        hub.subs[0][1](FsEvent("added", str(new)))
        deadline = time.time() + 10
        while time.time() < deadline and p.copied < 3:
            time.sleep(0.02)
        assert p.copied == 3
    finally:
        p.stop()
    assert hub.gone == [1] and p._thread is None and p._con is None
