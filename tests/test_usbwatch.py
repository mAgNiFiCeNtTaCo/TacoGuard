"""USB scan (tacoguard/usbwatch.py). The drive list and start_scan are fakes: no real drive is
touched and no real scan is started."""
from __future__ import annotations

import time

from tacoguard import phase4, usbwatch
from tacoguard.store import Store


class Rig:
    def __init__(self, settings, store, present=(), mode="auto"):
        settings.usb_scan = mode
        self.settings, self.store = settings, store
        self.present = set(present)
        self.started: list[str] = []
        self.fail = None
        self.w = usbwatch.UsbWatcher(settings, store, start_scan=self.start_scan,
                                     drives=lambda: set(self.present))
        self.w.step()                                  # the first look: what is plugged in already

    def start_scan(self, settings, store, targets):
        if self.fail is not None:
            raise self.fail
        assert len(targets) == 1
        self.started.append(targets[0])
        return store.create_job(targets)               # a real queued job row, no worker

    def events(self) -> list[dict]:
        return [e for e in reversed(self.store.list_guard_events()) if e["kind"] == "usb"]


def test_drives_present_at_start_are_not_scanned(settings, store):
    rig = Rig(settings, store, present={"E:\\"})
    assert rig.w.step() == [] and rig.w.step() == []
    assert rig.started == [] and rig.events() == []


def test_auto_scans_a_new_drive_and_says_so(settings, store):
    rig = Rig(settings, store, present={"E:\\"})
    rig.present.add("F:\\")
    assert rig.w.step() == ["F:\\"]
    assert rig.started == ["F:\\"]
    (ev,) = rig.events()
    assert ev["level"] == "info" and ev["title"] == "Scanning the USB drive F: ..."
    assert ev["data"]["drive"] == "F:\\" and ev["data"]["job_id"] == rig.w.jobs["F:\\"]
    assert rig.w.step() == [] and rig.started == ["F:\\"]      # still plugged in: not new


def test_ask_only_adds_an_event_with_the_drive(settings, store):
    rig = Rig(settings, store, mode="ask")
    rig.present.add("G:\\")
    assert rig.w.step() == ["G:\\"]
    assert rig.started == []
    (ev,) = rig.events()
    assert ev["level"] == "info" and ev["data"] == {"drive": "G:\\"} and "G:" in ev["title"]
    assert "Scan" in ev["message"]


def test_off_and_unknown_modes_do_nothing(settings, store):
    for mode in ("off", "always", None, 3):
        rig = Rig(settings, store, mode=mode)
        rig.present.add("G:\\")
        assert rig.w.step() == ["G:\\"]
        assert rig.started == [] and rig.events() == []


def test_unplugged_and_plugged_in_again_is_new_again(settings, store):
    rig = Rig(settings, store)
    rig.present.add("F:\\")
    rig.w.step()
    store.update_job(rig.w.jobs["F:\\"], status="done")        # its scan finished
    rig.present.discard("F:\\")
    assert rig.w.step() == []
    rig.present.add("F:\\")
    assert rig.w.step() == ["F:\\"]
    assert rig.started == ["F:\\", "F:\\"] and len(rig.events()) == 2


def test_no_second_scan_while_the_first_is_still_active(settings, store):
    rig = Rig(settings, store)
    rig.present.add("F:\\")
    rig.w.step()
    first = rig.w.jobs["F:\\"]
    for _ in range(3):                                 # out and in again, the scan still queued
        rig.present.discard("F:\\")
        rig.w.step()
        rig.present.add("F:\\")
        assert rig.w.step() == ["F:\\"]
    assert rig.started == ["F:\\"] and len(rig.events()) == 1
    assert rig.w.scan_active("f:") is True
    store.update_job(first, status="cancelled")
    assert rig.w.scan_active("F:\\") is False
    rig.present.discard("F:\\")
    rig.w.step()
    rig.present.add("F:\\")
    rig.w.step()
    assert rig.started == ["F:\\", "F:\\"]


def test_two_drives_at_once(settings, store):
    rig = Rig(settings, store)
    rig.present.update({"H:\\", "F:\\"})
    assert rig.w.step() == ["F:\\", "H:\\"]
    assert rig.started == ["F:\\", "H:\\"] and len(rig.events()) == 2


def test_scan_that_cannot_start_becomes_an_event_with_a_scan_button(settings, store):
    rig = Rig(settings, store)
    rig.fail = ValueError("Not found: F:\\. Check that the drive is plugged in.")
    rig.present.add("F:\\")
    assert rig.w.step() == ["F:\\"]
    (ev,) = rig.events()
    assert "could not be scanned" in ev["title"] and "Not found" in ev["message"]
    assert ev["data"] == {"drive": "F:\\"} and rig.w.jobs == {}
    rig.fail = RuntimeError("boom")                    # an unexpected error does not get out either
    rig.present.add("G:\\")
    assert rig.w.step() == ["G:\\"]
    assert len(rig.events()) == 2 and "RuntimeError" in rig.events()[1]["message"]


def test_paused_protection_turns_auto_into_ask(settings, store):
    rig = Rig(settings, store)
    phase4.pause_protection(store, 3600)
    rig.present.add("F:\\")
    rig.w.step()
    assert rig.started == []
    (ev,) = rig.events()
    assert ev["data"] == {"drive": "F:\\"}
    phase4.resume_protection(store)
    rig.present.add("G:\\")
    rig.w.step()
    assert rig.started == ["G:\\"]


def test_drive_lister_that_fails_keeps_what_was_known(settings, store):
    rig = Rig(settings, store, present={"E:\\"})

    def broken():
        raise OSError("no")
    good = rig.w.drives
    rig.w.drives = broken
    assert rig.w.step() == []
    rig.w.drives = good
    assert rig.w.step() == [] and rig.started == []    # E: is not "new" after the failed look


def test_drive_names_are_normalised(settings, store):
    rig = Rig(settings, store)
    rig.w.drives = lambda: ["f:", "nonsense", "", None, "F:\\"]
    assert rig.w.step() == ["F:\\"]
    assert rig.started == ["F:\\"]
    assert usbwatch._root("e") == "E:\\" and usbwatch._root("E:/") == "E:\\"
    assert usbwatch._root("EE:") == "" and usbwatch._root("\\\\server\\share") == ""


def test_removable_drives_on_this_pc():
    drives = usbwatch.removable_drives()
    assert isinstance(drives, set)
    assert all(len(d) == 3 and d[1:] == ":\\" and d[0].isupper() for d in drives)
    assert usbwatch.ready_removable_drives() <= drives
    assert usbwatch.ready("?:\\") is False             # nonsense never raises


def test_thread_runs_stops_and_never_raises(settings):
    settings.usb_scan = "auto"
    store = Store(settings.db_path)
    try:
        looks = []

        def drives():
            looks.append(1)
            if len(looks) % 2 == 0:
                raise RuntimeError("lister broke")
            return set()

        w = usbwatch.UsbWatcher(settings, store, start_scan=lambda *a: 1, drives=drives, poll_s=0.005)
        w.start()
        w.start()
        deadline = time.time() + 2
        while len(looks) < 6 and time.time() < deadline:
            time.sleep(0.005)
        assert w.running and len(looks) >= 6
        w.stop()
        assert not w.running
        w.stop()
    finally:
        store.close()


def test_thread_uses_the_injected_sleep(settings):
    store = Store(settings.db_path)
    try:
        slept = []
        w = usbwatch.UsbWatcher(settings, store, start_scan=lambda *a: 1, drives=lambda: set(), poll_s=5)

        def fake_sleep(seconds):
            slept.append(seconds)
            w._stop.set()
        w.sleep = fake_sleep
        w.start()
        w._thread.join(2)
        assert slept == [5] and w.known == set()
        w.stop()
    finally:
        store.close()
