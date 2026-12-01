"""Timed scans (tacoguard/schedule.py): when a run is due, and what the Scheduler does with it.
No real scan is started: start_scan, the clock and the power check are fakes."""
from __future__ import annotations

import json
import os
import time
from datetime import datetime, timedelta, timezone, tzinfo

from tacoguard import phase4, schedule
from tacoguard.store import Store

UTC = timezone.utc
HOUR = 3600.0
DAY = 24 * HOUR


def ts(y, mo, d, h=0, mi=0, tz=UTC) -> float:
    return datetime(y, mo, d, h, mi, tzinfo=tz).timestamp()


class SummerTime(tzinfo):
    """A made-up zone: UTC+1, and UTC+2 from 29 March 2026 02:00 until 25 October 2026 03:00
    (local wall-clock time), the way Central European time changes."""

    def _summer(self, dt) -> bool:
        naive = dt.replace(tzinfo=None)
        return datetime(2026, 3, 29, 2) <= naive < datetime(2026, 10, 25, 3)

    def utcoffset(self, dt):
        return timedelta(hours=2 if self._summer(dt) else 1)

    def dst(self, dt):
        return timedelta(hours=1 if self._summer(dt) else 0)

    def tzname(self, dt):
        return "TEST"

    def fromutc(self, dt):
        std = dt.replace(tzinfo=None) + timedelta(hours=1)
        if datetime(2026, 3, 29, 2) <= std and std + timedelta(hours=1) < datetime(2026, 10, 25, 3):
            std += timedelta(hours=1)
        return std.replace(tzinfo=self)


def conf(settings, mode="weekly", day=6, hour=12):
    settings.scheduled_scan, settings.scheduled_scan_day, settings.scheduled_scan_hour = mode, day, hour
    return settings


# ---- next_due ------------------------------------------------------------------------------------
def test_off_is_never_due(settings):
    conf(settings, "off")
    assert schedule.next_due(settings, 0, ts(2026, 11, 29, 13), tz=UTC) == 0.0


def test_daily_next_run_is_today_or_tomorrow(settings):
    conf(settings, "daily", hour=12)
    ran = ts(2026, 11, 26, 12, 1)                      # today's run is done
    assert schedule.next_due(settings, ran, ts(2026, 11, 26, 15), tz=UTC) == ts(2026, 11, 27, 12)
    ran = ts(2026, 11, 25, 12, 1)                      # yesterday's; today's is still to come
    assert schedule.next_due(settings, ran, ts(2026, 11, 26, 9), tz=UTC) == ts(2026, 11, 26, 12)


def test_daily_missed_run_is_due_at_once(settings):
    conf(settings, "daily", hour=12)
    now = ts(2026, 11, 26, 15)
    assert schedule.next_due(settings, ts(2026, 11, 25, 12, 1), now, tz=UTC) == now
    assert schedule.next_due(settings, 0, now, tz=UTC) == now      # never ran


def test_weekly_next_run(settings):
    conf(settings, "weekly", day=6, hour=12)           # Sunday noon; 2026-11-29 is a Sunday
    ran = ts(2026, 11, 22, 12, 5)
    assert schedule.next_due(settings, ran, ts(2026, 11, 26, 9), tz=UTC) == ts(2026, 11, 29, 12)
    assert schedule.next_due(settings, ran, ts(2026, 11, 29, 11, 59), tz=UTC) == ts(2026, 11, 29, 12)
    ran = ts(2026, 11, 29, 12, 0)
    assert schedule.next_due(settings, ran, ts(2026, 11, 29, 12, 30), tz=UTC) == ts(2026, 12, 6, 12)


def test_weekly_missed_run_is_due_at_once(settings):
    conf(settings, "weekly", day=6, hour=12)
    now = ts(2026, 12, 1, 8)                           # Tuesday; Sunday's run never happened
    assert schedule.next_due(settings, ts(2026, 11, 22, 12, 5), now, tz=UTC) == now
    # exactly at the planned minute it is due
    at = ts(2026, 11, 29, 12)
    assert schedule.next_due(settings, ts(2026, 11, 22, 12, 5), at, tz=UTC) == at


def test_weekly_other_day(settings):
    conf(settings, "weekly", day=0, hour=7)            # Monday 07:00; 2026-11-30 is a Monday
    ran = ts(2026, 11, 23, 7, 0)
    assert schedule.next_due(settings, ran, ts(2026, 11, 29, 23), tz=UTC) == ts(2026, 11, 30, 7)


def test_last_run_in_the_future_does_not_block(settings):
    conf(settings, "daily", hour=12)
    now = ts(2026, 11, 26, 15)
    assert schedule.next_due(settings, now + 30 * DAY, now, tz=UTC) == ts(2026, 11, 27, 12)


def test_bad_values_fall_back(settings):
    now = ts(2026, 11, 26, 15)                         # a Thursday
    for mode in ("hourly", "", None, 7, ["daily"]):
        conf(settings, mode)
        assert schedule.next_due(settings, 0, now, tz=UTC) == 0.0
        assert schedule.plan(settings)[0] == "off"
    for day, hour in ((9, 99), (-1, -3), ("x", None), (True, False), (2.5, 3.5), (float("nan"), 1e99)):
        conf(settings, "weekly", day, hour)
        assert schedule.plan(settings) == ("weekly", 6, 12)
        assert schedule.next_due(settings, now, now, tz=UTC) == ts(2026, 11, 29, 12)
    conf(settings, " Daily ", "3", "8")                # text that means a number is fine
    assert schedule.plan(settings) == ("daily", 3, 8)
    for last in ("soon", None, float("nan"), float("inf"), -5):
        assert schedule.next_due(settings, last, now, tz=UTC) == now    # counts as "never ran"
    assert schedule.next_due(settings, now, "not a time", tz=UTC) == 0.0


def test_summer_time_keeps_the_clock_hour(settings):
    tz = SummerTime()
    conf(settings, "daily", hour=12)
    # the night the clock goes forward: 12:00 the next day is 23 real hours later
    ran = ts(2026, 3, 28, 12, 0, tz)
    nxt = schedule.next_due(settings, ran, ts(2026, 3, 28, 13, 0, tz), tz=tz)
    assert nxt == ts(2026, 3, 29, 12, 0, tz)
    assert nxt - ts(2026, 3, 28, 12, 0, tz) == 23 * HOUR
    # the night it goes back: 25 real hours
    ran = ts(2026, 10, 24, 12, 0, tz)
    nxt = schedule.next_due(settings, ran, ts(2026, 10, 24, 13, 0, tz), tz=tz)
    assert nxt == ts(2026, 10, 25, 12, 0, tz)
    assert nxt - ts(2026, 10, 24, 12, 0, tz) == 25 * HOUR
    # weekly across the change: still Sunday 12:00 on the clock
    conf(settings, "weekly", day=6, hour=12)
    nxt = schedule.next_due(settings, ts(2026, 3, 22, 12, 0, tz), ts(2026, 3, 25, 9, 0, tz), tz=tz)
    assert datetime.fromtimestamp(nxt, tz).strftime("%Y-%m-%d %H:%M") == "2026-03-29 12:00"


def test_an_hour_the_clock_skips_still_gives_one_run_a_day(settings):
    tz = SummerTime()
    conf(settings, "daily", hour=2)                    # 02:00 does not exist on 29 March
    a = schedule.next_due(settings, ts(2026, 3, 28, 2, 0, tz), ts(2026, 3, 28, 3, 0, tz), tz=tz)
    b = schedule.next_due(settings, a, a + 60, tz=tz)
    assert ts(2026, 3, 29, 0, 0, tz) < a < ts(2026, 3, 29, 4, 0, tz)
    assert datetime.fromtimestamp(b, tz).strftime("%Y-%m-%d %H:%M") == "2026-03-30 02:00"


def test_local_time_is_used_without_tz(settings):
    conf(settings, "daily", hour=12)
    now = time.time()
    nxt = schedule.next_due(settings, now, now)
    assert now < nxt <= now + 25 * HOUR
    assert time.localtime(nxt).tm_hour == 12 and time.localtime(nxt).tm_min == 0


# ---- quick_targets -------------------------------------------------------------------------------
def test_quick_targets_existing_folders_only(settings, tmp_path, monkeypatch):
    home = tmp_path / "home"
    for name in ("Downloads", "Desktop", "Documents", "Roaming", "Local/Programs", "Local/Temp"):
        (home / name).mkdir(parents=True)
    monkeypatch.setattr(schedule, "_user_folders", lambda: [
        str(home / "Downloads"), str(home / "Desktop"), str(home / "Documents"),
        str(home / "Startup-is-missing"), str(home / "Downloads")])
    monkeypatch.setenv("TEMP", str(home / "Local" / "Temp"))
    monkeypatch.setenv("APPDATA", str(home / "Roaming"))
    monkeypatch.setenv("LOCALAPPDATA", str(home / "Local"))
    got = schedule.quick_targets(settings)
    names = [os.path.relpath(p, schedule._long_name(str(home))).replace("\\", "/") for p in got]
    assert names == ["Downloads", "Desktop", "Documents", "Local/Temp", "Roaming", "Local/Programs"]


def test_quick_targets_drops_folders_inside_others_and_survives_errors(settings, tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / "Roaming" / "Startup").mkdir(parents=True)
    monkeypatch.setattr(schedule, "_user_folders", lambda: [str(home / "Roaming" / "Startup")])
    monkeypatch.setenv("APPDATA", str(home / "Roaming"))
    monkeypatch.delenv("TEMP", raising=False)
    monkeypatch.delenv("TMP", raising=False)
    monkeypatch.delenv("LOCALAPPDATA", raising=False)
    got = schedule.quick_targets(settings)
    assert len(got) == 1 and got[0].endswith("Roaming")

    def boom():
        raise OSError("no")
    monkeypatch.setattr(schedule, "_user_folders", boom)
    assert len(schedule.quick_targets(settings)) == 1


def test_quick_targets_on_this_pc_are_real_folders(settings):
    got = schedule.quick_targets(settings)
    assert got and all(os.path.isdir(p) for p in got)


def test_on_battery_answers_a_bool():
    assert schedule.on_battery() in (True, False)


# ---- the Scheduler -------------------------------------------------------------------------------
class Rig:
    """A Scheduler with a fake clock, power state and start_scan."""

    def __init__(self, settings, store, now, fail=None):
        self.now = now
        self.battery = False
        self.started: list[list[str]] = []
        self.fail = fail
        self.store = store
        self.s = schedule.Scheduler(settings, store, start_scan=self.start_scan, clock=lambda: self.now,
                                    on_battery=lambda: self.battery, targets=lambda s: ["X:\\quick"],
                                    tz=UTC)

    def start_scan(self, settings, store, targets):
        if self.fail is not None:
            raise self.fail
        self.started.append(list(targets))
        return 40 + len(self.started)

    def meta(self) -> dict:
        return json.loads(self.store.get_meta("scheduled_scan") or "{}")


def seeded(settings, store, now, last_run, **kw) -> Rig:
    store.set_meta("scheduled_scan", json.dumps({"last_run": last_run, "job_id": 7}))
    return Rig(settings, store, now, **kw)


def test_first_start_waits_for_the_next_planned_time(settings, store):
    conf(settings, "daily", hour=12)
    rig = Rig(settings, store, ts(2026, 11, 26, 15))
    assert rig.s.step() == "first"
    assert rig.s.step() == "not-due" and rig.started == []
    st = rig.s.status()
    assert st["mode"] == "daily" and st["next"] == ts(2026, 11, 27, 12) and st["last_run"] == 0
    assert "Friday 27 November at 12:00" in st["message"]
    rig.now = ts(2026, 11, 27, 12, 0)
    assert rig.s.step() == "started"
    assert rig.started == [["X:\\quick"]]
    assert rig.meta()["last_run"] == rig.now and rig.meta()["job_id"] == 41
    assert rig.s.step() == "not-due" and len(rig.started) == 1
    st = rig.s.status()
    assert st["job_id"] == 41 and st["last_run"] == rig.now and st["next"] == ts(2026, 11, 28, 12)


def test_off_does_nothing(settings, store):
    conf(settings, "off")
    rig = seeded(settings, store, ts(2026, 11, 26, 15), 0)
    assert rig.s.step() == "off" and rig.started == []
    st = rig.s.status()
    assert st == {"mode": "off", "next": 0, "last_run": 0.0, "job_id": 7,
                  "message": "Timed scans are switched off."}


def test_missed_run_starts(settings, store):
    conf(settings, "weekly", day=6, hour=12)
    rig = seeded(settings, store, ts(2026, 12, 1, 8), ts(2026, 11, 22, 12, 1))
    assert rig.s.step() == "started" and len(rig.started) == 1


def test_waits_for_a_running_scan(settings, store):
    conf(settings, "daily", hour=12)
    rig = seeded(settings, store, ts(2026, 11, 26, 15), ts(2026, 11, 25, 12, 1))
    job = store.create_job(["X:\\other"])
    assert rig.s.step() == "scan" and rig.started == []
    st = rig.s.status()
    assert st["next"] <= rig.now and "scan that is running now" in st["message"]
    store.update_job(job, status="done")
    assert rig.s.step() == "started"


def test_waits_for_game_mode(settings, store):
    conf(settings, "daily", hour=12)
    rig = seeded(settings, store, ts(2026, 11, 26, 15), ts(2026, 11, 25, 12, 1))
    phase4.set_game_mode(store, True, manual=False, reason="a full-screen game")
    assert rig.s.step() == "game" and rig.started == []
    assert "Game mode" in rig.s.status()["message"]
    phase4.set_game_mode(store, False, manual=False)
    assert rig.s.step() == "started"


def test_waits_on_battery_then_runs_when_plugged_in(settings, store):
    conf(settings, "daily", hour=12)
    rig = seeded(settings, store, ts(2026, 11, 26, 15), ts(2026, 11, 25, 12, 1))
    rig.battery = True
    assert rig.s.step() == "battery" and rig.started == []
    assert "plugged in" in rig.s.status()["message"]
    rig.now += 2 * HOUR
    assert rig.s.step() == "battery"
    rig.battery = False
    assert rig.s.step() == "started"
    assert rig.meta()["waiting_since"] == 0


def test_after_24_hours_on_battery_it_runs_anyway(settings, store):
    conf(settings, "daily", hour=12)
    rig = seeded(settings, store, ts(2026, 11, 26, 15), ts(2026, 11, 25, 12, 1))
    rig.battery = True
    assert rig.s.step() == "battery"
    rig.now += 23 * HOUR + 59 * 60
    assert rig.s.step() == "battery"
    # a restart of TacoGuard in between does not start the 24 hours again
    again = Rig(settings, store, rig.now + 60)
    again.battery = True
    assert again.s.step() == "started" and len(again.started) == 1
    # and the next day's run waits its own 24 hours
    again.now += 20 * HOUR                             # 28 November 11:00: nothing is due yet
    assert again.s.step() == "not-due"
    again.now += 2 * HOUR
    assert again.s.step() == "battery" and len(again.started) == 1


def test_power_check_that_fails_counts_as_mains(settings, store):
    conf(settings, "daily", hour=12)
    rig = seeded(settings, store, ts(2026, 11, 26, 15), ts(2026, 11, 25, 12, 1))

    def broken():
        raise OSError("no power information")
    rig.s.on_battery = broken
    assert rig.s.step() == "started"


def test_a_run_that_cannot_start_is_recorded_and_not_retried_in_a_loop(settings, store):
    conf(settings, "daily", hour=12)
    rig = seeded(settings, store, ts(2026, 11, 26, 15), ts(2026, 11, 25, 12, 1),
                 fail=ValueError("Not found: X:\\quick."))
    assert rig.s.step() == "failed"
    m = rig.meta()
    assert m["ok"] is False and m["job_id"] == 0 and "Not found" in m["error"] and m["last_run"] == rig.now
    for _ in range(5):                                 # no tight loop: nothing is due until tomorrow
        rig.now += 60
        assert rig.s.step() == "not-due"
    st = rig.s.status()
    assert st["next"] == ts(2026, 11, 27, 12) and st["job_id"] == 0
    assert "could not start" in st["message"] and "Not found" in st["message"]
    rig.fail = None                                    # the next planned time: it tries again
    rig.now = ts(2026, 11, 27, 12, 1)
    assert rig.s.step() == "started"
    assert "could not start" not in rig.s.status()["message"]


def test_unexpected_error_and_no_targets_are_failures_not_crashes(settings, store):
    conf(settings, "daily", hour=12)
    rig = seeded(settings, store, ts(2026, 11, 26, 15), ts(2026, 11, 25, 12, 1), fail=RuntimeError("x"))
    assert rig.s.step() == "failed" and "RuntimeError" in rig.meta()["error"]
    rig2 = seeded(settings, store, ts(2026, 11, 26, 15), ts(2026, 11, 25, 12, 1))
    rig2.s.targets = lambda s: []
    assert rig2.s.step() == "failed" and rig2.started == []


def test_broken_record_is_read_as_empty(settings, store):
    conf(settings, "daily", hour=12)
    for junk in ("not json", "[1, 2]", '{"last_run": "x", "job_id": "y"}'):
        store.set_meta("scheduled_scan", junk)
        rig = Rig(settings, store, ts(2026, 11, 26, 15))
        st = rig.s.status()
        assert st["last_run"] == 0 and st["job_id"] == 0 and st["mode"] == "daily"
        assert rig.s.step() == "first"


def test_changing_the_setting_takes_effect_at_the_next_look(settings, store):
    conf(settings, "off")
    rig = seeded(settings, store, ts(2026, 11, 26, 15), ts(2026, 11, 26, 12, 1))
    assert rig.s.step() == "off"
    conf(settings, "daily", hour=16)
    assert rig.s.step() == "not-due"
    rig.now = ts(2026, 11, 26, 16, 0)
    assert rig.s.step() == "started"


def test_thread_runs_stops_and_survives_errors(settings):
    conf(settings, "daily", hour=12)
    store = Store(settings.db_path)
    try:
        calls = []

        def clock():
            calls.append(1)
            if len(calls) == 2:
                raise RuntimeError("clock broke once")
            return ts(2026, 11, 26, 15)

        s = schedule.Scheduler(settings, store, start_scan=lambda *a: 1, clock=clock,
                               on_battery=lambda: False, targets=lambda s: ["X:\\quick"],
                               poll_s=0.005, start_delay_s=0, tz=UTC)
        s.start()
        s.start()                                      # a second start is harmless
        deadline = time.time() + 2
        while len(calls) < 5 and time.time() < deadline:
            time.sleep(0.005)
        assert s.running and len(calls) >= 5
        s.stop()
        assert not s.running
        s.stop()
    finally:
        store.close()


def test_thread_uses_the_injected_sleep(settings):
    conf(settings, "off")
    store = Store(settings.db_path)
    try:
        slept = []
        s = schedule.Scheduler(settings, store, start_scan=lambda *a: 1, poll_s=42, start_delay_s=0)

        def fake_sleep(seconds):
            slept.append(seconds)
            s._stop.set()                              # one round, then the thread ends
        s.sleep = fake_sleep
        s.start()
        s._thread.join(2)
        assert slept == [42] and s.last_decision == "off"
        s.stop()
    finally:
        store.close()
