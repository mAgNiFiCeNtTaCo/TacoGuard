"""The guard gives memory back by restarting itself (service.Guard._maybe_recycle)."""
from __future__ import annotations

import time

from tacoguard.guard import service
from tacoguard.store import Store


class _Stub:
    """Just enough of a Guard for _maybe_recycle: its store, the switches and request_stop."""

    def __init__(self, store, enabled=True):
        self.store = store
        self.recycle_enabled = enabled
        self.recycle = False
        self.stopped = ""
        self.RECYCLE_PRIVATE_MB = 0          # any real process is above this
        self.RECYCLE_MIN_GAP_S = service.Guard.RECYCLE_MIN_GAP_S
        self.RECYCLE_MAX_GAP_S = service.Guard.RECYCLE_MAX_GAP_S
        self.RECYCLE_CALM_S = service.Guard.RECYCLE_CALM_S

    def request_stop(self, why):
        self.stopped = why


def _ago(store, seconds):
    store.set_meta("guard_recycled_at", str(time.time() - seconds))


def test_restarts_soon_after_each_other_wait_longer_each_time(settings):
    """The 2026-11-28 loop: over the limit again right after every restart."""
    store = Store(settings.db_path)
    assert service.Guard._maybe_recycle(_Stub(store)) is True          # the first one
    waits = []
    for _ in range(7):
        gap = 0
        for minutes in (2, 4, 8, 16, 32, 60):                         # how long until the next one?
            _ago(store, minutes * 60 + 1)
            if service.Guard._maybe_recycle(_Stub(store)) is True:
                gap = minutes
                break
        waits.append(gap)
    assert waits == [2, 4, 8, 16, 32, 60, 60]


def test_a_quiet_stretch_sets_the_wait_back(settings):
    store = Store(settings.db_path)
    store.set_meta("guard_recycle_streak", "3")                        # the wait is 16 minutes now
    _ago(store, 15 * 60)
    assert service.Guard._maybe_recycle(_Stub(store)) is False
    _ago(store, 40 * 60)                                               # 40 quiet minutes
    assert service.Guard._maybe_recycle(_Stub(store)) is True
    assert store.get_meta("guard_recycle_streak") == "0"
    _ago(store, 2 * 60 + 1)
    assert service.Guard._maybe_recycle(_Stub(store)) is True          # back to 2 minutes


def test_a_damaged_streak_value_counts_as_none(settings):
    store = Store(settings.db_path)
    store.set_meta("guard_recycle_streak", "lots")
    assert service.Guard._maybe_recycle(_Stub(store)) is True


def test_recycles_once_then_waits_the_gap(settings):
    store = Store(settings.db_path)
    g = _Stub(store)
    assert service.Guard._maybe_recycle(g) is True
    assert g.recycle and "memory" in g.stopped
    assert float(store.get_meta("guard_recycled_at")) <= time.time()
    g2 = _Stub(store)                        # the fresh guard, right after: no restart loop
    assert service.Guard._maybe_recycle(g2) is False and not g2.recycle


def test_no_recycle_when_off_or_under_the_limit(settings):
    store = Store(settings.db_path)
    assert service.Guard._maybe_recycle(_Stub(store, enabled=False)) is False
    g = _Stub(store)
    g.RECYCLE_PRIVATE_MB = 10**6
    assert service.Guard._maybe_recycle(g) is False and store.get_meta("guard_recycled_at") is None


def test_in_process_guard_never_recycles(settings):
    g = service.Guard(settings, Store(settings.db_path))
    assert g.recycle_enabled is False        # only main() with a --parent turns it on
