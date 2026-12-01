"""Outdated programs (tacoguard/outdated.py). winget is never run here: every test hands check()
a fake runner with made-up programs."""
from __future__ import annotations

import json
import subprocess
import threading

from tacoguard import outdated

SPINNER = "\r   - \r   \\ \r   | \r   / \r                    \r"


def table(rows, widths=(22, 26, 12, 12, 6), header=("Name", "Id", "Version", "Available", "Source")) -> str:
    """A table laid out the way winget does it: every column padded to a fixed width."""
    def line(cells):
        return " ".join(c.ljust(w) for c, w in zip(cells, widths)).rstrip()
    out = [line(header), "-" * (sum(widths) + len(widths) - 1)]
    out += [line(r) for r in rows]
    return "\r\n".join(out) + "\r\n"


ROWS = [
    ("Example Browser", "ExampleSoft.Browser", "120.0.1", "121.0.0", "winget"),
    ("Mozilla Firefox (x64 en…", "Mozilla.Firefox", "130.0", "131.0.2", "winget"),
    ("Sample Notes 2.1", "SampleCo.Notes", "2.1.0", "2.2.0", "winget"),
    ("7-Zip 23.01 (x64)", "7zip.7zip", "23.01", "24.08", "winget"),
    ("Old Tool", "OldTool.OldTool", "Unknown", "3.0", "winget"),
    ("Tiny Util", "TinyCo.Util", "< 1.4.0", "1.4.0", "winget"),
]
NORMAL = SPINNER + table(ROWS) + "6 upgrades available.\r\n"


def runner_for(text, code=0, seen=None):
    def run(cmd):
        if seen is not None:
            seen.append(cmd)
        return code, text.encode("utf-8") if isinstance(text, str) else text
    return run


def by_id(result) -> dict:
    return {p["id"]: p for p in result["programs"]}


# ---- the normal table ----------------------------------------------------------------------------
def test_normal_table(settings, store):
    seen = []
    r = outdated.check(settings, store, runner=runner_for(NORMAL, seen=seen))
    assert r["state"] == "ok" and r["checked"] > 0
    assert [p["id"] for p in r["programs"]] == [row[1] for row in ROWS]
    p = by_id(r)
    assert p["ExampleSoft.Browser"] == {"name": "Example Browser", "id": "ExampleSoft.Browser",
                                        "have": "120.0.1", "latest": "121.0.0", "often_attacked": False,
                                        "kind": ""}
    assert p["Mozilla.Firefox"]["name"] == "Mozilla Firefox (x64 en…"
    assert p["Mozilla.Firefox"]["often_attacked"] and p["Mozilla.Firefox"]["kind"] == "web browser"
    assert p["7zip.7zip"]["often_attacked"] and p["7zip.7zip"]["kind"] == "archive tool"
    assert p["OldTool.OldTool"]["have"] == "Unknown" and p["OldTool.OldTool"]["latest"] == "3.0"
    assert p["TinyCo.Util"]["have"] == "< 1.4.0"
    assert "6 programs" in r["message"] and "2 of them are" in r["message"]
    # the command only lists, with the switches that keep winget from asking anything
    (cmd,) = seen
    assert cmd[1:] == ["upgrade", "--include-unknown", "--accept-source-agreements", "--disable-interactivity"]
    assert not {"install", "--all", "-r", "--recurse", "uninstall", "import"} & set(cmd)


def test_result_is_saved_and_read_back(settings, store):
    assert outdated.last(store) is None
    r = outdated.check(settings, store, runner=runner_for(NORMAL))
    assert outdated.last(store) == r
    assert json.loads(store.get_meta("outdated"))["state"] == "ok"


def test_second_table_and_footers(settings, store):
    text = (SPINNER + table(ROWS[:2]) + "2 upgrades available.\r\n\r\n"
            "The following packages have an upgrade available, but require explicit targeting for upgrade:\r\n"
            + table([("Pinned Thing", "PinCo.Thing", "1.0", "2.0", "winget")], widths=(14, 14, 8, 10, 6))
            + "\r\n1 package(s) have version numbers that cannot be determined. "
              "Use --include-unknown to see all results.\r\n"
              "3 package(s) have pins that prevent upgrade. Use the 'winget pin' command to view and edit pins.\r\n")
    r = outdated.check(settings, store, runner=runner_for(text))
    assert r["state"] == "ok"
    assert [p["id"] for p in r["programs"]] == ["ExampleSoft.Browser", "Mozilla.Firefox", "PinCo.Thing"]
    assert by_id(r)["PinCo.Thing"]["latest"] == "2.0"


def test_footer_right_under_a_narrow_table_is_not_a_program(settings, store):
    text = table([("AB", "Ab.Cd", "1", "2", "winget")], widths=(4, 6, 8, 10, 6)) + \
        "1 upgrades available.\r\nSome sentence that 4 words long is here now\r\n"
    r = outdated.check(settings, store, runner=runner_for(text))
    assert [p["id"] for p in r["programs"]] == ["Ab.Cd"]
    assert "1 program has" in r["message"]


def test_same_program_listed_twice_is_kept_once(settings, store):
    text = table([ROWS[0], ROWS[0], ROWS[2]])
    r = outdated.check(settings, store, runner=runner_for(text))
    assert [p["id"] for p in r["programs"]] == ["ExampleSoft.Browser", "SampleCo.Notes"]


def test_table_without_a_source_column(settings, store):
    text = table([r[:4] for r in ROWS[:2]], widths=(26, 22, 10, 10), header=("Name", "Id", "Version", "Available"))
    r = outdated.check(settings, store, runner=runner_for(text))
    assert r["state"] == "ok" and by_id(r)["Mozilla.Firefox"]["latest"] == "131.0.2"


def test_progress_bars_colour_codes_and_a_byte_order_mark(settings, store):
    bar = "\r  ██████████▒▒▒▒▒▒▒▒▒▒  50%\r  ████████████████████  100%\r" + " " * 40 + "\r"
    text = "\ufeff\x1b[?25l" + SPINNER + bar + "\x1b[1m" + table(ROWS[:1]).replace("\r\n", "\x1b[0m\r\n", 1) + \
        "\x1b[?25h"
    r = outdated.check(settings, store, runner=runner_for(text))
    assert r["state"] == "ok" and [p["id"] for p in r["programs"]] == ["ExampleSoft.Browser"]


def test_wide_characters_count_as_two_columns(settings, store):
    # the console draws each of these characters two columns wide; winget pads by that width
    name = "例のブラウザ"                                 # 6 characters = 12 columns
    widths = (22, 26, 12, 12, 6)
    row = name + " " * (widths[0] - 12 + 1) + "ExampleSoft.Wide".ljust(widths[1]) + " " + \
        "1.0".ljust(widths[2]) + " " + "1.1".ljust(widths[3]) + " winget"
    text = table(ROWS[:1], widths=widths) + row + "\r\n" + table(ROWS[2:3], widths=widths).split("\r\n", 2)[2]
    r = outdated.check(settings, store, runner=runner_for(text))
    p = by_id(r)
    assert p["ExampleSoft.Wide"] == {"name": name, "id": "ExampleSoft.Wide", "have": "1.0", "latest": "1.1",
                                     "often_attacked": False, "kind": ""}
    assert list(p) == ["ExampleSoft.Browser", "ExampleSoft.Wide", "SampleCo.Notes"]


def test_row_that_does_not_line_up_is_read_from_the_right(settings, store):
    # padded as if every character were one column wide, although the console needs two
    name = "例のブラウザ"
    widths = (22, 26, 12, 12, 6)
    row = " ".join(c.ljust(w) for c, w in zip((name + " 2000 Deluxe Pack", "ExampleSoft.Odd", "1.0", "1.1", "winget"),
                                              widths))
    text = table(ROWS[:1], widths=widths) + row + "\r\n"
    r = outdated.check(settings, store, runner=runner_for(text))
    assert by_id(r)["ExampleSoft.Odd"]["name"] == name + " 2000 Deluxe Pack"
    assert by_id(r)["ExampleSoft.Odd"]["have"] == "1.0" and by_id(r)["ExampleSoft.Odd"]["latest"] == "1.1"


def test_bytes_that_are_not_utf8_do_not_break_it(settings, store):
    raw = table([("Caf\u00e9 Player", "CafeCo.Player", "1.0", "1.1", "winget")]).encode("cp1252")
    r = outdated.check(settings, store, runner=runner_for(raw))
    assert r["state"] == "ok" and by_id(r)["CafeCo.Player"]["latest"] == "1.1"


# ---- nothing to update, other languages, errors ----------------------------------------------------
def test_nothing_to_update(settings, store):
    r = outdated.check(settings, store, runner=runner_for(
        SPINNER + "No installed package found matching input criteria.\r\n", code=0x8A150014 - (1 << 32)))
    assert r["state"] == "ok" and r["programs"] == [] and "No program" in r["message"]
    r = outdated.check(settings, store, runner=runner_for(table([])))      # a header and no lines
    assert r["state"] == "ok" and r["programs"] == []


def test_another_language_is_unavailable_not_guessed(settings, store):
    text = SPINNER + table(ROWS[:2], header=("Naam", "Id", "Versie", "Beschikbaar", "Bron")) + \
        "2 upgrades beschikbaar.\r\n"
    r = outdated.check(settings, store, runner=runner_for(text))
    assert r["state"] == "unavailable" and r["programs"] == []
    assert "can't read" in r["message"] and "winget upgrade" in r["message"]
    assert outdated.last(store)["state"] == "unavailable"


def test_empty_answer_is_unavailable(settings, store):
    assert outdated.check(settings, store, runner=runner_for(""))["state"] == "unavailable"
    assert outdated.check(settings, store, runner=runner_for(SPINNER))["state"] == "unavailable"


def test_error_code_without_a_table_is_an_error(settings, store):
    r = outdated.check(settings, store, runner=runner_for("Failed when searching source; results will not "
                                                          "be included: winget\r\n", code=-1978335212))
    assert r["state"] == "error" and "0x8a150014" in r["message"] and r["programs"] == []


def test_timeout_is_an_error(settings, store):
    def slow(cmd):
        raise subprocess.TimeoutExpired(cmd, outdated.TIMEOUT_S)
    r = outdated.check(settings, store, runner=slow)
    assert r["state"] == "error" and "2 minutes" in r["message"]
    assert outdated.last(store)["state"] == "error"


def test_winget_missing_is_unavailable(settings, store, monkeypatch):
    def gone(cmd):
        raise FileNotFoundError(2, "No such file")
    assert outdated.check(settings, store, runner=gone)["state"] == "unavailable"

    def denied(cmd):
        raise PermissionError(13, "Access is denied")
    r = outdated.check(settings, store, runner=denied)
    assert r["state"] == "unavailable" and "Access is denied" in r["message"]
    # no runner given and no winget on the PC: nothing is started at all
    monkeypatch.setattr(outdated, "find_winget", lambda: None)
    monkeypatch.setattr(outdated, "_run", lambda cmd: (_ for _ in ()).throw(AssertionError("must not run")))
    r = outdated.check(settings, store)
    assert r["state"] == "unavailable" and "App Installer" in r["message"]


def test_default_runner_gets_the_found_program_and_listing_arguments(settings, store, monkeypatch):
    seen = []
    monkeypatch.setattr(outdated, "find_winget", lambda: "X:\\fake\\winget.exe")
    monkeypatch.setattr(outdated, "_run", lambda cmd: (seen.append(cmd), (0, NORMAL.encode()))[1])
    assert outdated.check(settings, store)["state"] == "ok"
    assert seen == [["X:\\fake\\winget.exe", *outdated.ARGS]]


def test_find_winget_prefers_windows_own_alias(tmp_path, monkeypatch):
    apps = tmp_path / "Microsoft" / "WindowsApps"
    apps.mkdir(parents=True)
    (apps / "winget.exe").write_bytes(b"")
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    assert outdated.find_winget() == str(apps / "winget.exe")
    (apps / "winget.exe").unlink()
    monkeypatch.setattr(outdated.shutil, "which", lambda name: None)
    assert outdated.find_winget() is None


def test_unexpected_problem_never_raises(settings, store):
    def odd(cmd):
        raise RuntimeError("boom")
    r = outdated.check(settings, store, runner=odd)
    assert r["state"] == "error" and "RuntimeError" in r["message"]

    class NoStore:
        def set_meta(self, *a):
            raise OSError("disk full")

        def get_meta(self, *a):
            raise OSError("disk full")
    assert outdated.check(settings, NoStore(), runner=runner_for(NORMAL))["state"] == "ok"
    assert outdated.last(NoStore()) is None
    assert outdated.due(settings, NoStore(), now=5.0) is True


def test_only_one_check_at_a_time(settings, store):
    inside, release = threading.Event(), threading.Event()
    results = []

    def slow(cmd):
        inside.set()
        release.wait(2)
        return 0, NORMAL.encode()
    t = threading.Thread(target=lambda: results.append(outdated.check(settings, store, runner=slow)))
    t.start()
    assert inside.wait(2)
    busy = outdated.check(settings, store, runner=runner_for(NORMAL))
    release.set()
    t.join(2)
    store_state = outdated.last(store)
    assert busy["state"] == "error" and "already running" in busy["message"]
    assert results[0]["state"] == "ok" and store_state["state"] == "ok"


# ---- often attacked --------------------------------------------------------------------------------
def test_often_attacked_by_id_and_by_name():
    kind = outdated.often_attacked
    assert kind("Whatever", "Google.Chrome") == "web browser"
    assert kind("Whatever", "google.chrome.beta") == "web browser"
    assert kind("Whatever", "Google.ChromeRemoteDesktop") == "remote-access tool"
    assert kind("Whatever", "EclipseAdoptium.Temurin.21.JDK") == "Java"
    assert kind("Whatever", "Adobe.Acrobat.Reader.64-bit") == "PDF reader"
    assert kind("VLC media player", "ARP\\Machine\\X64\\Something") == "media player"
    assert kind("LibreOffice 24.8", "") == "office suite"
    assert kind("Java 8 Update 400", "") == "Java"
    assert kind("JavaScript Toolbox", "") == ""                 # a word inside a word doesn't count
    assert kind("Example Browser", "ExampleSoft.Browser") == ""
    assert kind("Whatever", "TheDocumentFoundation.Libre…") == "office suite"     # an Id cut short
    assert kind("", "") == "" and kind(None, None) == ""
    kinds = {g["kind"] for g in outdated.OFTEN_ATTACKED}
    assert {"web browser", "PDF reader", "Java", "archive tool", "media player", "office suite",
            "remote-access tool", "chat or mail app"} == kinds


# ---- once a day --------------------------------------------------------------------------------------
def test_due_once_a_day(settings, store):
    settings.outdated_check = True
    assert outdated.due(settings, store, now=1000.0) is True              # never checked
    r = outdated.check(settings, store, runner=runner_for(NORMAL))
    t = r["checked"]
    assert outdated.due(settings, store, now=t + 60) is False
    assert outdated.due(settings, store, now=t + 24 * 3600 - 1) is False
    assert outdated.due(settings, store, now=t + 24 * 3600) is True
    assert outdated.due(settings, store, now=t - 10) is True              # the clock was set back
    assert outdated.due(settings, store) is False                         # the real clock
    settings.outdated_check = False
    assert outdated.due(settings, store, now=t + 10 * 24 * 3600) is False
    settings.outdated_check = True
    store.set_meta("outdated", "not json")
    assert outdated.last(store) is None and outdated.due(settings, store, now=t) is True
    store.set_meta("outdated", json.dumps({"state": "strange", "checked": t}))
    assert outdated.last(store) is None
