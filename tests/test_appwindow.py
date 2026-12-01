"""TacoGuard's own window (tacoguard/appwindow.py): the navigation rules, where it opens, and how
the page starts it. No test opens a real window (open_window under pytest only starts one through
an injected popen, and these tests never run the window process)."""
from __future__ import annotations

import json
import os

import pytest

from tacoguard import appwindow
from tacoguard.web import server


# ---- navigation rules ----------------------------------------------------------------------------
@pytest.mark.parametrize("url,own", [
    ("http://127.0.0.1:8799/", True),
    ("http://127.0.0.1:8799/api/status", True),
    ("http://127.0.0.1:8799/#scan", True),
    ("about:blank", True),
    ("data:text/html;charset=utf-8,hello", True),
    ("http://127.0.0.1:8800/", False),           # another port
    ("https://127.0.0.1:8799/", False),          # another scheme
    ("http://localhost:8799/", False),
    ("http://user:pw@127.0.0.1:8799/", False),
    ("http://127.0.0.1.evil.example:8799/", False),
    ("https://github.com/", False),
    ("file:///C:/Windows/System32/calc.exe", False),
    ("", False),
])
def test_is_own_url(url, own):
    assert appwindow.is_own_url(url, 8799) is own


@pytest.mark.parametrize("url,ext", [
    ("https://auth.abuse.ch/", True),
    ("http://example.com/page", True),
    ("file:///C:/x.exe", False),
    ("ms-settings:windowsdefender", False),
    ("javascript:alert(1)", False),
    ("mailto:a@b.c", False),
    ("https://", False),
    ("", False),
])
def test_is_external(url, ext):
    assert appwindow.is_external(url) is ext


# ---- where the window opens ------------------------------------------------------------------------
SCREENS = [(0, 0, 1920, 1040), (1920, 0, 3840, 1040)]


def test_placement_default_is_centred_on_first_screen():
    assert appwindow.clamp_placement(None, SCREENS, (1200, 820)) == (360, 110, 1200, 820, False)


def test_placement_saved_on_a_screen_is_kept():
    saved = {"x": 2000, "y": 50, "w": 1000, "h": 700, "max": True}
    assert appwindow.clamp_placement(saved, SCREENS, (1200, 820)) == (2000, 50, 1000, 700, True)


def test_placement_off_every_screen_is_centred():
    saved = {"x": 5000, "y": 50, "w": 1000, "h": 700, "max": False}   # a screen that was unplugged
    assert appwindow.clamp_placement(saved, SCREENS, (1200, 820)) == (360, 110, 1200, 820, False)


def test_placement_bad_or_tiny_is_centred():
    assert appwindow.clamp_placement({"x": "a"}, SCREENS, (1200, 820))[:4] == (360, 110, 1200, 820)
    assert appwindow.clamp_placement({"x": 0, "y": 0, "w": 50, "h": 50}, SCREENS, (1200, 820))[:4] == \
        (360, 110, 1200, 820)


def test_placement_default_never_bigger_than_the_screen():
    x, y, w, h, _ = appwindow.clamp_placement(None, [(0, 0, 1024, 700)], (1200, 820))
    assert (x, y, w, h) == (0, 0, 1024, 700)


# ---- starting it ---------------------------------------------------------------------------------
class FakePopen:
    def __init__(self):
        self.calls = []

    def __call__(self, cmd, **kw):
        self.calls.append((cmd, kw))


def test_open_window_off_opens_browser(settings):
    settings.app_window = False
    opened, popen = [], FakePopen()
    assert appwindow.open_window(settings, 8123, browser=opened.append, popen=popen) == "browser"
    assert opened == ["http://127.0.0.1:8123/"] and popen.calls == []


def test_open_window_under_pytest_never_starts_a_real_window(settings):
    opened = []
    assert appwindow.open_window(settings, 8123, browser=opened.append) == "browser"
    assert opened == ["http://127.0.0.1:8123/"]


def test_open_window_starts_window_process(settings, monkeypatch):
    monkeypatch.setattr(appwindow, "find_window", lambda port: 0)
    monkeypatch.setattr(appwindow, "available", lambda: (True, ""))
    opened, popen = [], FakePopen()
    assert appwindow.open_window(settings, 8123, page_pid=4242, browser=opened.append, popen=popen) == "started"
    assert opened == []
    (cmd, kw), = popen.calls
    assert cmd[1:] == ["-m", "tacoguard", "--data", str(settings.data_dir), "window", "--port", "8123",
                       "--page-pid", "4242"]
    assert os.path.basename(cmd[0]).lower() in ("pythonw.exe", "python.exe")
    assert kw["stdin"] is not None and kw["creationflags"] & appwindow.CREATE_NO_WINDOW
    assert kw["env"]["PYTHONPATH"].split(os.pathsep)[0] == kw["cwd"]


def test_open_window_focuses_an_open_one(settings, monkeypatch):
    focused = []
    monkeypatch.setattr(appwindow, "find_window", lambda port: 777)
    monkeypatch.setattr(appwindow, "focus_window", lambda h: focused.append(h) or True)
    popen = FakePopen()
    assert appwindow.open_window(settings, 8123, browser=lambda u: None, popen=popen) == "focused"
    assert focused == [777] and popen.calls == []


def test_open_window_without_webview2_opens_browser(settings, monkeypatch):
    monkeypatch.setattr(appwindow, "find_window", lambda port: 0)
    monkeypatch.setattr(appwindow, "available", lambda: (False, "no runtime"))
    opened, popen = [], FakePopen()
    assert appwindow.open_window(settings, 8123, browser=opened.append, popen=popen) == "browser"
    assert opened and popen.calls == []


def test_open_window_failure_falls_back_to_browser(settings, monkeypatch):
    monkeypatch.setattr(appwindow, "find_window", lambda port: 0)
    monkeypatch.setattr(appwindow, "available", lambda: (True, ""))

    def broken(cmd, **kw):
        raise OSError("no python")
    opened = []
    assert appwindow.open_window(settings, 8123, browser=opened.append, popen=broken) == "browser"
    assert opened == ["http://127.0.0.1:8123/"]


def test_window_class_carries_the_port():
    assert appwindow.window_class(8799) != appwindow.window_class(8800)


def test_loader_ships_with_the_package():
    assert appwindow.LOADER.is_file()
    assert (appwindow.LOADER.parent / "LICENSE.txt").is_file()
    from tacoguard import install
    from pathlib import Path
    names = {n for n, _ in install.package_files(Path(appwindow.__file__).resolve().parents[1])}
    assert "tacoguard/data/webview2/WebView2Loader.dll" in names
    assert "tacoguard/data/webview2/LICENSE.txt" in names


def test_command_line_has_window():
    import tacoguard.__main__ as m
    import inspect
    src = inspect.getsource(m.main)
    assert '"window"' in src and "--page-pid" in src


# ---- the page ------------------------------------------------------------------------------------
def test_page_open_uses_the_window(settings, monkeypatch):
    calls = []
    monkeypatch.setattr(appwindow, "open_window",
                        lambda s, port, page_pid=None, log=None: calls.append((port, page_pid)) or "started")
    app = server.App(settings)
    try:
        app.port = 8123
        assert app.open_page() == "started"
        assert calls == [(8123, os.getpid())]
    finally:
        app.close()


def test_page_close_leaves_windows_alone_in_tests(settings, monkeypatch):
    closed = []
    monkeypatch.setattr(appwindow, "close_window", lambda port: closed.append(port) or True)
    app = server.App(settings)
    app.port = 8123
    app.close()
    assert closed == []          # only serve() (manage_tray) closes the window of its own port


def test_settings_page_has_the_switch():
    from pathlib import Path
    static = Path(server.__file__).resolve().parent / "static"
    assert 'name="app_window"' in (static / "index.html").read_text(encoding="utf-8")
    assert '"app_window"' in (static / "app.js").read_text(encoding="utf-8")


def test_saved_placement_is_json(tmp_path):
    # the format AppWindow._save_placement writes is what clamp_placement reads
    p = tmp_path / "placement.json"
    p.write_text(json.dumps({"x": 10, "y": 20, "w": 900, "h": 600, "max": False}), encoding="utf-8")
    saved = json.loads(p.read_text(encoding="utf-8"))
    assert appwindow.clamp_placement(saved, [(0, 0, 1920, 1040)], (1200, 820)) == (10, 20, 900, 600, False)
