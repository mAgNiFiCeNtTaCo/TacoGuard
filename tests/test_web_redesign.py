"""The 0.6.0 page: sidebar, Home overview, Settings in sections, the Full scan button. No test scans
a real drive: the full-scan targets are always replaced."""
from __future__ import annotations

import ctypes
import re
from html.parser import HTMLParser
from pathlib import Path
from types import SimpleNamespace

from tacoguard import appwindow
from tacoguard.scan import jobs
from tacoguard.web import server
from test_web_phase4 import fakes, live  # noqa: F401  (fixtures)

STATIC = Path(server.__file__).resolve().parent / "static"
HTML = (STATIC / "index.html").read_text(encoding="utf-8")
JS = (STATIC / "app.js").read_text(encoding="utf-8")
CSS = (STATIC / "style.css").read_text(encoding="utf-8")


class Forms(HTMLParser):
    """The setting names in each <form id=...>, and every id on the page."""
    def __init__(self):
        super().__init__()
        self.forms, self.ids, self.current = {}, set(), None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if a.get("id"):
            self.ids.add(a["id"])
        if tag == "form":
            self.current = a.get("id")
            self.forms[self.current] = []
        elif self.current and a.get("name") and tag in ("input", "select", "textarea"):
            self.forms[self.current].append(a["name"])

    def handle_endtag(self, tag):
        if tag == "form":
            self.current = None


PAGE = Forms()
PAGE.feed(HTML)


# ---- Full scan -------------------------------------------------------------------------------------
def test_full_scan_targets_are_only_hard_drives(monkeypatch):
    monkeypatch.setattr(server, "list_drives", lambda: [{"name": "C:", "path": "C:\\"}, {"name": "E:", "path": "E:\\"},
                                                        {"name": "N:", "path": "N:\\"}])
    kinds = {"C:\\": 3, "E:\\": 2, "N:\\": 4}            # fixed, removable (USB stick), network
    fake = SimpleNamespace(windll=SimpleNamespace(kernel32=SimpleNamespace(GetDriveTypeW=lambda p: kinds[p.value])),
                           c_wchar_p=ctypes.c_wchar_p)
    monkeypatch.setattr(server, "ctypes", fake)
    assert server.full_scan_targets() == ["C:\\"]


def test_full_scan_targets_on_this_pc_are_drives():
    paths = {d["path"] for d in server.list_drives()}
    assert set(server.full_scan_targets()) <= paths         # only looks, starts nothing


def test_full_scan_starts_one_job(live, monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(server, "full_scan_targets", lambda: [str(tmp_path)])
    monkeypatch.setattr(jobs, "start_scan", lambda s, st, targets: seen.append(targets) or st.create_job(targets))
    status, out = live.post("/api/scan/full", {})
    assert status == 200 and out["job_id"] and seen == [[str(tmp_path)]]
    monkeypatch.setattr(server, "full_scan_targets", lambda: [])
    status, out = live.post("/api/scan/full", {})
    assert status == 400 and "hard drives" in out["error"]


# ---- the page --------------------------------------------------------------------------------------
def test_sidebar_has_every_view():
    views = re.findall(r'data-view="([a-z]+)"', HTML)
    listed = re.search(r"const VIEWS = \[([^\]]+)\]", JS).group(1)
    assert sorted(views) == sorted(re.findall(r'"([a-z]+)"', listed))
    assert 'class="nav"' in HTML and ".nav a" in JS and ".tabs a" not in JS


def test_every_id_the_code_uses_is_on_the_page():
    used = set(re.findall(r'\$\("([A-Za-z0-9_-]+)"\)', JS))
    made_by_code = {"job-results"}
    assert used - PAGE.ids - made_by_code == set()


def test_settings_sections_match():
    secs = re.findall(r'class="set-section" data-section="([a-z]+)"', HTML)
    links = re.findall(r'href="#settings/([a-z]+)" data-section="([a-z]+)"', HTML)
    listed = re.findall(r'"([a-z]+)"', re.search(r"const SECTIONS = \[([^\]]+)\]", JS).group(1))
    assert secs == listed and [a for a, b in links] == listed and all(a == b for a, b in links)
    for old in ("#settings/web", "#settings/key"):             # links from Home and Protection still land
        assert old in HTML


def test_each_setting_is_in_exactly_one_form(live):
    status, s = live.get("/api/settings")
    names = [n for form, ns in PAGE.forms.items() if form not in ("typed-form", "key-form") for n in ns]
    assert len(names) == len(set(names)), [n for n in names if names.count(n) > 1]
    limits = set(s["limits"])
    unknown = [n for n in names if n not in s and n not in limits]
    assert unknown == []


def test_split_forms_save_what_they_show(live):
    # the forms that moved in the split: what the page sends is accepted and comes back
    body = {"scheduled_scan": "daily", "scheduled_scan_hour": 9, "usb_scan": "ask",
            "lookup_enabled": False, "malware_hashes": False, "browser_check": False}
    status, out = live.post("/api/settings", body)
    assert status == 200, out
    s = live.get("/api/settings")[1]
    for k, v in body.items():
        assert s[k] == v, k
    assert PAGE.forms["sched-form"] == ["scheduled_scan", "scheduled_scan_day", "scheduled_scan_hour", "usb_scan"]
    assert PAGE.forms["abuse-form"] == ["lookup_enabled", "malware_hashes"]
    assert "browser_check" in PAGE.forms["web-form"] and "app_window" in PAGE.forms["phase4-form"]


def test_page_code_stays_safe():
    assert "innerHTML" not in JS and "insertAdjacentHTML" not in JS and "eval(" not in JS
    assert "createElementNS" in JS                     # icons are built as elements
    assert ' style="' not in HTML and "<style" not in HTML and "<script>" not in HTML   # CSP: no inline style/script


def test_window_background_matches_the_page():
    def bg(block):
        m = re.search(r"--bg:\s*#([0-9a-fA-F]{6})", block)
        return tuple(int(m.group(1)[i:i + 2], 16) for i in (0, 2, 4))
    light = CSS.split("@media (prefers-color-scheme: dark)")[0]
    dark = CSS.split("@media (prefers-color-scheme: dark)")[1]
    assert bg(light) == appwindow.LIGHT_BG and bg(dark) == appwindow.DARK_BG


def test_page_tells_the_window_its_theme():
    assert "chrome.webview" in JS and "postMessage(JSON.stringify({ theme:" in JS


def test_messages_say_page_not_tab():
    root = Path(server.__file__).resolve().parents[1]
    for py in root.rglob("*.py"):
        text = py.read_text(encoding="utf-8")
        assert "Scan tab" not in text and "Protection tab" not in text, py
