"""Phase 5 on the page: the browser add-on's address (/ext/check), safety-copy actions, the
outdated-programs check, the quick scan, the Phase 5 settings, the add-on folder.

The server runs in a thread on a free port with a temp data folder. No scan worker, no winget and
no download is started: jobs.start_scan and outdated.check are replaced. Website names are
synthetic (.example / .test).
"""
from __future__ import annotations

import json
import os
import time

import pytest

from tacoguard import outdated, phase4
from tacoguard.config import load_settings
from tacoguard.guard import rollback as R
from tacoguard.scan import jobs
from tacoguard.web import server
from tacoguard.webblock import browsercheck
from test_browsercheck import _install
from test_guard_rollback import PDF, docx_bytes
from test_web_phase4 import fakes, live  # noqa: F401  (fixtures)

EXT = {"X-TacoGuard-Ext": "1"}
CHROME = "chrome-extension://" + "abcdefghijklmnop" * 2


def ext(live, host, headers=EXT, method="GET"):
    status, hdrs, raw = live.raw(method, "/ext/check?host=" + host, token=False, headers=headers)
    try:
        return status, hdrs, json.loads(raw)
    except ValueError:
        return status, hdrs, {}


# ---- /ext/check ---------------------------------------------------------------------------------
def test_ext_check_answers_the_add_on_without_the_page_key(live, settings, monkeypatch):
    monkeypatch.setattr(browsercheck, "RECHECK_S", 0)
    _install(settings, phishing=["login-bank.example"], malware=["free-download.test"])
    assert ext(live, "login-bank.example")[2] == {"blocked": True, "list": "phishing"}
    assert ext(live, "www.free-download.test")[2] == {"blocked": True, "list": "malware"}
    assert ext(live, "fine.example")[2] == {"blocked": False, "list": ""}
    status, headers, body = ext(live, "login-bank.example", {**EXT, "Origin": CHROME})
    assert status == 200 and body["blocked"] is True
    assert not any(k.lower().startswith("access-control-") for k in headers)
    assert headers["Cache-Control"] == "no-store" and headers["X-Content-Type-Options"] == "nosniff"
    assert ext(live, "")[2] == {"blocked": False, "list": ""}
    assert ext(live, "10.0.0.1")[2] == {"blocked": False, "list": ""}


@pytest.mark.parametrize("headers", [
    {},                                                        # no marker: an ordinary page or program
    {"X-TacoGuard-Ext": "0"},
    {**EXT, "Origin": "https://evil.example"},                 # a website
    {**EXT, "Origin": "null"},
    {**EXT, "Sec-Fetch-Site": "cross-site"},
])
def test_ext_check_refuses_everything_that_is_not_the_add_on(live, settings, headers):
    _install(settings, phishing=["login-bank.example"])
    status, hdrs, body = ext(live, "login-bank.example", headers)
    assert status == 404 and "blocked" not in body
    assert not any(k.lower().startswith("access-control-") for k in hdrs)


def test_ext_check_other_methods_switch_and_pause(live, settings, store, monkeypatch):
    monkeypatch.setattr(browsercheck, "RECHECK_S", 0)
    _install(settings, phishing=["login-bank.example"])
    assert ext(live, "login-bank.example", method="POST")[0] == 405
    status, hdrs, _ = ext(live, "login-bank.example", {**EXT, "Origin": "https://evil.example",
                                                       "Access-Control-Request-Method": "GET"}, method="OPTIONS")
    assert status >= 400 and not any(k.lower().startswith("access-control-") for k in hdrs)
    assert live.raw("GET", "/ext/check?host=login-bank.example", token=False, headers=EXT,
                    host="evil.example")[0] == 403                           # DNS rebinding: wrong Host
    phase4.pause_protection(store, 600)
    assert ext(live, "login-bank.example")[2] == {"blocked": False, "list": ""}
    phase4.resume_protection(store)
    assert ext(live, "login-bank.example")[2]["blocked"] is True
    live.app.settings.browser_check = False
    assert ext(live, "login-bank.example")[0] == 404


def test_the_site_asked_about_is_never_logged(live, settings):
    _install(settings, phishing=["login-bank.example"])
    ext(live, "login-bank.example")
    ext(live, "private-site.example")
    for h in live.app.log.handlers:
        h.flush()
    text = "".join(p.read_text(encoding="utf-8", errors="replace") for p in settings.log_dir.glob("web.log*"))
    assert "/ext/check?(hidden)" in text
    assert "login-bank" not in text and "private-site" not in text


# ---- settings -----------------------------------------------------------------------------------
def test_phase5_settings_are_shown_saved_and_checked(live, settings):
    status, data = live.get("/api/settings")
    assert status == 200 and data["scheduled_scan"] == "weekly" and data["usb_scan"] == "auto"
    assert data["rollback_max_mb"] == 2048 and data["phase5_limits"]["scheduled_scan_hour"] == {"min": 0, "max": 23}
    body = {"behavior_watch": True, "rollback_enabled": True, "malware_hashes": False, "browser_check": False,
            "outdated_check": False, "scheduled_scan": "daily", "scheduled_scan_day": 2, "scheduled_scan_hour": 3,
            "usb_scan": "ask", "rollback_max_mb": 4096, "rollback_max_file_mb": 50}
    status, out = live.post("/api/settings", body)
    assert status == 200, out
    saved = load_settings(settings.data_dir)
    for k, v in body.items():
        assert getattr(saved, k) == v and out["settings"][k] == v, k
    assert "03:00" in out["message"]
    for bad in ({"scheduled_scan": "hourly"}, {"usb_scan": "yes"}, {"scheduled_scan_hour": 24},
                {"scheduled_scan_day": -1}, {"rollback_max_mb": 10}, {"rollback_max_file_mb": 1.5},
                {"behavior_watch": "on"}, {"outdated_check": 1}, {"scheduled_scan_hour": True}):
        status, out = live.post("/api/settings", bad)
        assert status == 400 and out["error"], bad
    assert load_settings(settings.data_dir).scheduled_scan == "daily"


def test_switching_safety_copies_off_says_the_copies_are_kept(live):
    live.post("/api/settings", {"rollback_enabled": True})
    status, out = live.post("/api/settings", {"rollback_enabled": False})
    assert status == 200 and "kept" in out["message"]


# ---- the Phase 5 view -----------------------------------------------------------------------------
def test_phase5_view_shape(live):
    status, v = live.get("/api/phase5")
    assert status == 200
    assert set(v) == {"rollback", "schedule", "usb", "outdated", "behavior", "browser", "hashes"}
    assert v["rollback"]["usage"]["files"] == 0 and v["rollback"]["alarm"] == 0
    assert v["schedule"]["mode"] == "weekly" and v["schedule"]["message"]
    assert v["outdated"]["last"] is None and v["outdated"]["command"] == outdated.COMMAND
    assert v["browser"]["folder"] == ""              # copied only when serve() starts the timed parts


def test_a_recent_ransomware_alert_is_named(live, store):
    store.add_guard_event("ransomware", "warning", "Possible ransomware")
    assert live.get("/api/phase5")[1]["rollback"]["alarm"] > time.time() - 60


# ---- safety copies --------------------------------------------------------------------------------
@pytest.fixture
def copies(live, settings, store, tmp_path, monkeypatch):
    monkeypatch.setattr(R, "PROTECT", False)
    docs = tmp_path / "Documents"
    docs.mkdir()
    for s in (settings, live.app.settings):
        s.rollback_folders = [str(docs)]
    part = R.SafetyCopies(settings, store, hub=None, first_pass=False)
    R.copies_dir(settings).mkdir(parents=True, exist_ok=True)
    good = {"thesis.docx": docx_bytes("thesis"), "bill.pdf": PDF}
    for name, data in good.items():
        (docs / name).write_bytes(data)
        os.utime(docs / name, (1000, 1000))
        assert part.copy(str(docs / name)) == "copied"
    part._con.close()
    return docs, good


def test_damaged_files_are_listed_and_put_back_on_a_click(live, copies, settings):
    docs, good = copies
    status, out = live.get("/api/rollback/damaged")
    assert status == 200 and out == {"hours": 24, "total": 0, "files": []}
    (docs / "thesis.docx").write_bytes(os.urandom(300))
    live.app._damaged_cache = (0.0, 0.0, [])
    status, out = live.get("/api/rollback/damaged?hours=72")
    assert out["total"] == 1 and out["hours"] == 72
    (d,) = out["files"]
    assert d["path"] == str(docs / "thesis.docx") and "docx" in d["why"] and d["short"]
    status, done = live.post("/api/rollback/restore", {"ids": [d["copy_id"]]})
    assert status == 200 and done["ok"] and done["restored"] == 1 and "moved aside" in done["message"]
    assert (docs / "thesis.docx").read_bytes() == good["thesis.docx"]
    assert live.get("/api/rollback/damaged?hours=72")[1]["total"] == 0
    assert live.get("/api/phase5")[1]["rollback"]["replaced"]["files"] == 1


def test_restore_needs_ids_and_the_page_key(live, copies):
    for bad in ({}, {"ids": []}, {"ids": "all"}, {"ids": [0]}, {"ids": [True]}, {"ids": ["1"]}):
        assert live.post("/api/rollback/restore", bad)[0] == 400, bad
    status, out = live.post("/api/rollback/restore", {"ids": [987654]})
    assert status == 200 and not out["ok"] and out["restored"] == 0
    assert live.raw("POST", "/api/rollback/restore", {"ids": [1]}, token=False)[0] == 403


def test_forget_only_after_the_part_is_switched_off(live, copies, settings):
    live.app.settings.rollback_enabled = True
    live.app.settings.realtime_enabled = True
    status, out = live.post("/api/rollback/forget", {})
    assert status == 409 and "Switch" in out["error"]
    live.app.settings.rollback_enabled = False
    status, out = live.post("/api/rollback/forget", {})
    assert status == 200 and out["removed"] == 2
    assert R.usage(settings)["copies"] == 0
    docs, good = copies
    assert (docs / "bill.pdf").read_bytes() == good["bill.pdf"]        # your own files are untouched


# ---- outdated programs, quick scan, USB --------------------------------------------------------------
def test_outdated_check_runs_once_in_the_background(live, store, monkeypatch):
    calls = []

    def fake_check(settings, st, runner=None):
        calls.append(1)
        time.sleep(0.2)
        out = {"state": "ok", "message": "1 program has an update waiting.", "checked": time.time(),
               "programs": [{"name": "Example Browser", "id": "Example.Browser", "have": "1.0", "latest": "2.0",
                             "often_attacked": True, "kind": "web browser"}]}
        st.set_meta("outdated", json.dumps(out))
        return out

    monkeypatch.setattr(outdated, "check", fake_check)
    assert live.post("/api/outdated/check", {})[0] == 200
    status, again = live.post("/api/outdated/check", {})
    assert status == 200
    deadline = time.time() + 5
    while time.time() < deadline and live.get("/api/phase5")[1]["outdated"]["running"]:
        time.sleep(0.05)
    v = live.get("/api/phase5")[1]["outdated"]
    assert not v["running"] and v["last"]["programs"][0]["name"] == "Example Browser"
    assert len(calls) == 1


def test_quick_scan_starts_one_job_for_the_usual_places(live, monkeypatch, tmp_path):
    from tacoguard import schedule
    seen = []
    monkeypatch.setattr(schedule, "quick_targets", lambda s: [str(tmp_path)])
    monkeypatch.setattr(jobs, "start_scan", lambda s, st, targets: seen.append(targets) or st.create_job(targets))
    status, out = live.post("/api/scan/quick", {})
    assert status == 200 and out["job_id"] and seen == [[str(tmp_path)]]
    monkeypatch.setattr(schedule, "quick_targets", lambda s: [])
    assert live.post("/api/scan/quick", {})[0] == 400


def test_a_usb_scan_that_already_runs_needs_nothing_from_you(live, store):
    store.add_guard_event("usb", "info", "Scanning the USB drive E:", path="E:\\", data={"drive": "E:\\", "job_id": 7})
    p = live.get("/api/protection")[1]
    assert p["counts"]["attention"] == 0 and p["attention"] == []
    store.add_guard_event("usb", "info", "A USB drive was plugged in: E:", path="E:\\", data={"drive": "E:\\"})
    p = live.get("/api/protection")[1]
    assert p["counts"]["attention"] == 1 and p["attention"][0]["data"] == {"drive": "E:\\"}


def test_behaviour_alerts_show_up_and_can_only_be_dismissed(live, store):
    eid = store.add_guard_event("behavior", "warning", "Word started PowerShell", "why it matters",
                                path=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                                data={"rule": "office-child"})
    p = live.get("/api/protection")[1]
    assert p["counts"]["attention"] == 1 and p["attention"][0]["kind"] == "behavior"
    assert live.post("/api/protection/event", {"id": eid, "action": "quarantine"})[0] == 400   # never Windows' own tool
    assert live.post("/api/protection/event", {"id": eid, "action": "dismiss"})[0] == 200


# ---- the add-on's folder ---------------------------------------------------------------------------
def test_the_add_on_is_copied_to_a_folder_that_stays_put(live, settings):
    assert live.app.sync_browser_addon()
    folder = settings.root / "browser-extension"
    manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["manifest_version"] == 3
    assert (folder / "firefox" / "manifest.json").is_file() and (folder / "README.md").is_file()
    assert live.get("/api/phase5")[1]["browser"]["folder"] == str(folder)
    (folder / "background.js").write_text("changed", encoding="utf-8")
    assert live.app.sync_browser_addon()
    assert (folder / "background.js").read_text(encoding="utf-8") != "changed"
