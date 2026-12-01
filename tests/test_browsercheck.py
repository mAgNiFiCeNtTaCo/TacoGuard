"""The browser add-on's website check (tacoguard/webblock/browsercheck.py) and the add-on's files
(browser-extension/). Synthetic names only (.example / .test); lists are written into the temp
data folder with lists.install_list, the way a real refresh stores them."""
from __future__ import annotations

import json
import logging
import re
import threading
from pathlib import Path

import pytest

from tacoguard.webblock import browsercheck as B
from tacoguard.webblock import lists as L

EXT = Path(__file__).resolve().parents[1] / "tacoguard" / "browser-extension"
NOT_BLOCKED = {"blocked": False, "list": ""}


@pytest.fixture(autouse=True)
def _fresh():
    B.forget()
    yield
    B.forget()


def _install(settings, phishing=(), malware=()):
    if phishing:
        L.install_list(settings, "phishing", ("\n".join(phishing) + "\n").encode())
    if malware:
        L.install_list(settings, "urlhaus", ("\n".join(malware) + "\n").encode())


def _answer(settings, host):
    out = B.check(settings, host)
    assert set(out) == {"blocked", "list", "host"}
    return {"blocked": out["blocked"], "list": out["list"]}


# ---- names -----------------------------------------------------------------------------------------

@pytest.mark.parametrize("raw, want", [
    ("Login-Bank.Example", "login-bank.example"),
    ("login-bank.example.", "login-bank.example"),
    ("login-bank.example:8443", "login-bank.example"),
    ("  www.login-bank.example  ", "www.login-bank.example"),
    ("bücher.example", "xn--bcher-kva.example"),
    ("xn--bcher-kva.example", "xn--bcher-kva.example"),
])
def test_clean_host_normalises(raw, want):
    assert B.clean_host(raw) == want


@pytest.mark.parametrize("raw", [
    "", " ", ".", None, 5, b"bad.example", "localhost", "example", "192.0.2.7", "192.0.2.7:8080",
    "[2001:db8::1]", "[2001:db8::1]:443", "2001:db8::1", "bad.example..", "bad..example",
    "bad.example:port", "bad.example:", "bad.example:123456", "user@bad.example", "bad.example/path",
    "http://bad.example", "bad example.test", "bad.example?x=1", "*.bad.example", "bad.exa\nmple",
    "bad\x00.example", "-bad.example", "bad_.example%41", "a" * 250 + ".example", "x" * 5000,
    ("a" * 60 + ".") * 5 + "example",
])
def test_clean_host_refuses(raw, settings):
    _install(settings, phishing=["bad.example", "example.test"])
    assert B.clean_host(raw) == ""
    assert B.check(settings, raw) == {"blocked": False, "list": "", "host": ""}


# ---- check -----------------------------------------------------------------------------------------

def test_check_finds_listed_sites_and_their_subdomains(settings):
    _install(settings, phishing=["login-bank.example", "xn--bcher-kva.example", "both-lists.example"],
             malware=["free-download.test", "both-lists.example"])
    assert B.check(settings, "login-bank.example") == {"blocked": True, "list": "phishing",
                                                       "host": "login-bank.example"}
    assert B.check(settings, "WWW.Secure.Login-Bank.Example.:443") == {
        "blocked": True, "list": "phishing", "host": "www.secure.login-bank.example"}
    assert _answer(settings, "free-download.test") == {"blocked": True, "list": "malware"}
    assert _answer(settings, "cdn.free-download.test") == {"blocked": True, "list": "malware"}
    assert _answer(settings, "both-lists.example") == {"blocked": True, "list": "malware"}   # malware wins
    assert _answer(settings, "bücher.example") == {"blocked": True, "list": "phishing"}
    assert _answer(settings, "bank.example") == NOT_BLOCKED          # a parent of nothing listed
    assert _answer(settings, "notlogin-bank.example") == NOT_BLOCKED
    assert _answer(settings, "example") == NOT_BLOCKED               # never the bare ending
    assert B.check(settings, "fine.example")["host"] == "fine.example"


def test_check_with_no_lists_yet(settings):
    assert B.check(settings, "login-bank.example") == {"blocked": False, "list": "",
                                                       "host": "login-bank.example"}
    assert B.loaded_info() == {"names": 0, "bytes": 0}


def test_never_block_list_is_honoured(settings):
    _install(settings, phishing=["login-bank.example", "other-bad.example"])
    settings.webblock_allow = ["Login-Bank.Example", "not a name", 7]
    assert _answer(settings, "login-bank.example") == NOT_BLOCKED
    assert _answer(settings, "www.login-bank.example") == NOT_BLOCKED     # and what is under it
    assert _answer(settings, "other-bad.example")["blocked"]
    settings.webblock_allow = []                                           # taken off again: at once
    assert _answer(settings, "login-bank.example")["blocked"]
    settings.webblock_allow = ["www.login-bank.example"]                   # only the subdomain
    assert _answer(settings, "www.login-bank.example") == NOT_BLOCKED
    assert _answer(settings, "login-bank.example")["blocked"]


def test_switches(settings, monkeypatch):
    monkeypatch.setattr(B, "RECHECK_S", 0)
    _install(settings, phishing=["login-bank.example"], malware=["free-download.test"])
    assert _answer(settings, "login-bank.example")["blocked"]
    settings.webblock_phishing_list = False
    assert _answer(settings, "login-bank.example") == NOT_BLOCKED
    assert _answer(settings, "free-download.test")["blocked"]
    settings.webblock_phishing_list = True
    assert _answer(settings, "login-bank.example")["blocked"]
    settings.webblock_enabled = False                                      # website blocking off
    assert _answer(settings, "login-bank.example") == NOT_BLOCKED
    assert _answer(settings, "free-download.test") == NOT_BLOCKED


def test_protected_names_are_never_blocked(settings):
    _install(settings, phishing=["login-bank.example"])
    # a hand-made list that names a protected site (a real refresh drops such names)
    folder = L.current_dir(settings, "phishing")
    import hashlib
    hashes = L._sorted_hashes(["login-bank.example", "github.com"])
    (folder / "domains.bin").write_bytes(hashes.tobytes())
    meta = json.loads((folder / "meta.json").read_text(encoding="utf-8"))
    meta["bin_sha256"] = hashlib.sha256(hashes.tobytes()).hexdigest()
    (folder / "meta.json").write_text(json.dumps(meta), encoding="utf-8")
    assert _answer(settings, "login-bank.example")["blocked"]
    assert _answer(settings, "github.com") == NOT_BLOCKED
    assert _answer(settings, "gist.github.com") == NOT_BLOCKED


def test_lists_are_cached_and_reloaded_only_when_they_change(settings, monkeypatch):
    _install(settings, phishing=["login-bank.example"])
    loads, stamps = [], []
    real_load, real_stamp = L.load, L.stamp
    monkeypatch.setattr(L, "load", lambda s: loads.append(1) or real_load(s))
    monkeypatch.setattr(L, "stamp", lambda s: stamps.append(1) or real_stamp(s))
    for _ in range(50):
        assert _answer(settings, "login-bank.example")["blocked"]
    assert len(loads) == 1 and len(stamps) == 1            # within RECHECK_S: not even a stat call
    assert B.loaded_info() == {"names": 1, "bytes": 8}

    monkeypatch.setattr(B, "RECHECK_S", 0)                 # every check may look at the files now
    for _ in range(5):
        assert _answer(settings, "new-bad.example") == NOT_BLOCKED
    assert len(loads) == 1 and len(stamps) == 6            # looked, nothing changed, no reload

    _install(settings, phishing=["login-bank.example", "new-bad.example"])
    assert _answer(settings, "new-bad.example")["blocked"]
    assert len(loads) == 2
    assert B.loaded_info()["names"] == 2


def test_a_swap_is_not_seen_before_the_recheck_time(settings, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(B.time, "monotonic", lambda: clock[0])
    _install(settings, phishing=["login-bank.example"])
    assert _answer(settings, "new-bad.example") == NOT_BLOCKED
    _install(settings, phishing=["login-bank.example", "new-bad.example"])
    clock[0] += B.RECHECK_S - 0.5
    assert _answer(settings, "new-bad.example") == NOT_BLOCKED
    clock[0] += 1
    assert _answer(settings, "new-bad.example")["blocked"]


def test_another_data_folder_gets_its_own_lists(settings, tmp_path):
    from tacoguard.config import Settings
    other = Settings(data_dir=str(tmp_path / "other"))
    other.ensure_dirs()
    _install(settings, phishing=["login-bank.example"])
    _install(other, phishing=["elsewhere-bad.example"])
    assert _answer(settings, "login-bank.example")["blocked"]
    assert _answer(other, "login-bank.example") == NOT_BLOCKED
    assert _answer(other, "elsewhere-bad.example")["blocked"]
    assert _answer(settings, "elsewhere-bad.example") == NOT_BLOCKED


def test_many_threads_at_once(settings, monkeypatch):
    monkeypatch.setattr(B, "RECHECK_S", 0)
    _install(settings, phishing=[f"bad{i}.example" for i in range(200)])
    wrong, errors = [], []

    def work(n):
        try:
            for i in range(200):
                if not B.check(settings, f"www.bad{(i + n) % 200}.example")["blocked"]:
                    wrong.append(i)
                if B.check(settings, f"good{i}.example")["blocked"]:
                    wrong.append(i)
        except Exception as e:                              # pragma: no cover
            errors.append(e)

    threads = [threading.Thread(target=work, args=(n,)) for n in range(8)]
    for t in threads:
        t.start()
    _install(settings, phishing=[f"bad{i}.example" for i in range(300)])   # a swap in the middle
    for t in threads:
        t.join(30)
    assert not errors and not wrong


def test_hosts_asked_about_are_never_logged_or_stored(settings, caplog, monkeypatch):
    _install(settings, phishing=["login-bank.example"])
    before = {p: p.stat().st_mtime_ns for p in Path(settings.data_dir).rglob("*") if p.is_file()}
    secret = "private-visit-7f3a"
    with caplog.at_level(logging.DEBUG):
        B.check(settings, f"{secret}.example")
        B.check(settings, f"{secret}.login-bank.example")
        B.check(settings, f"{secret} not a name")
        monkeypatch.setattr(L.DomainSet, "match", lambda self, name: 1 / 0)   # an unexpected error
        assert B.check(settings, f"{secret}.example") == {"blocked": False, "list": "", "host": ""}
    assert secret not in caplog.text
    assert "ZeroDivisionError" in caplog.text               # the kind of error, nothing more
    after = {p: p.stat().st_mtime_ns for p in Path(settings.data_dir).rglob("*") if p.is_file()}
    assert after == before                                  # nothing written, nothing new
    for p in after:
        assert secret.encode() not in p.read_bytes()
    kept = [getattr(B._loaded, k) for k in B._loaded.__slots__ if k != "domains"]
    assert secret not in repr(kept)                         # and not remembered in memory either


def test_check_never_raises(settings, monkeypatch):
    _install(settings, phishing=["login-bank.example"])

    def boom(s):
        raise OSError("disk went away")
    monkeypatch.setattr(L, "load", boom)
    assert B.check(settings, "login-bank.example") == {"blocked": False, "list": "", "host": ""}
    assert B.check(object(), "login-bank.example")["blocked"] is False


# ---- who may ask -----------------------------------------------------------------------------------

CHROME = "chrome-extension://" + "abcdefghijklmnop" * 2
FIREFOX = "moz-extension://0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d"


@pytest.mark.parametrize("origin", [CHROME, FIREFOX, "chrome-extension://" + "a" * 32])
def test_origin_allowed(origin):
    assert B.origin_allowed(origin)


@pytest.mark.parametrize("origin", [
    None, "", "null", 5, b"chrome-extension://" + b"a" * 32,
    "https://shop.example", "http://127.0.0.1:8799", "http://localhost:8799",
    CHROME + "/", CHROME + "/blocked.html", CHROME + ":80", CHROME + "\n", " " + CHROME, CHROME + " ",
    CHROME.upper(), "Chrome-Extension://" + "a" * 32,
    "chrome-extension://" + "a" * 31, "chrome-extension://" + "a" * 33,
    "chrome-extension://" + "a" * 31 + "q", "chrome-extension://" + "a" * 31 + "1",
    "chrome-extension://" + "a" * 32 + ".shop.example",
    "https://chrome-extension://" + "a" * 32,
    "chrome://" + "a" * 32, "extension://" + "a" * 32, "safari-web-extension://" + "a" * 32,
    FIREFOX + "/", FIREFOX + "\n", FIREFOX.upper(), FIREFOX[:-1], FIREFOX + "0",
    "moz-extension://0a1b2c3d4e5f4a6b8c7d9e0f1a2b3c4d",
    "moz-extension://0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4g",
    "moz-extension://" + "a" * 32,
    "chrome-extension://0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d",
])
def test_origin_refused(origin):
    assert not B.origin_allowed(origin)


def test_request_allowed():
    assert B.request_allowed(CHROME, "1")
    assert B.request_allowed(FIREFOX, "1", "none")
    assert B.request_allowed(None, "1")                     # Chrome leaves Origin out for its add-ons
    assert B.request_allowed(None, "1", "none")
    assert not B.request_allowed(CHROME, None)              # no marker header
    assert not B.request_allowed(CHROME, "")
    assert not B.request_allowed(CHROME, "true")
    assert not B.request_allowed(None, "1 ")
    assert not B.request_allowed("https://shop.example", "1")
    assert not B.request_allowed("null", "1")
    assert not B.request_allowed("", "1")
    assert not B.request_allowed("http://127.0.0.1:8799", "1")
    assert not B.request_allowed(None, "1", "cross-site")   # a web page on another site
    assert not B.request_allowed(CHROME, "1", "Same-Site")
    assert B.MARKER_HEADER == "X-TacoGuard-Ext"


# ---- the add-on's files ----------------------------------------------------------------------------

SHARED = ("background.js", "blocked.html", "blocked.js", "options.html", "options.js", "pages.css",
          "icon.png")
CSP = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
       "connect-src http://127.0.0.1:*; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


def _manifest(path):
    return json.loads(path.read_text(encoding="utf-8"))


def test_manifest_permissions_are_exactly_these():
    m = _manifest(EXT / "manifest.json")
    assert m["manifest_version"] == 3
    assert m["permissions"] == ["webNavigation", "storage"]
    assert m["host_permissions"] == ["http://127.0.0.1/*"]
    assert m["background"] == {"service_worker": "background.js"}
    assert m["content_security_policy"] == {"extension_pages": CSP}
    assert m["options_ui"]["page"] == "options.html"
    # nothing that would widen what the add-on can do or reach
    for key in ("optional_permissions", "optional_host_permissions", "content_scripts",
                "web_accessible_resources", "externally_connectable", "declarative_net_request",
                "sandbox", "update_url", "key", "oauth2", "chrome_url_overrides", "action",
                "devtools_page", "commands", "homepage_url"):
        assert key not in m, key
    assert set(m) == {"manifest_version", "name", "version", "description", "minimum_chrome_version",
                      "icons", "background", "permissions", "host_permissions", "options_ui",
                      "content_security_policy"}
    for name in set(m["icons"].values()) | {m["background"]["service_worker"], m["options_ui"]["page"]}:
        assert (EXT / name).is_file(), name


def test_firefox_manifest_asks_for_the_same_and_shares_the_files():
    chrome, fox = _manifest(EXT / "manifest.json"), _manifest(EXT / "firefox" / "manifest.json")
    assert fox["manifest_version"] == 3
    assert fox["background"] == {"service_worker": "background.js", "scripts": ["background.js"]}   # both: a Chromium browser given this copy by mistake still works
    assert fox["browser_specific_settings"]["gecko"]["id"]
    assert fox["browser_specific_settings"]["gecko"]["data_collection_permissions"] == {"required": ["none"]}
    for key in ("name", "version", "description", "icons", "permissions", "host_permissions",
                "options_ui", "content_security_policy"):
        assert fox[key] == chrome[key], key
    assert set(fox) == (set(chrome) - {"minimum_chrome_version"}) | {"browser_specific_settings"}
    for name in SHARED:
        assert (EXT / "firefox" / name).read_bytes() == (EXT / name).read_bytes(), name
    assert sorted(p.name for p in (EXT / "firefox").iterdir()) == sorted(SHARED + ("manifest.json",))
    assert sorted(p.name for p in EXT.iterdir()) == sorted(SHARED + ("manifest.json", "README.md", "firefox"))


_URL = re.compile(r"(?i)\b(?:https?|wss?|ftp)://([^\s\"'`<>)\]]*)")


def _text_files():
    for p in sorted(EXT.rglob("*")):
        if p.is_file() and p.suffix.lower() != ".png":
            yield p, p.read_text(encoding="utf-8")


def test_no_file_reaches_anything_but_this_pc():
    seen = 0
    for path, text in _text_files():
        for m in _URL.finditer(text):
            seen += 1
            rest = m.group(1)
            ok = (rest.startswith("127.0.0.1") and (len(rest) == 9 or rest[9] in ":/")) or rest in ("", "...")
            assert ok, f"{path.name}: {m.group(0)}"
        assert not re.search(r"(?i)(?:src|href)\s*=\s*[\"']?\s*//", text), path.name    # //host/x.js
        if path.suffix in (".js", ".html"):
            for bad in ("eval(", "new Function", "importScripts", "XMLHttpRequest", "WebSocket",
                        "sendBeacon", "EventSource", "innerHTML", "document.write", "localStorage",
                        "indexedDB", "document.cookie", "import("):
                assert bad not in text, f"{path.name}: {bad}"
    assert seen >= 3                                        # the check really looked at something


def test_fetch_goes_only_to_the_check_address():
    for name in ("background.js", "options.js"):
        text = (EXT / name).read_text(encoding="utf-8")
        calls = re.findall(r"\bfetch\(", text)
        assert len(calls) == 1, name
        assert "http://127.0.0.1:${" in text and "/ext/check?host=" in text
        assert '"X-TacoGuard-Ext": "1"' in text
        assert 'credentials: "omit"' in text and 'redirect: "error"' in text
    assert "fetch(" not in (EXT / "blocked.js").read_text(encoding="utf-8")
    bg = (EXT / "background.js").read_text(encoding="utf-8")
    assert "TIMEOUT_MS = 2000" in bg and "DEFAULT_PORT = 8799" in bg
    assert "storage.session" in bg and "storage.sync" not in bg
    # only the port is ever written to lasting storage
    for name in ("background.js", "options.js", "blocked.js"):
        text = (EXT / name).read_text(encoding="utf-8")
        assert re.findall(r"storage\.local\.set\(([^)]*)\)", text) in ([], ["{ port }"]), name


def test_pages_have_no_inline_script_or_style():
    for name in ("blocked.html", "options.html"):
        html = (EXT / name).read_text(encoding="utf-8")
        scripts = re.findall(r"<script\b([^>]*)>(.*?)</script>", html, flags=re.S | re.I)
        assert scripts and all('src="' in attrs and not body.strip() for attrs, body in scripts), name
        assert "<style" not in html.lower() and " style=" not in html.lower()
        assert not re.search(r"\son[a-z]+\s*=", html, flags=re.I), name      # onclick= and friends
        for ref in re.findall(r'(?:src|href)="([^"]+)"', html):
            assert (EXT / ref).is_file(), f"{name}: {ref}"
