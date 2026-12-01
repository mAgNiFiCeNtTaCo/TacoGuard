"""The browser add-on's question "is this website on a list?" (contract: tacoguard/phase5.py,
"Browser add-on").

    check(settings, host) -> {"blocked": bool, "list": "phishing" | "malware" | "", "host": str}
    origin_allowed(origin) -> bool          is this Origin header an add-on's own origin?
    request_allowed(origin, marker, sec_fetch_site=None) -> bool     the whole test for /ext/check

check() looks the name (and each parent: a.b.bad.example -> b.bad.example -> bad.example) up in
the FULL lists that lists.load() gives, leaves out your "never block these sites" names
(settings.webblock_allow) and TacoGuard's protected names, and answers "not blocked" for anything
that is not a plain website name (an IP address, an empty or over-long text, odd characters).

The lists are kept in memory as lists.DomainSet (8 bytes per name: about 3 MB for 400,000 names)
and read again only when a list was swapped: lists.stamp() (a few stat calls) is looked at no more
often than every RECHECK_S seconds. Safe to call from many threads.

Privacy: the names asked about are never written to a log, the database or any file, and are not
remembered here (no per-host cache). An unexpected error gives "not blocked" and logs only the
kind of error, never the name.
"""
from __future__ import annotations

import logging
import re
import threading
import time

from . import lists

log = logging.getLogger("tacoguard.webblock")

RECHECK_S = 3.0                  # the list files are looked at (stat) at most this often
MAX_HOST = 253
MARKER_HEADER = "X-TacoGuard-Ext"
MARKER_VALUE = "1"

# Chrome / Edge / Brave: 32 letters a-p. Firefox: a UUID, new for every installed copy.
_CHROME_ORIGIN = re.compile(r"chrome-extension://[a-p]{32}")
_FIREFOX_ORIGIN = re.compile(r"moz-extension://[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_PORT = re.compile(r":[0-9]{1,5}\Z")


def origin_allowed(origin: str | None) -> bool:
    """True only for an add-on's own origin, written exactly as browsers send it:
    chrome-extension://<32 letters a-p> or moz-extension://<uuid>. Nothing after it (no path, no
    port), no other scheme, never "null"."""
    if not isinstance(origin, str):
        return False
    return bool(_CHROME_ORIGIN.fullmatch(origin) or _FIREFOX_ORIGIN.fullmatch(origin))


def request_allowed(origin: str | None, marker: str | None, sec_fetch_site: str | None = None) -> bool:
    """The test the page server should use for GET /ext/check.

    The marker header (X-TacoGuard-Ext: 1) must be there: a web page cannot add it to a request
    for another site without the browser first asking the server's permission (a "preflight"),
    which TacoGuard never gives. An Origin header, when the browser sent one, must be an add-on's
    own. Chrome leaves the Origin header out when an add-on asks a site it has permission for, so
    a missing Origin is accepted; every web page's origin ("https://...", "null") is refused.
    Sec-Fetch-Site, when sent, must not say the request came from another website."""
    if marker != MARKER_VALUE:
        return False
    if origin is not None and not origin_allowed(origin):
        return False
    if sec_fetch_site is not None and sec_fetch_site.strip().lower() in ("cross-site", "same-site"):
        return False
    return True


def clean_host(host) -> str:
    """The website name in the form the lists use (lower-case, xn-- form, no port, no final
    dot), or "" when it is not a plain website name."""
    if not isinstance(host, str) or not host or len(host) > MAX_HOST + 8:   # + ":65535" and a dot
        return ""
    name = host.strip().lower()
    if not name or name.startswith("[") or name.count(":") > 1:             # IPv6
        return ""
    name = _PORT.sub("", name)
    if ":" in name:
        return ""
    if name.endswith("."):
        name = name[:-1]
    if not name or name.endswith(".") or len(name) > MAX_HOST or lists.is_ip(name):
        return ""
    return lists.normalize(name) or ""


class _Loaded:
    __slots__ = ("key", "domains", "stamp", "checked", "allow_src", "allow")

    def __init__(self):
        self.key = None            # the list folder these were read from
        self.domains = None        # lists.DomainSet
        self.stamp = None
        self.checked = 0.0         # time.monotonic() of the last look at the files
        self.allow_src = None
        self.allow = frozenset()


_lock = threading.Lock()
_loaded = _Loaded()


def _domains(settings):
    """(DomainSet, your never-block names), reloading when the files or the switches changed.
    Called with _lock held."""
    st = _loaded
    key = str(settings.webblock_dir)
    now = time.monotonic()
    if st.domains is None or st.key != key or now - st.checked >= RECHECK_S:
        stamp = lists.stamp(settings)
        if st.domains is None or st.key != key or stamp != st.stamp:
            st.domains = lists.load(settings)
            st.key, st.stamp = key, stamp
        st.checked = now
    src = tuple(x for x in (getattr(settings, "webblock_allow", None) or []) if isinstance(x, str))
    if src != st.allow_src:
        st.allow = frozenset(n for n in map(lists.normalize, src) if n)
        st.allow_src = src
    return st.domains, st.allow


def check(settings, host: str) -> dict:
    """Is this website on TacoGuard's phishing or malware-site list? Never raises."""
    out = {"blocked": False, "list": "", "host": ""}
    try:
        name = clean_host(host)
        if not name:
            return out
        out["host"] = name
        if not getattr(settings, "webblock_enabled", True):
            return out
        with _lock:
            domains, allow = _domains(settings)
        if not len(domains):
            return out
        if allow and any(p in allow for p in lists.parents(name)):
            return out
        hit = domains.match(name)
        if hit is not None:
            out["blocked"] = True
            out["list"] = lists.KIND.get(hit[0], "")
        return out
    except Exception as e:                       # the name is never logged
        log.warning("The browser add-on's website check failed (%s).", type(e).__name__)
        return {"blocked": False, "list": "", "host": ""}


def loaded_info() -> dict:
    """For a status line or a test: how many names are in memory and how many bytes they take.
    Says nothing about what was asked."""
    with _lock:
        d = _loaded.domains
        return {"names": len(d) if d is not None else 0, "bytes": d.nbytes if d is not None else 0}


def forget() -> None:
    """Drop the lists from memory (they are read again at the next check)."""
    global _loaded
    with _lock:
        _loaded = _Loaded()
