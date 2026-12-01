"""TacoGuard's own app window: the page in a window of its own instead of a browser tab.

    open_window(settings, port, page_pid=None, log=None) -> str
        What "Open TacoGuard" does (tray, Start menu, `serve`): "focused" (a window for this port is
        already open: brought to the front), "started" (a window process was started) or "browser"
        (settings.app_window is off, or this PC can't show the window: the default browser opens
        the page, as before 0.6.0).
    close_window(port) -> bool      asks the window for this port to close (the page is stopping)
    find_window(port) -> int        its handle, 0 when none (a window of that class whose process
                                    is this account's `-m tacoguard ... window --port N`)
    available() -> (bool, reason)   WebView2's loader file and runtime are there
    is_own_url(url, port) / is_external(url)   the navigation rules (pure; tests)
    write_page_record / verified_page_pid      which process is TacoGuard's page (<data>\\window\\page.json)

    python -m tacoguard window --port N [--page-pid P]   the window process (run())

How: one ordinary Windows window (ctypes, like the tray icon) that hosts Microsoft Edge WebView2,
the browser engine Windows 11 already has, through its documented COM interfaces (the method
order comes from WebView2.h of the WebView2 SDK 1.0.4370.26). The SDK's small loader,
tacoguard/data/webview2/WebView2Loader.dll (Microsoft-signed, BSD licence beside it), finds the
installed runtime. No other part of TacoGuard runs in this process: it is only a viewer for the
page at http://127.0.0.1:<port>/, which keeps all the rules it has (token, same-account check).

Rules the window keeps:
- It shows only the page process this data folder recorded (page.json: pid, port, start time,
  written by serve in the folder only this account and administrators can change). Whatever else
  answers on the port is never shown as TacoGuard.
- Only TacoGuard's own page opens inside it. A link to any other http(s) address opens in the
  default browser, and the Windows Security link (SYSTEM_LINKS) opens Windows Security; any other
  kind of address (file:, ms-settings:, data: other than its own waiting page, ...) is refused.
- One window per port (a named mutex + the window class name carries the port). Opening again
  brings the open window to the front; a window or lock of that name that another program holds
  is ignored.
- It closes by itself when the page stops: the page process asks it to (close_window), and it
  waits on the recorded page process as a fallback.
- Closing the window only closes the window: protection keeps running in the tray.
- Size, position and maximised state are remembered in <data>\\window\\placement.json; WebView2's
  own files (cache, cookies of this one page) live in <data>\\window\\WebView2.
- The title bar follows Windows' light / dark choice, and the page can switch it
  (window.chrome.webview.postMessage(JSON.stringify({theme: "dark" | "light"}))).
- Browser keys (F5, Ctrl+P, Ctrl+F, ...), developer tools and the browser's right-click menu
  are off; right-click still works in text boxes and on selected text.

Cost: the window process is a small Python process (~20 MB); WebView2 adds its own helper
processes while the window is open (about 110 MB together, drawing without the graphics card:
BROWSER_ARGS), all gone when it closes.
"""
from __future__ import annotations

import ctypes
import json
import logging
import logging.handlers
import os
import subprocess
import sys
import threading
import time
import traceback
import webbrowser
from ctypes import wintypes
from pathlib import Path
from urllib.parse import urlsplit

APP_TITLE = "TacoGuard"
CLASS_PREFIX = "TacoGuardWindow"
LOADER = Path(__file__).resolve().parent / "data" / "webview2" / "WebView2Loader.dll"
ICON_PNG = Path(__file__).resolve().parent / "web" / "static" / "icon.png"
DEFAULT_SIZE = (1200, 820)          # at 100% scaling; scaled by the monitor's DPI
MIN_SIZE = (760, 520)
LIGHT_BG = (0xF4, 0xF6, 0xF9)       # the page's --bg (style.css), so opening never flashes white
DARK_BG = (0x0E, 0x11, 0x15)
WATCH_MS = 2000                     # how often the window looks whether the page is still there
ARGS_ENV = "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS"
# Drawing without the graphics card: one window measured 218-233 MB private with it (the GPU
# process alone 108 MB) and 132-135 MB without, for the same processor time (2026-12-01).
BROWSER_ARGS = ("--disable-gpu",)
CREATE_NO_WINDOW = 0x08000000
CREATE_NEW_PROCESS_GROUP = 0x00000200

# the contextmenu rule and the "in the app" marker, run before the page's own scripts
APP_SCRIPT = r"""
(function () {
  try { document.documentElement.classList.add("in-app"); } catch (e) {}
  window.TACOGUARD_APP = true;
  document.addEventListener("contextmenu", function (e) {
    var t = e.target;
    var editable = t && t.closest && t.closest("input, textarea, [contenteditable=''], [contenteditable='true']");
    var sel = window.getSelection ? String(window.getSelection()) : "";
    if (!editable && !sel) e.preventDefault();
  }, true);
})();
"""

WAITING_PAGE = """<!doctype html><html><head><meta charset="utf-8"><title>TacoGuard</title>
<style>
:root{color-scheme:light dark}
body{margin:0;height:100vh;display:flex;align-items:center;justify-content:center;
font-family:"Segoe UI",system-ui,sans-serif;background:#f6f7f9;color:#1c2026}
@media (prefers-color-scheme:dark){body{background:#15181c;color:#e6e8eb}}
div{max-width:28em;text-align:center;line-height:1.5}
</style></head><body><div><h2>TacoGuard is starting</h2>
<p>The window connects as soon as TacoGuard is ready.</p></div>
<script>setTimeout(function(){location.href=%s},2000)</script></body></html>"""


def window_class(port: int) -> str:
    return f"{CLASS_PREFIX}{int(port)}"


def page_url(port: int) -> str:
    return f"http://127.0.0.1:{int(port)}/"


# ---------------------------------------------------------------------------------------------
# navigation rules (pure; tests)
# ---------------------------------------------------------------------------------------------
def is_own_url(url: str, port: int) -> bool:
    """True for TacoGuard's own page on this port (and about:blank). The window's own waiting
    page (a data: address) is allowed separately, only right after the window asked for it."""
    if not url:
        return False
    if url == "about:blank":
        return True
    try:
        parts = urlsplit(url)
        return (parts.scheme == "http" and parts.hostname == "127.0.0.1" and parts.port == int(port)
                and not parts.username and not parts.password)
    except ValueError:
        return False


def is_external(url: str) -> bool:
    """An address the default browser may open: http / https with a host, nothing else."""
    return bool(external_address(url))


def external_address(url: str) -> str:
    """The address to hand to the default browser, rebuilt from its parts, or "" when it is not
    plain http / https with a host, or holds control characters or spaces."""
    if not url or any(ord(ch) < 33 or ord(ch) == 127 for ch in url):
        return ""
    try:
        parts = urlsplit(url)
    except ValueError:
        return ""
    if parts.scheme not in ("http", "https") or not parts.hostname:
        return ""
    return parts.geturl()


# Windows' own settings pages a TacoGuard page links to: opened as they are, nothing else of that kind.
SYSTEM_LINKS = frozenset({"windowsdefender://ransomwareprotection"})


def browser_arguments(existing: str) -> str:
    """WebView2's extra browser arguments: any already set for this user, plus TacoGuard's own.
    Remote debugging from an inherited setting is dropped (it would let a local program drive the page)."""
    args = [a for a in (existing or "").split() if not a.lower().startswith("--remote-debugging")]
    for a in BROWSER_ARGS:
        if a not in args:
            args.append(a)
    return " ".join(args)


def clamp_placement(saved: dict | None, screens: list[tuple[int, int, int, int]],
                    default: tuple[int, int]) -> tuple[int, int, int, int, bool]:
    """(x, y, w, h, maximised) from a saved placement when it still sits on a screen (its top-left
    corner area visible on one of `screens`, each (left, top, right, bottom)); otherwise the
    default size centred on the first screen. Pure; tests."""
    dw, dh = default
    if screens:
        l, t, r, b = screens[0]
    else:
        l, t, r, b = 0, 0, dw, dh
    centred = (l + max(0, (r - l - dw) // 2), t + max(0, (b - t - dh) // 2), min(dw, r - l), min(dh, b - t))
    try:
        x, y, w, h = (int(saved[k]) for k in ("x", "y", "w", "h"))
        maxed = bool(saved.get("max"))
    except (TypeError, KeyError, ValueError):
        return (*centred, False)
    if w < 200 or h < 150:
        return (*centred, maxed)
    for sl, st, sr, sb in screens:
        if sl <= x + 40 < sr and st <= y + 10 < sb:
            return (x, y, w, h, maxed)
    return (*centred, maxed)


# ---------------------------------------------------------------------------------------------
# Windows calls
# ---------------------------------------------------------------------------------------------
HRESULT = ctypes.c_long
LRESULT = ctypes.c_ssize_t
WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

WM_DESTROY, WM_SIZE, WM_SETFOCUS, WM_CLOSE = 0x0002, 0x0005, 0x0007, 0x0010
WM_GETMINMAXINFO, WM_MOVE, WM_TIMER, WM_DPICHANGED, WM_SETICON = 0x0024, 0x0003, 0x0113, 0x02E0, 0x0080
WM_SETTINGCHANGE, WM_APP = 0x001A, 0x8000
WS_OVERLAPPEDWINDOW = 0x00CF0000
SW_SHOWNORMAL, SW_SHOWMAXIMIZED, SW_RESTORE, SW_SHOW = 1, 3, 9, 5
CW_USEDEFAULT = -0x80000000
SWP_NOZORDER, SWP_NOACTIVATE = 0x0004, 0x0010
MONITOR_DEFAULTTONEAREST = 2
DWMWA_USE_IMMERSIVE_DARK_MODE = 20
ERROR_ALREADY_EXISTS = 183
SYNCHRONIZE = 0x00100000
WAIT_OBJECT_0 = 0
COINIT_APARTMENTTHREADED = 0x2
TIMER_WATCH = 1


class WNDCLASSEXW(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.UINT), ("style", wintypes.UINT), ("lpfnWndProc", WNDPROC),
                ("cbClsExtra", ctypes.c_int), ("cbWndExtra", ctypes.c_int), ("hInstance", wintypes.HINSTANCE),
                ("hIcon", wintypes.HICON), ("hCursor", wintypes.HANDLE), ("hbrBackground", wintypes.HBRUSH),
                ("lpszMenuName", wintypes.LPCWSTR), ("lpszClassName", wintypes.LPCWSTR), ("hIconSm", wintypes.HICON)]


class MINMAXINFO(ctypes.Structure):
    _fields_ = [("ptReserved", wintypes.POINT), ("ptMaxSize", wintypes.POINT), ("ptMaxPosition", wintypes.POINT),
                ("ptMinTrackSize", wintypes.POINT), ("ptMaxTrackSize", wintypes.POINT)]


class WINDOWPLACEMENT(ctypes.Structure):
    _fields_ = [("length", wintypes.UINT), ("flags", wintypes.UINT), ("showCmd", wintypes.UINT),
                ("ptMinPosition", wintypes.POINT), ("ptMaxPosition", wintypes.POINT),
                ("rcNormalPosition", wintypes.RECT)]


class MONITORINFO(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.DWORD), ("rcMonitor", wintypes.RECT), ("rcWork", wintypes.RECT),
                ("dwFlags", wintypes.DWORD)]


class GUID(ctypes.Structure):
    _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD),
                ("Data4", ctypes.c_ubyte * 8)]

    @classmethod
    def parse(cls, text: str) -> "GUID":
        import uuid
        u = uuid.UUID(text)
        g = cls()
        g.Data1, g.Data2, g.Data3 = u.fields[0], u.fields[1], u.fields[2]
        g.Data4[:] = list(u.bytes[8:])
        return g

    def key(self) -> bytes:
        return bytes(self)


class COLOR(ctypes.Structure):          # COREWEBVIEW2_COLOR
    _fields_ = [("A", ctypes.c_ubyte), ("R", ctypes.c_ubyte), ("G", ctypes.c_ubyte), ("B", ctypes.c_ubyte)]


class EventToken(ctypes.Structure):     # EventRegistrationToken
    _fields_ = [("value", ctypes.c_int64)]


def _sig(fn, restype, *argtypes):
    fn.restype = restype
    fn.argtypes = argtypes
    return fn


_user32 = _kernel32 = None


def _u32():
    """user32 / kernel32 with the signatures this module uses (loaded on first use)."""
    global _user32, _kernel32
    if _user32 is None:
        u = ctypes.WinDLL("user32", use_last_error=True)
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        _sig(u.FindWindowW, wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR)
        _sig(u.FindWindowExW, wintypes.HWND, wintypes.HWND, wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR)
        _sig(u.PostMessageW, wintypes.BOOL, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
        _sig(u.ShowWindow, wintypes.BOOL, wintypes.HWND, ctypes.c_int)
        _sig(u.IsIconic, wintypes.BOOL, wintypes.HWND)
        _sig(u.SetForegroundWindow, wintypes.BOOL, wintypes.HWND)
        _sig(u.AllowSetForegroundWindow, wintypes.BOOL, wintypes.DWORD)
        _sig(u.GetWindowThreadProcessId, wintypes.DWORD, wintypes.HWND, ctypes.POINTER(wintypes.DWORD))
        _user32, _kernel32 = u, k
    return _user32, _kernel32


def is_window_command(cmdline: list[str], port: int) -> bool:
    """True when a command line is TacoGuard's window for this port: python(w) -m tacoguard ...
    window --port N. Another program may borrow the window's class name; it can't be this."""
    if len(cmdline) < 5 or Path(cmdline[0]).name.lower() not in ("python.exe", "pythonw.exe"):
        return False
    if cmdline[1:3] != ["-m", "tacoguard"] or "window" not in cmdline:
        return False
    i = cmdline.index("window")
    rest = cmdline[i + 1:]
    return "--port" in rest and rest.index("--port") + 1 < len(rest) and rest[rest.index("--port") + 1] == str(int(port))


def _is_own_window(hwnd: int, port: int) -> bool:
    try:
        import psutil
        u, _ = _u32()
        pid = wintypes.DWORD()
        u.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        p = psutil.Process(pid.value)
        return p.username() == psutil.Process().username() and is_window_command(p.cmdline(), port)
    except Exception:
        return False


def find_window(port: int) -> int:
    """TacoGuard's own window for this port (checked by its process), or 0."""
    try:
        u, _ = _u32()
        hwnd = None
        for _ in range(20):
            hwnd = u.FindWindowExW(None, hwnd, window_class(port), None)
            if not hwnd:
                return 0
            if _is_own_window(int(hwnd), port):
                return int(hwnd)
        return 0
    except OSError:
        return 0


# ---- the page's record: which process is TacoGuard's page on which port ------------------------
# Written by the page (serve) into the data folder, which only this Windows account and
# administrators can change. Whatever else answers on the port is never shown as TacoGuard.
def page_record_file(settings) -> Path:
    return Path(settings.data_dir) / "window" / "page.json"


def write_page_record(settings, port: int, pid: int) -> None:
    try:
        import psutil
        rec = {"pid": int(pid), "port": int(port), "started": psutil.Process(int(pid)).create_time()}
        f = page_record_file(settings)
        f.parent.mkdir(parents=True, exist_ok=True)
        tmp = f.with_suffix(".tmp")
        tmp.write_text(json.dumps(rec), encoding="utf-8")
        os.replace(tmp, f)
    except Exception:
        pass


def listening_pid(port: int) -> int | None:
    """The process listening on 127.0.0.1:port (a connect test is no use: Windows takes ~2 s to
    refuse a connection to a closed local port)."""
    try:
        import psutil
        for c in psutil.net_connections("tcp4"):
            if c.laddr and c.laddr.port == int(port) and c.status == psutil.CONN_LISTEN and c.pid:
                return int(c.pid)
    except Exception:
        pass
    return None


def record_matches(rec: dict | None, port: int, pid: int | None, started: float | None) -> bool:
    try:
        return bool(rec and pid and started is not None and int(rec["pid"]) == int(pid)
                    and int(rec["port"]) == int(port) and abs(float(rec["started"]) - float(started)) < 2)
    except (KeyError, TypeError, ValueError):
        return False


def verified_page_pid(settings, port: int) -> int | None:
    """The page process on this port when it is the one the page recorded, else None."""
    pid = listening_pid(port)
    if not pid:
        return None
    try:
        import psutil
        rec = json.loads(page_record_file(settings).read_text(encoding="utf-8"))
        started = psutil.Process(pid).create_time()
    except Exception:
        return None
    return pid if record_matches(rec, port, pid, started) else None


def focus_window(hwnd: int) -> bool:
    try:
        u, _ = _u32()
        u.ShowWindow(hwnd, SW_RESTORE if u.IsIconic(hwnd) else SW_SHOW)
        return bool(u.SetForegroundWindow(hwnd))
    except OSError:
        return False


def close_window(port: int) -> bool:
    """Ask this port's window to close (the page is stopping). False when there is none."""
    hwnd = find_window(port)
    if not hwnd:
        return False
    try:
        u, _ = _u32()
        return bool(u.PostMessageW(hwnd, WM_CLOSE, 0, 0))
    except OSError:
        return False


def runtime_version() -> str | None:
    """The installed WebView2 runtime's version, or None (no loader file / no runtime)."""
    if not LOADER.is_file():
        return None
    try:
        dll = ctypes.WinDLL(str(LOADER))
        fn = _sig(dll.GetAvailableCoreWebView2BrowserVersionString, HRESULT, wintypes.LPCWSTR,
                  ctypes.POINTER(ctypes.c_void_p))
        out = ctypes.c_void_p()
        if fn(None, ctypes.byref(out)) < 0 or not out.value:
            return None
        try:
            return ctypes.wstring_at(out.value)
        finally:
            ctypes.windll.ole32.CoTaskMemFree(out)
    except (OSError, AttributeError):
        return None


def available() -> tuple[bool, str]:
    if sys.platform != "win32":
        return False, "not Windows"
    if not LOADER.is_file():
        return False, "WebView2Loader.dll is missing from this copy of TacoGuard"
    if not runtime_version():
        return False, "Microsoft Edge WebView2 Runtime is not installed"
    return True, ""


# ---------------------------------------------------------------------------------------------
# starting the window (page process side)
# ---------------------------------------------------------------------------------------------
def _window_python() -> str:
    """pythonw.exe beside this interpreter (no console), else this interpreter."""
    exe = Path(sys.executable)
    w = exe.with_name("pythonw.exe")
    return str(w if w.is_file() else exe)


def _allow_to_front(pid: int) -> None:
    """Let the new window process (and the interpreter a venv's python starts as its child) bring
    its window to the front, without allowing every program to (ASFW_ANY)."""
    def work():
        try:
            import psutil
            u, _ = _u32()
            u.AllowSetForegroundWindow(pid)
            p = psutil.Process(pid)
            for _ in range(30):
                kids = p.children(recursive=True)
                for k in kids:
                    u.AllowSetForegroundWindow(k.pid)
                if kids:
                    return
                time.sleep(0.1)
        except Exception:
            pass
    threading.Thread(target=work, name="window-front", daemon=True).start()


def window_command(settings, port: int, page_pid: int | None = None) -> list[str]:
    cmd = [_window_python(), "-m", "tacoguard", "--data", str(settings.data_dir), "window", "--port", str(int(port))]
    if page_pid:
        cmd += ["--page-pid", str(int(page_pid))]
    return cmd


def open_window(settings, port: int, page_pid: int | None = None, log=None, *, popen=None,
                browser=None) -> str:
    """See the module docstring. Never raises: when anything goes wrong the browser opens."""
    browser = browser or webbrowser.open
    url = page_url(port)
    try:
        # under pytest only an injected popen starts a window: a test never opens a real one
        testing = bool(os.environ.get("PYTEST_CURRENT_TEST")) and popen is None
        if not getattr(settings, "app_window", True) or testing:
            browser(url)
            return "browser"
        hwnd = find_window(port)
        if hwnd:
            focus_window(hwnd)
            return "focused"
        ok, why = available()
        if not ok:
            if log:
                log.info("app window not available (%s): opening the browser", why)
            browser(url)
            return "browser"
        pkg_parent = str(Path(__file__).resolve().parents[1])
        env = dict(os.environ)
        env["PYTHONPATH"] = pkg_parent + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
        proc = (popen or subprocess.Popen)(window_command(settings, port, page_pid), cwd=pkg_parent, env=env,
                                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                           stderr=subprocess.DEVNULL, close_fds=True,
                                           creationflags=CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP)
        if getattr(proc, "pid", None):
            _allow_to_front(int(proc.pid))
        return "started"
    except Exception:
        if log:
            log.error("opening the app window failed\n%s", traceback.format_exc())
        try:
            browser(url)
        except Exception:
            pass
        return "browser"


# ---------------------------------------------------------------------------------------------
# COM plumbing for WebView2 (window process side)
# ---------------------------------------------------------------------------------------------
IID_IUnknown = GUID.parse("00000000-0000-0000-C000-000000000046")
IID_EnvCompleted = GUID.parse("4e8a3389-c9d8-4bd2-b6b5-124fee6cc14d")
IID_ControllerCompleted = GUID.parse("6c4819f3-c9b7-4260-8127-c9f5bde7f68c")
IID_NavStarting = GUID.parse("9adbe429-f36d-432b-9ddc-f8881fbd76e3")
IID_NavCompleted = GUID.parse("d33a35bf-1c49-4f98-93ab-006e0533fe1c")
IID_NewWindow = GUID.parse("d4c185fe-c81c-4989-97af-2d3fa7ab5651")
IID_WebMessage = GUID.parse("57213f19-00e6-49fa-8e07-898ea01ecbd2")
IID_ProcessFailed = GUID.parse("79e0aea4-990b-42d9-aa1d-0fcc2e5bc7f1")
IID_AddScriptCompleted = GUID.parse("b99369f3-9b11-47b5-bc6f-8e7895fcea17")
IID_Settings3 = GUID.parse("fdb5ab74-af33-4854-84f0-0a631deb5eba")
IID_Controller2 = GUID.parse("c979903e-d4ca-4228-92eb-47ee3fa96eab")
E_NOINTERFACE = -2147467262      # 0x80004002

# vtable slots (WebView2.h, SDK 1.0.4370.26)
ENV_CREATE_CONTROLLER = 3
CTL_PUT_ISVISIBLE, CTL_PUT_BOUNDS, CTL_MOVE_FOCUS = 4, 6, 12
CTL_NOTIFY_PARENT_MOVED, CTL_CLOSE, CTL_GET_COREWEBVIEW2 = 23, 24, 25
CTL2_PUT_DEFAULT_BG = 27
WV_GET_SETTINGS, WV_NAVIGATE, WV_NAVIGATE_TO_STRING = 3, 5, 6
WV_ADD_NAV_STARTING, WV_ADD_NAV_COMPLETED, WV_ADD_PROCESS_FAILED = 7, 15, 25
WV_ADD_SCRIPT_ON_CREATED, WV_RELOAD, WV_ADD_WEB_MESSAGE, WV_ADD_NEW_WINDOW = 27, 31, 34, 44
SET_PUT_DEFAULT_SCRIPT_DIALOGS, SET_PUT_STATUS_BAR, SET_PUT_DEVTOOLS = 8, 10, 12
SET_PUT_CONTEXT_MENUS, SET_PUT_HOST_OBJECTS, SET_PUT_ZOOM, SET_PUT_ERROR_PAGE = 14, 16, 18, 20
SET3_PUT_ACCELERATOR_KEYS = 24
NSA_GET_URI, NSA_PUT_CANCEL = 3, 8
NCA_GET_IS_SUCCESS, NCA_GET_WEB_ERROR_STATUS = 3, 4
WEB_ERROR_OPERATION_CANCELED = 14       # COREWEBVIEW2_WEB_ERROR_STATUS_OPERATION_CANCELED
NWA_GET_URI, NWA_PUT_HANDLED = 3, 6
WMA_TRY_GET_STRING = 5
PROCESS_FAILED_KIND_BROWSER_EXITED = 0


def com_call(ptr, index: int, restype, argtypes, *args):
    """Call method `index` of the COM object at `ptr` (its vtable's slot)."""
    vtbl = ctypes.cast(ptr, ctypes.POINTER(ctypes.c_void_p))[0]
    fn_addr = ctypes.cast(vtbl, ctypes.POINTER(ctypes.c_void_p))[index]
    proto = ctypes.WINFUNCTYPE(restype, ctypes.c_void_p, *argtypes)
    return proto(fn_addr)(ptr, *args)


def com_check(hr: int, what: str) -> None:
    if hr < 0:
        raise OSError(f"{what} failed (HRESULT 0x{hr & 0xFFFFFFFF:08X})")


def com_release(ptr) -> None:
    if ptr:
        com_call(ptr, 2, wintypes.ULONG, ())


def com_qi(ptr, iid: GUID):
    out = ctypes.c_void_p()
    hr = com_call(ptr, 0, HRESULT, (ctypes.POINTER(GUID), ctypes.POINTER(ctypes.c_void_p)),
                  ctypes.byref(iid), ctypes.byref(out))
    return out.value if hr >= 0 else None


def take_string(ptr_value) -> str:
    """An LPWSTR WebView2 gave us (CoTaskMemAlloc'd): read it and free it."""
    if not ptr_value:
        return ""
    try:
        return ctypes.wstring_at(ptr_value)
    finally:
        ctypes.windll.ole32.CoTaskMemFree(ctypes.c_void_p(ptr_value))


class _Vtbl(ctypes.Structure):
    pass


QI_PROTO = ctypes.WINFUNCTYPE(HRESULT, ctypes.c_void_p, ctypes.POINTER(GUID), ctypes.POINTER(ctypes.c_void_p))
REF_PROTO = ctypes.WINFUNCTYPE(wintypes.ULONG, ctypes.c_void_p)
INVOKE_HR_PTR = ctypes.WINFUNCTYPE(HRESULT, ctypes.c_void_p, HRESULT, ctypes.c_void_p)       # (errorCode, result)
INVOKE_PTR_PTR = ctypes.WINFUNCTYPE(HRESULT, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)  # (sender, args)


class ComHandler:
    """A COM object with IUnknown + one Invoke method, made in Python. WebView2 calls it on the
    window's thread. The object lives as long as this Python object (kept in AppWindow.handlers
    for the life of the window), so AddRef / Release only count."""

    def __init__(self, iid: GUID, proto, fn):
        self.iid_key = iid.key()
        self.fn = fn
        self.refs = 1
        self._qi = QI_PROTO(self._query)
        self._addref = REF_PROTO(self._add)
        self._release = REF_PROTO(self._rel)
        self._invoke = proto(self._call)
        self.vtbl = (ctypes.c_void_p * 4)(
            ctypes.cast(self._qi, ctypes.c_void_p), ctypes.cast(self._addref, ctypes.c_void_p),
            ctypes.cast(self._release, ctypes.c_void_p), ctypes.cast(self._invoke, ctypes.c_void_p))
        self.obj = (ctypes.c_void_p * 1)(ctypes.cast(self.vtbl, ctypes.c_void_p))

    @property
    def ptr(self) -> int:
        return ctypes.addressof(self.obj)

    def _query(self, this, riid, ppv):
        key = bytes(riid.contents)
        if key in (self.iid_key, IID_IUnknown.key()):
            ppv[0] = self.ptr
            self.refs += 1
            return 0
        ppv[0] = None
        return E_NOINTERFACE

    def _add(self, this):
        self.refs += 1
        return self.refs

    def _rel(self, this):
        self.refs = max(1, self.refs - 1)
        return self.refs

    def _call(self, this, a, b):
        try:
            r = self.fn(a, b)
            return 0 if r is None else int(r)
        except Exception:
            logging.getLogger("tacoguard.window").error("WebView2 callback failed\n%s", traceback.format_exc())
            return 0


# ---------------------------------------------------------------------------------------------
# the window (window process side)
# ---------------------------------------------------------------------------------------------
def windows_dark_mode() -> bool:
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER,
                            r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize") as k:
            return winreg.QueryValueEx(k, "AppsUseLightTheme")[0] == 0
    except OSError:
        return False


def _setup_log(settings) -> logging.Logger:
    log = logging.getLogger("tacoguard.window")
    if not log.handlers:
        try:
            d = Path(settings.log_dir)
            d.mkdir(parents=True, exist_ok=True)
            h = logging.handlers.RotatingFileHandler(d / "window.log", maxBytes=256 * 1024, backupCount=1,
                                                     encoding="utf-8")
            h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
            log.addHandler(h)
        except OSError:
            log.addHandler(logging.NullHandler())
        log.setLevel(logging.INFO)
    return log


class AppWindow:
    def __init__(self, settings, port: int, page_pid: int | None = None):
        self.settings = settings
        self.port = int(port)
        self.url = page_url(port)
        self.page_pid = page_pid
        self.log = _setup_log(settings)
        self.folder = Path(settings.data_dir) / "window"
        self.placement_file = self.folder / "placement.json"
        self.hwnd = 0
        self.controller = None
        self.webview = None
        self.handlers: list[ComHandler] = []
        self.page_handle = None
        self.last_lookup = -1e9
        self.closing = False
        self.waiting_asked = False
        self.dark = windows_dark_mode()
        self.exit_code = 0
        self.u = ctypes.WinDLL("user32", use_last_error=True)
        self.k = ctypes.WinDLL("kernel32", use_last_error=True)
        self.dwm = ctypes.WinDLL("dwmapi")
        self._signatures()

    def _signatures(self) -> None:
        u, k = self.u, self.k
        _sig(u.RegisterClassExW, wintypes.ATOM, ctypes.POINTER(WNDCLASSEXW))
        _sig(u.CreateWindowExW, wintypes.HWND, wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
             ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.HWND, wintypes.HMENU,
             wintypes.HINSTANCE, wintypes.LPVOID)
        _sig(u.DefWindowProcW, LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
        _sig(u.DestroyWindow, wintypes.BOOL, wintypes.HWND)
        _sig(u.ShowWindow, wintypes.BOOL, wintypes.HWND, ctypes.c_int)
        _sig(u.UpdateWindow, wintypes.BOOL, wintypes.HWND)
        _sig(u.GetClientRect, wintypes.BOOL, wintypes.HWND, ctypes.POINTER(wintypes.RECT))
        _sig(u.GetMessageW, wintypes.BOOL, ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT)
        _sig(u.TranslateMessage, wintypes.BOOL, ctypes.POINTER(wintypes.MSG))
        _sig(u.DispatchMessageW, LRESULT, ctypes.POINTER(wintypes.MSG))
        _sig(u.PostQuitMessage, None, ctypes.c_int)
        _sig(u.SetTimer, ctypes.c_size_t, wintypes.HWND, ctypes.c_size_t, wintypes.UINT, ctypes.c_void_p)
        _sig(u.SetWindowPos, wintypes.BOOL, wintypes.HWND, wintypes.HWND, ctypes.c_int, ctypes.c_int,
             ctypes.c_int, ctypes.c_int, wintypes.UINT)
        _sig(u.GetWindowPlacement, wintypes.BOOL, wintypes.HWND, ctypes.POINTER(WINDOWPLACEMENT))
        _sig(u.SetWindowPlacement, wintypes.BOOL, wintypes.HWND, ctypes.POINTER(WINDOWPLACEMENT))
        _sig(u.SendMessageW, LRESULT, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
        _sig(u.LoadCursorW, wintypes.HANDLE, wintypes.HINSTANCE, ctypes.c_void_p)
        _sig(u.CreateIconFromResourceEx, wintypes.HICON, ctypes.c_void_p, wintypes.DWORD, wintypes.BOOL,
             wintypes.DWORD, ctypes.c_int, ctypes.c_int, wintypes.UINT)
        _sig(u.GetSystemMetrics, ctypes.c_int, ctypes.c_int)
        _sig(u.GetDpiForWindow, wintypes.UINT, wintypes.HWND)
        _sig(u.SetForegroundWindow, wintypes.BOOL, wintypes.HWND)
        _sig(u.FindWindowW, wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR)
        _sig(u.IsIconic, wintypes.BOOL, wintypes.HWND)
        _sig(u.EnumDisplayMonitors, wintypes.BOOL, wintypes.HDC, ctypes.c_void_p, ctypes.c_void_p, wintypes.LPARAM)
        _sig(u.GetMonitorInfoW, wintypes.BOOL, wintypes.HMONITOR, ctypes.POINTER(MONITORINFO))
        _sig(u.MonitorFromPoint, wintypes.HMONITOR, wintypes.POINT, wintypes.DWORD)
        _sig(k.GetModuleHandleW, wintypes.HMODULE, wintypes.LPCWSTR)
        _sig(k.CreateMutexW, wintypes.HANDLE, ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR)
        _sig(k.OpenProcess, wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        _sig(k.WaitForSingleObject, wintypes.DWORD, wintypes.HANDLE, wintypes.DWORD)
        _sig(k.CloseHandle, wintypes.BOOL, wintypes.HANDLE)
        _sig(self.dwm.DwmSetWindowAttribute, HRESULT, wintypes.HWND, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD)

    # ---- start ----------------------------------------------------------------------------
    def run(self) -> int:
        # only the page TacoGuard recorded is shown: never whatever else answers on the port
        pid = verified_page_pid(self.settings, self.port)
        if not pid or (self.page_pid and int(self.page_pid) != pid):
            self.log.warning("no TacoGuard page of this data folder listens on port %s (listener %s, "
                             "asked for %s): not opening", self.port, listening_pid(self.port), self.page_pid)
            return 5
        self.page_pid = pid
        mutex = self.k.CreateMutexW(None, False, f"Local\\{window_class(self.port)}")
        if ctypes.get_last_error() == ERROR_ALREADY_EXISTS:
            # another window process for this port is starting or open: show that one. A name
            # another program took is no reason to stay away: with no window of ours, open one.
            for _ in range(50):
                hwnd = find_window(self.port)
                if hwnd:
                    focus_window(hwnd)
                    if mutex:
                        self.k.CloseHandle(mutex)
                    return 0
                time.sleep(0.1)
            self.log.warning("the window lock was taken but no TacoGuard window exists: opening one")
        try:
            return self._run()
        finally:
            if mutex:
                self.k.CloseHandle(mutex)

    def _run(self) -> int:
        try:
            ctypes.windll.user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))   # per-monitor v2
        except (OSError, AttributeError):
            pass
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(ctypes.c_wchar_p("TacoGuard"))
        except (OSError, AttributeError):
            pass
        hr = ctypes.windll.ole32.CoInitializeEx(None, COINIT_APARTMENTTHREADED)
        if hr < 0:
            self.log.error("CoInitializeEx failed 0x%08X", hr & 0xFFFFFFFF)
        if self.page_pid:
            self.page_handle = self.k.OpenProcess(SYNCHRONIZE, False, int(self.page_pid)) or None
        self.folder.mkdir(parents=True, exist_ok=True)
        self._create_window()
        try:
            self._start_webview()
        except Exception:
            self.log.error("WebView2 could not start\n%s", traceback.format_exc())
            self._fallback_to_browser()
        self.u.SetTimer(self.hwnd, TIMER_WATCH, WATCH_MS, None)
        msg = wintypes.MSG()
        while self.u.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            self.u.TranslateMessage(ctypes.byref(msg))
            self.u.DispatchMessageW(ctypes.byref(msg))
        if self.page_handle:
            self.k.CloseHandle(self.page_handle)
        return self.exit_code

    def _fallback_to_browser(self) -> None:
        try:
            webbrowser.open(self.url)
        except Exception:
            pass
        self.exit_code = 4
        self.close()

    def _screens(self) -> list[tuple[int, int, int, int]]:
        out = []
        proto = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HMONITOR, wintypes.HDC,
                                   ctypes.POINTER(wintypes.RECT), wintypes.LPARAM)

        def each(hmon, hdc, rect, data):
            mi = MONITORINFO(cbSize=ctypes.sizeof(MONITORINFO))
            if self.u.GetMonitorInfoW(hmon, ctypes.byref(mi)):
                w = mi.rcWork
                primary = bool(mi.dwFlags & 1)
                (out.insert(0, (w.left, w.top, w.right, w.bottom)) if primary
                 else out.append((w.left, w.top, w.right, w.bottom)))
            return True
        cb = proto(each)
        self.u.EnumDisplayMonitors(None, None, ctypes.cast(cb, ctypes.c_void_p), 0)
        return out

    def _read_placement(self) -> dict | None:
        try:
            return json.loads(self.placement_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def _create_window(self) -> None:
        hinst = self.k.GetModuleHandleW(None)
        self._wndproc = WNDPROC(self._on_message)
        self.icon_big = self._icon(self.u.GetSystemMetrics(11))    # SM_CXICON
        self.icon_small = self._icon(self.u.GetSystemMetrics(49))  # SM_CXSMICON
        bg = DARK_BG if self.dark else LIGHT_BG
        brush = ctypes.windll.gdi32.CreateSolidBrush(bg[0] | (bg[1] << 8) | (bg[2] << 16))
        wc = WNDCLASSEXW(cbSize=ctypes.sizeof(WNDCLASSEXW), style=0x0003, lpfnWndProc=self._wndproc,
                         hInstance=hinst, hIcon=self.icon_big, hIconSm=self.icon_small,
                         hCursor=self.u.LoadCursorW(None, ctypes.c_void_p(32512)), hbrBackground=brush,
                         lpszClassName=window_class(self.port))
        if not self.u.RegisterClassExW(ctypes.byref(wc)):
            raise ctypes.WinError(ctypes.get_last_error())
        # the default size at the primary screen's scaling (per-monitor DPI aware from here on)
        try:
            dpi = ctypes.windll.user32.GetDpiForSystem()
        except (OSError, AttributeError):
            dpi = 96
        scale = dpi / 96.0
        default = (int(DEFAULT_SIZE[0] * scale), int(DEFAULT_SIZE[1] * scale))
        x, y, w, h, maxed = clamp_placement(self._read_placement(), self._screens(), default)
        self.min_size = (int(MIN_SIZE[0] * scale), int(MIN_SIZE[1] * scale))
        self.hwnd = self.u.CreateWindowExW(0, window_class(self.port), APP_TITLE, WS_OVERLAPPEDWINDOW,
                                           x, y, w, h, None, None, hinst, None)
        if not self.hwnd:
            raise ctypes.WinError(ctypes.get_last_error())
        self._apply_title_theme()
        self.u.ShowWindow(self.hwnd, SW_SHOWMAXIMIZED if maxed else SW_SHOWNORMAL)
        self.u.UpdateWindow(self.hwnd)
        self.u.SetForegroundWindow(self.hwnd)

    def _icon(self, size: int):
        try:
            data = ICON_PNG.read_bytes()
            buf = ctypes.create_string_buffer(data, len(data))
            return self.u.CreateIconFromResourceEx(buf, len(data), True, 0x00030000, size, size, 0)
        except OSError:
            return None

    def _apply_title_theme(self) -> None:
        val = ctypes.c_int(1 if self.dark else 0)
        try:
            self.dwm.DwmSetWindowAttribute(self.hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, ctypes.byref(val),
                                           ctypes.sizeof(val))
        except OSError:
            pass

    def _keep(self, h: ComHandler) -> ComHandler:
        self.handlers.append(h)
        return h

    # ---- WebView2 ---------------------------------------------------------------------------
    def _start_webview(self) -> None:
        loader = ctypes.WinDLL(str(LOADER))
        create = _sig(loader.CreateCoreWebView2EnvironmentWithOptions, HRESULT, wintypes.LPCWSTR,
                      wintypes.LPCWSTR, ctypes.c_void_p, ctypes.c_void_p)
        udf = self.folder / "WebView2"
        udf.mkdir(parents=True, exist_ok=True)
        # read by WebView2 when the environment is made; this process only starts this one window
        os.environ[ARGS_ENV] = browser_arguments(os.environ.get(ARGS_ENV, ""))
        h = self._keep(ComHandler(IID_EnvCompleted, INVOKE_HR_PTR, self._env_ready))
        com_check(create(None, str(udf), None, h.ptr), "CreateCoreWebView2EnvironmentWithOptions")

    def _env_ready(self, hr, env):
        if hr < 0 or not env:
            self.log.error("WebView2 environment failed (0x%08X)", hr & 0xFFFFFFFF)
            self._fallback_to_browser()
            return 0
        h = self._keep(ComHandler(IID_ControllerCompleted, INVOKE_HR_PTR, self._controller_ready))
        com_check(com_call(env, ENV_CREATE_CONTROLLER, HRESULT, (wintypes.HWND, ctypes.c_void_p),
                           self.hwnd, h.ptr), "CreateCoreWebView2Controller")
        return 0

    def _controller_ready(self, hr, controller):
        if hr < 0 or not controller:
            self.log.error("WebView2 controller failed (0x%08X)", hr & 0xFFFFFFFF)
            self._fallback_to_browser()
            return 0
        if self.closing:
            return 0
        com_call(controller, 1, wintypes.ULONG, ())        # AddRef: we keep it
        self.controller = controller
        c2 = com_qi(controller, IID_Controller2)
        if c2:
            bg = DARK_BG if self.dark else LIGHT_BG
            com_call(c2, CTL2_PUT_DEFAULT_BG, HRESULT, (COLOR,), COLOR(255, *bg))
            com_release(c2)
        wv = ctypes.c_void_p()
        com_check(com_call(controller, CTL_GET_COREWEBVIEW2, HRESULT, (ctypes.POINTER(ctypes.c_void_p),),
                           ctypes.byref(wv)), "get_CoreWebView2")
        self.webview = wv.value
        self._settings()
        self._events()
        self._resize()
        com_call(controller, CTL_PUT_ISVISIBLE, HRESULT, (wintypes.BOOL,), True)
        sh = self._keep(ComHandler(IID_AddScriptCompleted, INVOKE_HR_PTR, lambda a, b: 0))
        com_call(self.webview, WV_ADD_SCRIPT_ON_CREATED, HRESULT, (wintypes.LPCWSTR, ctypes.c_void_p),
                 APP_SCRIPT, sh.ptr)
        com_call(self.webview, WV_NAVIGATE, HRESULT, (wintypes.LPCWSTR,), self.url)
        com_call(controller, CTL_MOVE_FOCUS, HRESULT, (ctypes.c_int,), 0)
        self.log.info("window open for %s (WebView2 %s)", self.url, runtime_version() or "?")
        return 0

    def _settings(self) -> None:
        s = ctypes.c_void_p()
        com_check(com_call(self.webview, WV_GET_SETTINGS, HRESULT, (ctypes.POINTER(ctypes.c_void_p),),
                           ctypes.byref(s)), "get_Settings")
        put = lambda slot, v: com_call(s.value, slot, HRESULT, (wintypes.BOOL,), v)  # noqa: E731
        put(SET_PUT_DEVTOOLS, False)
        put(SET_PUT_STATUS_BAR, False)
        put(SET_PUT_HOST_OBJECTS, False)
        put(SET_PUT_ZOOM, True)
        put(SET_PUT_ERROR_PAGE, True)
        put(SET_PUT_DEFAULT_SCRIPT_DIALOGS, True)   # the page's confirm() questions
        put(SET_PUT_CONTEXT_MENUS, True)            # text boxes keep cut/copy/paste (APP_SCRIPT)
        s3 = com_qi(s.value, IID_Settings3)
        if s3:
            com_call(s3, SET3_PUT_ACCELERATOR_KEYS, HRESULT, (wintypes.BOOL,), False)
            com_release(s3)
        com_release(s.value)

    def _add_event(self, slot: int, iid: GUID, fn) -> None:
        h = self._keep(ComHandler(iid, INVOKE_PTR_PTR, fn))
        tok = EventToken()
        com_check(com_call(self.webview, slot, HRESULT, (ctypes.c_void_p, ctypes.POINTER(EventToken)),
                           h.ptr, ctypes.byref(tok)), f"event slot {slot}")

    def _events(self) -> None:
        self._add_event(WV_ADD_NAV_STARTING, IID_NavStarting, self._on_navigation_starting)
        self._add_event(WV_ADD_NAV_COMPLETED, IID_NavCompleted, self._on_navigation_completed)
        self._add_event(WV_ADD_NEW_WINDOW, IID_NewWindow, self._on_new_window)
        self._add_event(WV_ADD_WEB_MESSAGE, IID_WebMessage, self._on_web_message)
        self._add_event(WV_ADD_PROCESS_FAILED, IID_ProcessFailed, self._on_process_failed)

    @staticmethod
    def _get_string(obj, slot: int) -> str:
        out = ctypes.c_void_p()
        if com_call(obj, slot, HRESULT, (ctypes.POINTER(ctypes.c_void_p),), ctypes.byref(out)) < 0:
            return ""
        return take_string(out.value)

    def _open_external(self, url: str) -> None:
        target = url if url in SYSTEM_LINKS else external_address(url)
        if target:
            self.log.info("opening outside the window: %s", target[:200])
            ctypes.windll.shell32.ShellExecuteW(None, "open", target, None, None, SW_SHOWNORMAL)
        else:
            self.log.info("refused to open: %s", url[:200])

    def _on_navigation_starting(self, sender, args):
        uri = self._get_string(args, NSA_GET_URI)
        if uri.startswith("data:") and self.waiting_asked:
            self.waiting_asked = False          # the waiting page this window just asked for
            return 0
        if not is_own_url(uri, self.port):
            com_call(args, NSA_PUT_CANCEL, HRESULT, (wintypes.BOOL,), True)
            self._open_external(uri)
        return 0

    def _on_navigation_completed(self, sender, args):
        ok = wintypes.BOOL()
        com_call(args, NCA_GET_IS_SUCCESS, HRESULT, (ctypes.POINTER(wintypes.BOOL),), ctypes.byref(ok))
        if ok.value or self.closing:
            return 0
        status = ctypes.c_int(0)
        com_call(args, NCA_GET_WEB_ERROR_STATUS, HRESULT, (ctypes.POINTER(ctypes.c_int),), ctypes.byref(status))
        if status.value == WEB_ERROR_OPERATION_CANCELED:
            return 0                            # a link this window sent elsewhere: the page stays
        # the page isn't answering (still starting, or stopped): a calm waiting page that retries
        html = WAITING_PAGE % json.dumps(self.url)
        self.waiting_asked = True
        com_call(self.webview, WV_NAVIGATE_TO_STRING, HRESULT, (wintypes.LPCWSTR,), html)
        return 0

    def _on_new_window(self, sender, args):
        uri = self._get_string(args, NWA_GET_URI)
        com_call(args, NWA_PUT_HANDLED, HRESULT, (wintypes.BOOL,), True)   # never a second window
        self._open_external(uri)
        return 0

    def _on_web_message(self, sender, args):
        text = self._get_string(args, WMA_TRY_GET_STRING)
        try:
            msg = json.loads(text) if text else None
        except ValueError:
            msg = None
        if isinstance(msg, dict) and msg.get("theme") in ("dark", "light"):
            self.dark = msg["theme"] == "dark"
            self._apply_title_theme()
        return 0

    def _on_process_failed(self, sender, args):
        self.log.error("a WebView2 process stopped; reloading the page")
        try:
            com_call(self.webview, WV_RELOAD, HRESULT, ())
        except OSError:
            pass
        return 0

    # ---- window messages ----------------------------------------------------------------
    def _resize(self) -> None:
        if not self.controller:
            return
        rc = wintypes.RECT()
        self.u.GetClientRect(self.hwnd, ctypes.byref(rc))
        com_call(self.controller, CTL_PUT_BOUNDS, HRESULT, (wintypes.RECT,), rc)

    def _save_placement(self) -> None:
        wp = WINDOWPLACEMENT(length=ctypes.sizeof(WINDOWPLACEMENT))
        if not self.u.GetWindowPlacement(self.hwnd, ctypes.byref(wp)):
            return
        r = wp.rcNormalPosition
        data = {"x": r.left, "y": r.top, "w": r.right - r.left, "h": r.bottom - r.top,
                "max": wp.showCmd == SW_SHOWMAXIMIZED}
        try:
            tmp = self.placement_file.with_suffix(".tmp")
            tmp.write_text(json.dumps(data), encoding="utf-8")
            os.replace(tmp, self.placement_file)
        except OSError:
            pass

    def _page_gone(self) -> bool:
        if not self.page_handle:
            # no handle to wait on (OpenProcess refused): look every 10 s whether the recorded
            # page still listens; the lookup itself costs ~20 ms
            now = time.monotonic()
            if now - self.last_lookup < 10:
                return False
            self.last_lookup = now
            return verified_page_pid(self.settings, self.port) != self.page_pid
        return self.k.WaitForSingleObject(self.page_handle, 0) == WAIT_OBJECT_0

    def close(self) -> None:
        if self.closing:
            return
        self.closing = True
        if self.hwnd:
            self._save_placement()
        if self.controller:
            try:
                com_call(self.controller, CTL_CLOSE, HRESULT, ())
                com_release(self.controller)
            except OSError:
                pass
            self.controller = None
        if self.hwnd:
            self.u.DestroyWindow(self.hwnd)

    def _on_message(self, hwnd, msg, wparam, lparam):
        try:
            if msg == WM_SIZE:
                self._resize()
                return 0
            if msg == WM_MOVE:
                if self.controller:
                    com_call(self.controller, CTL_NOTIFY_PARENT_MOVED, HRESULT, ())
                return 0
            if msg == WM_SETFOCUS:
                if self.controller:
                    com_call(self.controller, CTL_MOVE_FOCUS, HRESULT, (ctypes.c_int,), 0)
                return 0
            if msg == WM_GETMINMAXINFO:
                mmi = ctypes.cast(lparam, ctypes.POINTER(MINMAXINFO)).contents
                mmi.ptMinTrackSize.x, mmi.ptMinTrackSize.y = getattr(self, "min_size", MIN_SIZE)
                return 0
            if msg == WM_DPICHANGED:
                r = ctypes.cast(lparam, ctypes.POINTER(wintypes.RECT)).contents
                self.u.SetWindowPos(hwnd, None, r.left, r.top, r.right - r.left, r.bottom - r.top,
                                    SWP_NOZORDER | SWP_NOACTIVATE)
                scale = (wparam & 0xFFFF) / 96.0
                self.min_size = (int(MIN_SIZE[0] * scale), int(MIN_SIZE[1] * scale))
                return 0
            if msg == WM_SETTINGCHANGE and lparam:
                if ctypes.wstring_at(lparam) == "ImmersiveColorSet":
                    self.dark = windows_dark_mode()
                    self._apply_title_theme()
            if msg == WM_TIMER and wparam == TIMER_WATCH:
                if self._page_gone():
                    self.log.info("the page stopped: closing the window")
                    self.close()
                return 0
            if msg == WM_CLOSE:
                self.close()
                return 0
            if msg == WM_DESTROY:
                self.u.PostQuitMessage(0)
                return 0
        except Exception:
            self.log.error("window message %#x failed\n%s", msg, traceback.format_exc())
        return self.u.DefWindowProcW(hwnd, msg, wparam, lparam)


def run(settings, port: int, page_pid: int | None = None) -> int:
    """The window process (python -m tacoguard window). 0 = closed normally, 4 = WebView2 failed
    and the browser was opened instead."""
    try:
        return AppWindow(settings, port, page_pid).run()
    except Exception:
        _setup_log(settings).error("the app window failed\n%s", traceback.format_exc())
        try:
            webbrowser.open(page_url(port))
        except Exception:
            pass
        return 4

