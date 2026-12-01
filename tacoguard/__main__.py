"""Command line.

    python -m tacoguard serve  [--data DIR] [--port N] [--no-browser]   the local page
    python -m tacoguard scan   PATH [PATH ...] [--data DIR]             scan here, print results
    python -m tacoguard setup  [--data DIR]                             get / refresh signatures
    python -m tacoguard status [--data DIR]                             signature status
    python -m tacoguard install [--shortcut] [--offline]                per-user installed copy
    python -m tacoguard uninstall                                       remove the installed copy
    python -m tacoguard hosts status|remove [--data DIR]                TacoGuard's hosts-file block
    python -m tacoguard selftest [--data DIR]                           check this copy works
    python -m tacoguard version                                         print the version
    python -m tacoguard window [--port N] [--page-pid P]                TacoGuard's own window
"""
from __future__ import annotations

import argparse
import json
import sys


def _self_protect(settings) -> None:
    """Phase 4, at page start: harden this process and compare the installed copy's files with
    the list written at install (tacoguard/selfprotect.py). A failure never stops the page."""
    try:
        from . import selfprotect
        selfprotect.maybe_harden(settings)
        if not getattr(settings, "self_protection", True):
            return
        from .store import Store
        problems = selfprotect.check_install(settings)
        if problems:
            st = Store(settings.db_path)
            try:
                selfprotect.report_install_check(settings, st, problems)
            finally:
                st.close()
    except Exception:
        pass


def hosts_command(settings, action: str, *, launcher=None, hosts_path=None, out=print) -> int:
    """`python -m tacoguard hosts status|apply|remove`. apply (write or update the block) and
    remove = one Windows admin prompt through TacoGuard's hosts helper (webblock/hosts.py);
    status only reads. 0 = fine / done."""
    from .webblock import hosts
    if action == "status":
        p = hosts.plan(settings, hosts_path=hosts_path)
        b = p["block"]
        if not b["readable"]:
            out("Windows didn't let TacoGuard read the hosts file.")
            return 1
        out(f"TacoGuard's block is in the hosts file ({b['count']:,} websites)." if b["present"]
            else "The hosts file has no TacoGuard block.")
        out(p["message"])
        return 0
    fn = hosts.apply_elevated if action == "apply" else hosts.remove_elevated
    res = fn(settings, launcher=launcher, hosts_path=hosts_path)
    out(str(res))
    return 0 if getattr(res, "ok", False) else 1


def _chosen_root(root):
    """--root for install / uninstall: None (= the normal install folder, with start at sign-in
    and the clean-up of start-up entries) when it names %LOCALAPPDATA%\\Programs\\TacoGuard;
    any other folder (a test install) is used as given and never touches those."""
    import os
    from pathlib import Path

    from .config import install_root
    if not root:
        return None
    root = Path(root).resolve()
    if not os.environ.get("TACOGUARD_INSTALL_ROOT") and \
            os.path.normcase(str(root)) == os.path.normcase(str(install_root().resolve())):
        return None
    return root


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="tacoguard")
    ap.add_argument("--data", help="data folder (default D:\\TacoGuard or TACOGUARD_DATA)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_serve = sub.add_parser("serve", help="open the local page")
    p_serve.add_argument("--port", type=int)
    p_serve.add_argument("--no-browser", action="store_true")
    p_scan = sub.add_parser("scan", help="scan files, folders or drives and print the results")
    p_scan.add_argument("paths", nargs="+")
    p_scan.add_argument("--json", action="store_true")
    sub.add_parser("setup", help="download / refresh the ClamAV program, signatures and YARA rules")
    sub.add_parser("status", help="show signature status")
    p_inst = sub.add_parser("install", help="install a per-user copy in %%LOCALAPPDATA%%\\Programs\\TacoGuard")
    p_inst.add_argument("--shortcut", action="store_true", help="also add a Start-menu shortcut")
    p_inst.add_argument("--offline", action="store_true",
                        help="copy the needed parts from this Python instead of downloading them with pip")
    p_inst.add_argument("--root", help="install folder (TacoGuard's Setup; default %%LOCALAPPDATA%%\\Programs\\TacoGuard)")
    p_inst.add_argument("--no-sign-in", action="store_true",
                        help="don't start TacoGuard when you sign in (saved in Settings)")
    p_uninst = sub.add_parser("uninstall", help="remove the installed copy (your data folder is kept)")
    p_uninst.add_argument("--root", help="install folder (TacoGuard's Setup)")
    p_uninst.add_argument("--keep-files", action="store_true",
                          help="clean up but leave the files (TacoGuard's Setup uninstaller deletes them)")
    p_hosts = sub.add_parser("hosts", help="TacoGuard's block in Windows' hosts file: status, apply (write or update it), or remove it")
    p_hosts.add_argument("action", choices=("status", "apply", "remove"))
    p_win = sub.add_parser("window", help="TacoGuard's own window for the running page")
    p_win.add_argument("--port", type=int)
    p_win.add_argument("--page-pid", type=int)
    sub.add_parser("selftest", help="check that this copy of TacoGuard works (nothing is started)")
    sub.add_parser("version", help="print TacoGuard's version")
    args = ap.parse_args(argv)

    from .config import load_settings, secure_root
    from .store import Store

    if args.cmd == "version":
        from . import __version__
        from .selfupdate import running_from_install
        where = "installed copy" if running_from_install() else "project folder"
        print(f"TacoGuard {__version__} ({where})")
        return 0
    if args.cmd == "hosts":
        return hosts_command(load_settings(args.data), args.action)
    if args.cmd == "window":                 # only a viewer: no data-folder work, no hardening
        from . import appwindow
        settings = load_settings(args.data)
        return appwindow.run(settings, args.port or settings.port, args.page_pid)
    if args.cmd in ("install", "uninstall", "selftest"):
        from pathlib import Path

        from . import install as inst
        root = _chosen_root(getattr(args, "root", None))
        data = args.data
        if data is None and root is not None and args.cmd == "uninstall":
            data = (inst.read_json(root / inst.MARKER) or {}).get("data_dir") or None
        settings = load_settings(data)
        if args.cmd == "selftest":
            ok, lines = inst.selftest(settings)
            print("\n".join(lines))
            return 0 if ok else 1
        if args.cmd == "uninstall":
            out = inst.uninstall(settings, root=root, keep_files=args.keep_files)
        else:
            if args.no_sign_in and settings.start_at_sign_in:
                secure_root(settings)
                settings.start_at_sign_in = False
                settings.save()
            out = inst.install(settings, Path(__file__).resolve().parents[1], shortcut=args.shortcut,
                               deps="copy" if args.offline else "pip", root=root,
                               progress=lambda m: print(m, flush=True))
        print(out["message"])
        if out.get("running"):
            return 3
        return 0 if out["ok"] else 1

    settings = load_settings(args.data)
    from .config import DataFolderNotYours
    try:
        secure_root(settings)
    except DataFolderNotYours as e:
        print(str(e), file=sys.stderr, flush=True)
        return 2
    settings.ensure_dirs()

    if args.cmd == "serve":
        from .web.server import serve
        if args.port:
            settings.port = args.port
        from .selfupdate import report_health_when_up
        report_health_when_up(settings)      # installed copy: tells a self-update "started OK"
        _self_protect(settings)
        return serve(settings, open_browser=not args.no_browser) or 0

    if args.cmd == "setup":
        from .setup_fetch import fetch_all
        out = fetch_all(settings, progress=lambda m: print(m, flush=True))
        ok = all(v.get("ok") for v in out.values())
        for name, v in out.items():
            print(f"{name}: {'OK' if v.get('ok') else 'FAILED'} - {v.get('message', '')}")
        return 0 if ok else 1

    if args.cmd == "status":
        from .detect import signature_status
        print(json.dumps(signature_status(settings), indent=2, default=str))
        return 0

    if args.cmd == "scan":
        from .scan.jobs import run_job_inline
        store = Store(settings.db_path)
        job_id = store.create_job(list(args.paths))
        run_job_inline(settings, store, job_id)
        job = store.get_job(job_id)
        found = store.list_results(job_id)
        if args.json:
            print(json.dumps({"job": job, "results": found}, indent=2, default=str))
        else:
            print(job["message"])
            for r in found:
                print(f"[{r['level'].upper() if r['level'] != 'clean' else r['status'].upper()}] {r['path']}")
                print(f"    {r['reason']}")
        c = job["counts"]
        return 2 if (c.get("malware") or c.get("suspicious")) else 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
