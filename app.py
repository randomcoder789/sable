#!/usr/bin/env python3
"""Sable - local security desk.

Desktop app (default when pywebview is installed):
    python app.py

Plain local web server (opens your browser, no desktop window):
    python app.py --web

The Windows .exe (built by .github/workflows/build.yml) opens the desktop window directly.
"""
import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _ensure_streams() -> None:
    """pythonw.exe and PyInstaller --windowed have no console: send output to a log file instead of crashing."""
    if sys.stdout is not None and sys.stderr is not None:
        return
    import tempfile
    try:
        base = Path(os.environ.get("LOCALAPPDATA") or tempfile.gettempdir()) / "Sable"
        base.mkdir(parents=True, exist_ok=True)
        stream = open(base / "sable.log", "a", encoding="utf-8", buffering=1)
    except Exception:  # noqa: BLE001
        stream = open(os.devnull, "w", encoding="utf-8")
    if sys.stdout is None:
        sys.stdout = stream
    if sys.stderr is None:
        sys.stderr = stream


def main() -> int:
    _ensure_streams()
    if sys.version_info < (3, 10):
        print("Sable needs Python 3.10 or newer. You have %s." % sys.version.split()[0])
        print("Install Python from https://www.python.org/downloads/ and run this again.")
        return 1
    from sable import __version__
    from sable.util import default_data_dir

    parser = argparse.ArgumentParser(description="Sable - local security desk (desktop app or plain local server)")
    parser.add_argument("--host", default="127.0.0.1", help="Address to listen on (default 127.0.0.1 = this computer only)")
    parser.add_argument("--port", type=int, default=int(os.environ.get("SABLE_PORT", "8765")), help="Port (default 8765)")
    parser.add_argument("--data-dir", default=os.environ.get("SABLE_DATA_DIR") or default_data_dir(ROOT),
                        help="Folder for the local database and cache")
    parser.add_argument("--no-browser", action="store_true", help="Do not open a window or browser (plain server only)")
    parser.add_argument("--web", action="store_true", help="Plain local web server: open the UI in your browser, no desktop window")
    parser.add_argument("--desktop", action="store_true", help="Force the desktop window (needs pywebview)")
    parser.add_argument("--version", action="version", version="Sable " + __version__)
    args = parser.parse_args()

    quiet = args.no_browser or os.environ.get("SABLE_NO_BROWSER") == "1"
    want_desktop = args.desktop or (not quiet and not args.web)
    if want_desktop:
        from sable import desktop
        if desktop.webview_available():
            return desktop.run_desktop(host=args.host, port=args.port, data_dir=args.data_dir)
        if args.desktop:
            print("Sable desktop window needs the pywebview package.")
            print("Install it with:  pip install pywebview")
            print("Or run the plain web server:  python app.py --web")
            return 1

    from sable.server import run_server
    run_server(host=args.host, port=args.port, data_dir=args.data_dir, open_browser=not quiet)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
