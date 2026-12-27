"""Sable desktop window.

Uses pywebview, which renders the same local UI in the operating system's built-in web view:
Windows WebView2 (Edge), macOS WKWebView, Linux WebKitGTK. The Python server runs in a thread
inside the app; no browser tab, no console window (the Windows build uses PyInstaller --windowed).
"""
from __future__ import annotations

import os

from . import __version__


def webview_available() -> bool:
    try:
        import webview  # noqa: F401
        return True
    except Exception:  # noqa: BLE001
        return False


def _open_window(webview, url: str):
    kwargs = {"width": 1300, "height": 860, "min_size": (980, 640), "background_color": "#101624", "text_select": True}
    try:
        return webview.create_window("Sable", url, **kwargs)
    except TypeError:
        # Older pywebview builds do not accept background_color / min_size as a tuple.
        return webview.create_window("Sable", url, width=1300, height=860, min_size=(980, 640))


def run_desktop(host: str = "127.0.0.1", port: int = 8765, data_dir=None) -> int:
    """Start the local server in this process and show it in a native window. Returns an exit code."""
    try:
        import webview
    except Exception:  # noqa: BLE001
        print("Sable desktop window needs the pywebview package.")
        print("Install it with:  pip install pywebview")
        print("Or start the plain server:  python app.py --web")
        return 1

    from .server import start_server

    httpd, ctx, url, thread = start_server(host=host, port=port, data_dir=data_dir, mode="desktop", open_browser=False)
    closed = {"done": False}

    def _shutdown():
        if closed["done"]:
            return
        closed["done"] = True
        try:
            ctx.stop()
        except Exception:  # noqa: BLE001
            pass
        try:
            httpd.shutdown()
        except Exception:  # noqa: BLE001
            pass
        try:
            httpd.server_close()
        except Exception:  # noqa: BLE001
            pass

    try:
        window = _open_window(webview, url)
        try:
            window.events.closed += lambda: _shutdown()
        except Exception:  # noqa: BLE001
            pass
        gui = (os.environ.get("SABLE_WEBVIEW_GUI") or "").strip() or None
        try:
            if gui:
                webview.start(gui=gui, private_mode=False)
            else:
                webview.start(private_mode=False)
        except TypeError:
            if gui:
                webview.start(gui=gui)
            else:
                webview.start()
        return 0
    except Exception as exc:  # noqa: BLE001
        print("Sable could not open the desktop window (%s: %s)." % (type(exc).__name__, str(exc)[:160]))
        print("Start the plain server instead:  python app.py --web")
        return 2
    finally:
        _shutdown()
        try:
            thread.join(timeout=2)
        except Exception:  # noqa: BLE001
            pass
