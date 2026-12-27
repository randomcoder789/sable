"""OS key store for Sable's API keys (standard library only).

The OpenRouter, HackerOne and Bugcrowd keys saved in Settings are kept in the operating system's credential store:
  - Windows: Credential Manager (CredWriteW / CredReadW / CredDeleteW)
  - macOS: Keychain (the built-in `security` tool)
  - Linux: Secret Service (`secret-tool`, or the `keyring` module when installed)
When no OS key store can be used (for example a headless Linux server), Sable falls back to a private JSON file in
the data folder that only the current user can read (mode 0600). Keys are never written to the SQLite database.
Environment variables (SABLE_OPENROUTER_KEY, SABLE_HACKERONE_TOKEN, SABLE_BUGCROWD_TOKEN and the documented
alternatives) still take priority over saved keys; see util.env_or_setting.
"""
from __future__ import annotations

import functools
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from .util import default_data_dir

KEYS = ("openrouter_key", "hackerone_token", "bugcrowd_token")
SERVICE = "Sable"
FALLBACK_FILE = "secrets.json"
LABELS = {
    "windows": "Windows Credential Manager",
    "macos": "macOS Keychain",
    "secret-service": "Linux Secret Service (secret-tool)",
    "keyring": "system keyring (Python keyring)",
    "file": "private file in the data folder (owner-only)",
}

_os_down = False
_cache: dict = {}


# =====================================================================
# Namespacing: the default data folder uses plain names; any other folder (test runs, extra profiles) gets a short
# hash so separate data folders never read or overwrite each other's keys.
# =====================================================================
def _profile(data_dir) -> str:
    try:
        here = Path(data_dir).expanduser().resolve()
        default = Path(default_data_dir()).expanduser().resolve()
    except Exception:  # noqa: BLE001
        return ""
    if here == default:
        return ""
    return hashlib.sha256(str(here).encode("utf-8")).hexdigest()[:8]


def _account(name: str, data_dir) -> str:
    prof = _profile(data_dir)
    return name + (":" + prof if prof else "")


def _service(data_dir) -> str:
    prof = _profile(data_dir)
    return SERVICE + (":" + prof if prof else "")


def _cache_key(data_dir, name: str) -> str:
    try:
        base = str(Path(data_dir).expanduser().resolve())
    except Exception:  # noqa: BLE001
        base = str(data_dir)
    return base + "|" + name


# =====================================================================
# Fallback: owner-only JSON file in the data folder
# =====================================================================
def fallback_path(data_dir) -> Path:
    return Path(data_dir) / FALLBACK_FILE


def _file_read(data_dir) -> dict:
    try:
        raw = json.loads(fallback_path(data_dir).read_text(encoding="utf-8"))
        return raw if isinstance(raw, dict) else {}
    except Exception:  # noqa: BLE001
        return {}


def _file_write(data_dir, data: dict) -> bool:
    p = fallback_path(data_dir)
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=p.name + ".", suffix=".tmp", dir=str(p.parent))
        try:
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                if data:
                    json.dump(data, f, ensure_ascii=False, separators=(",", ":"))
                else:
                    f.write("{}")
            os.replace(tmp, p)
        finally:
            if os.path.exists(tmp):
                try:
                    os.remove(tmp)
                except OSError:
                    pass
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
        return True
    except Exception:  # noqa: BLE001
        return False


def _file_delete(data_dir, name: str) -> None:
    data = _file_read(data_dir)
    if name in data:
        data.pop(name, None)
        _file_write(data_dir, data)


# =====================================================================
# Windows Credential Manager (ctypes, no extra packages)
# =====================================================================
def _win_api():
    import ctypes
    from ctypes import wintypes

    class CREDENTIALW(ctypes.Structure):
        _fields_ = [
            ("Flags", wintypes.DWORD), ("Type", wintypes.DWORD), ("TargetName", wintypes.LPWSTR), ("Comment", wintypes.LPWSTR),
            ("LastWritten", wintypes.FILETIME), ("CredentialBlobSize", wintypes.DWORD), ("CredentialBlob", ctypes.POINTER(ctypes.c_ubyte)),
            ("Persist", wintypes.DWORD), ("AttributeCount", wintypes.DWORD), ("Attributes", ctypes.c_void_p),
            ("TargetAlias", wintypes.LPWSTR), ("UserName", wintypes.LPWSTR),
        ]

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    advapi32.CredReadW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(ctypes.POINTER(CREDENTIALW))]
    advapi32.CredReadW.restype = wintypes.BOOL
    advapi32.CredWriteW.argtypes = [ctypes.POINTER(CREDENTIALW), wintypes.DWORD]
    advapi32.CredWriteW.restype = wintypes.BOOL
    advapi32.CredDeleteW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD]
    advapi32.CredDeleteW.restype = wintypes.BOOL
    advapi32.CredFree.argtypes = [ctypes.c_void_p]
    advapi32.CredFree.restype = None
    return ctypes, advapi32, CREDENTIALW


def _win_target(name: str, data_dir) -> str:
    return SERVICE + ":" + _account(name, data_dir)


def _win_get(name: str, data_dir) -> str:
    ctypes, advapi32, CREDENTIALW = _win_api()
    ptr = ctypes.POINTER(CREDENTIALW)()
    if not advapi32.CredReadW(_win_target(name, data_dir), 1, 0, ctypes.byref(ptr)):
        return ""
    try:
        cred = ptr.contents
        raw = ctypes.string_at(cred.CredentialBlob, cred.CredentialBlobSize) if cred.CredentialBlobSize else b""
        return raw.decode("utf-16-le", "replace")
    finally:
        advapi32.CredFree(ptr)


def _win_set(name: str, data_dir, value: str) -> bool:
    ctypes, advapi32, CREDENTIALW = _win_api()
    blob = str(value).encode("utf-16-le")
    buf = (ctypes.c_ubyte * max(1, len(blob))).from_buffer_copy(blob or b"\x00")
    cred = CREDENTIALW()
    cred.Flags = 0
    cred.Type = 1  # CRED_TYPE_GENERIC
    cred.TargetName = _win_target(name, data_dir)
    cred.Comment = "Sable API key"
    cred.CredentialBlobSize = len(blob)
    cred.CredentialBlob = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))
    cred.Persist = 2  # CRED_PERSIST_LOCAL_MACHINE
    cred.UserName = SERVICE
    return bool(advapi32.CredWriteW(ctypes.byref(cred), 0))


def _win_delete(name: str, data_dir) -> bool:
    ctypes, advapi32, CREDENTIALW = _win_api()
    return bool(advapi32.CredDeleteW(_win_target(name, data_dir), 1, 0))


# =====================================================================
# macOS Keychain (`security` tool)
# =====================================================================
def _mac_get(name: str, data_dir) -> str:
    res = subprocess.run(["security", "find-generic-password", "-a", _account(name, data_dir), "-s", SERVICE, "-w"],
                         capture_output=True, text=True, timeout=15)
    return res.stdout.rstrip("\r\n") if res.returncode == 0 else ""


def _mac_set(name: str, data_dir, value: str) -> bool:
    res = subprocess.run(["security", "add-generic-password", "-U", "-a", _account(name, data_dir), "-s", SERVICE, "-w", str(value)],
                         capture_output=True, text=True, timeout=15)
    return res.returncode == 0


def _mac_delete(name: str, data_dir) -> bool:
    res = subprocess.run(["security", "delete-generic-password", "-a", _account(name, data_dir), "-s", SERVICE],
                         capture_output=True, text=True, timeout=15)
    return res.returncode == 0


# =====================================================================
# Linux Secret Service (`secret-tool` from libsecret; the secret is passed on stdin)
# =====================================================================
def _ss_attrs(name: str, data_dir) -> list:
    attrs = ["service", SERVICE, "key", name]
    prof = _profile(data_dir)
    if prof:
        attrs += ["profile", prof]
    return attrs


def _ss_get(name: str, data_dir) -> str:
    res = subprocess.run(["secret-tool", "lookup"] + _ss_attrs(name, data_dir), capture_output=True, text=True, timeout=15)
    return res.stdout.rstrip("\r\n") if res.returncode == 0 else ""


def _ss_set(name: str, data_dir, value: str) -> bool:
    res = subprocess.run(["secret-tool", "store", "--label", f"{SERVICE} {name}"] + _ss_attrs(name, data_dir),
                         input=str(value), capture_output=True, text=True, timeout=15)
    return res.returncode == 0


def _ss_delete(name: str, data_dir) -> bool:
    res = subprocess.run(["secret-tool", "clear"] + _ss_attrs(name, data_dir), capture_output=True, text=True, timeout=15)
    return res.returncode == 0


# =====================================================================
# Optional Python `keyring` module when it is installed
# =====================================================================
def _kr_get(name: str, data_dir) -> str:
    import keyring

    return keyring.get_password(_service(data_dir), name) or ""


def _kr_set(name: str, data_dir, value: str) -> bool:
    import keyring

    keyring.set_password(_service(data_dir), name, str(value))
    return True


def _kr_delete(name: str, data_dir) -> bool:
    import keyring

    try:
        keyring.delete_password(_service(data_dir), name)
    except Exception:  # noqa: BLE001
        pass
    return True


_OS_BACKENDS = {"windows": (_win_get, _win_set, _win_delete), "macos": (_mac_get, _mac_set, _mac_delete),
                "secret-service": (_ss_get, _ss_set, _ss_delete), "keyring": (_kr_get, _kr_set, _kr_delete)}


@functools.lru_cache(maxsize=1)
def _detect() -> str:
    if sys.platform == "win32":
        return "windows" if hasattr(__import__("ctypes"), "WinDLL") else "file"
    if sys.platform == "darwin":
        return "macos" if shutil.which("security") else "file"
    if shutil.which("secret-tool"):
        return "secret-service"
    try:
        import keyring  # type: ignore  # noqa: F401
        return "keyring"
    except Exception:  # noqa: BLE001
        return "file"


def os_backend() -> str:
    """The OS key store for this platform: 'windows', 'macos', 'secret-service', 'keyring' or '' when none exists."""
    kind = _detect()
    return "" if kind == "file" else kind


def backend() -> str:
    """The store that is in use now: an OS key store, or 'file' for the owner-only fallback file."""
    kind = os_backend()
    if kind and not _os_down:
        return kind
    return "file"


def label() -> str:
    return LABELS.get(backend(), LABELS["file"])


def public_status() -> dict:
    b = backend()
    return {"backend": b, "label": LABELS.get(b, LABELS["file"]), "os": b != "file"}


def reset_cache() -> None:
    """Forget cached keys and backend detection (used by self-tests)."""
    global _os_down
    _cache.clear()
    _os_down = False
    _detect.cache_clear()


# =====================================================================
# Public helpers: read, save and delete one key by name (one of KEYS)
# =====================================================================
def get_secret(data_dir, name: str) -> str:
    """Read a saved key. Checks the OS key store first, then the fallback file."""
    global _os_down
    ck = _cache_key(data_dir, name)
    if ck in _cache:
        return _cache[ck]
    value = ""
    kind = os_backend()
    if kind and not _os_down:
        try:
            value = _OS_BACKENDS[kind][0](name, data_dir) or ""
        except Exception:  # noqa: BLE001
            _os_down = True
            value = ""
    if not value:
        value = str(_file_read(data_dir).get(name) or "")
    _cache[ck] = value
    return value


def set_secret(data_dir, name: str, value: str) -> str:
    """Save one key. Returns 'os' (OS key store), 'file' (owner-only fallback file) or '' when the save failed."""
    global _os_down
    value = str(value or "").strip()
    ck = _cache_key(data_dir, name)
    kind = os_backend()
    if kind and not _os_down:
        try:
            ok = bool(_OS_BACKENDS[kind][1](name, data_dir, value))
        except Exception:  # noqa: BLE001
            ok = False
        if ok:
            _file_delete(data_dir, name)
            _cache[ck] = value
            return "os"
        _os_down = True
    data = _file_read(data_dir)
    data[name] = value
    if not _file_write(data_dir, data):
        _cache.pop(ck, None)
        return ""
    _cache[ck] = value
    return "file"


def delete_secret(data_dir, name: str) -> None:
    """Remove one key from the OS key store and from the fallback file."""
    ck = _cache_key(data_dir, name)
    kind = os_backend()
    if kind and not _os_down:
        try:
            _OS_BACKENDS[kind][2](name, data_dir)
        except Exception:  # noqa: BLE001
            pass
    _file_delete(data_dir, name)
    _cache[ck] = ""
