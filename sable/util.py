"""Shared helpers for Sable (stdlib only)."""
from __future__ import annotations

import datetime as _dt
import gzip
import hashlib
import html
import json
import math
import os
import re
import socket
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

USER_AGENT = "Sable/1.0 (local defensive security desk)"
SEV_ORDER = ["critical", "high", "medium", "low", "info"]
SEV_RANK = {s: len(SEV_ORDER) - i for i, s in enumerate(SEV_ORDER)}
DEFAULT_SETTINGS = {
    "ollama_url": "http://127.0.0.1:11434",
    "ollama_model": "",
    "abusech_key": "",
    "otx_key": "",
    "nvd_key": "",
    "hackerone_user": "",
    "hackerone_token": "",
    "bugcrowd_token": "",
    "bugcrowd_region": "us",
    "openrouter_key": "",
    "openrouter_model": "",
    "refresh_minutes": 30,
}


def utc_now() -> _dt.datetime:
    return _dt.datetime.now(_dt.timezone.utc)


def now_iso() -> str:
    return utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")


def iso_from_dt(dt: _dt.datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=_dt.timezone.utc)
    return dt.astimezone(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(value) -> _dt.datetime | None:
    if not value:
        return None
    try:
        s = str(value).strip().replace("Z", "+00:00")
        dt = _dt.datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=_dt.timezone.utc)
        return dt.astimezone(_dt.timezone.utc)
    except Exception:
        return None


def age_seconds(iso: str | None) -> float | None:
    dt = parse_iso(iso)
    if not dt:
        return None
    return max(0.0, (utc_now() - dt).total_seconds())


def http_request(url, method="GET", headers=None, data=None, timeout=20, max_bytes=25 * 1024 * 1024) -> bytes:
    """Small urllib wrapper. Raises RuntimeError with a short, safe message (never includes the URL, which may hold a key)."""
    hdrs = {"User-Agent": USER_AGENT, "Accept": "*/*"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, method=method, headers=hdrs)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raw = raw[:max_bytes]
            if (resp.headers.get("Content-Encoding") or "").lower() == "gzip":
                try:
                    raw = gzip.decompress(raw)[: max_bytes * 3]
                except Exception:
                    pass
            return raw
    except urllib.error.HTTPError as exc:
        raise RuntimeError(f"HTTP {exc.code} {exc.reason}") from None
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Network error: {exc.reason}") from None
    except (TimeoutError, socket.timeout):
        raise RuntimeError("Request timed out") from None
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(f"Request failed: {type(exc).__name__}") from None


def http_post_form(url, fields: dict, headers=None, timeout=15) -> bytes:
    import urllib.parse

    body = urllib.parse.urlencode(fields).encode("utf-8")
    hdrs = {"Content-Type": "application/x-www-form-urlencoded"}
    if headers:
        hdrs.update(headers)
    return http_request(url, method="POST", headers=hdrs, data=body, timeout=timeout)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def sha1_short(*parts) -> str:
    return hashlib.sha1("|".join(str(p or "") for p in parts).encode("utf-8", "replace")).hexdigest()[:24]


def truncate(text, limit: int = 300, ellipsis: str = "...") -> str:
    s = "" if text is None else str(text)
    s = re.sub(r"\s+", " ", s).strip()
    if len(s) <= limit:
        return s
    return s[: max(0, limit - len(ellipsis))].rstrip() + ellipsis


def strip_html(text) -> str:
    s = "" if text is None else str(text)
    s = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", s)
    s = re.sub(r"(?s)<[^>]+>", " ", s)
    s = html.unescape(s)
    return re.sub(r"\s+", " ", s).strip()


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def json_load(path, default=None):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def json_save_atomic(path, obj) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=p.name + ".", suffix=".tmp", dir=str(p.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, separators=(",", ":"))
        os.replace(tmp, p)
    finally:
        if os.path.exists(tmp):
            try:
                os.remove(tmp)
            except OSError:
                pass


def mask_secret(value: str | None) -> str:
    if not value:
        return ""
    s = str(value)
    if len(s) <= 6:
        return "*" * len(s)
    return f"{'*' * 6}{s[-4:]}"


def env_or_setting(settings: dict, key: str) -> str:
    """Environment variables take priority: SABLE_<KEY> or the documented names."""
    env_names = {
        "abusech_key": ("SABLE_ABUSECH_KEY", "ABUSECH_AUTH_KEY"),
        "otx_key": ("SABLE_OTX_KEY", "OTX_API_KEY"),
        "nvd_key": ("SABLE_NVD_KEY", "NVD_API_KEY"),
        "ollama_url": ("SABLE_OLLAMA_URL",),
        "ollama_model": ("SABLE_OLLAMA_MODEL",),
        "hackerone_user": ("SABLE_HACKERONE_USER",),
        "hackerone_token": ("SABLE_HACKERONE_TOKEN", "HACKERONE_API_TOKEN"),
        "bugcrowd_token": ("SABLE_BUGCROWD_TOKEN",),
        "bugcrowd_region": ("SABLE_BUGCROWD_REGION",),
        "openrouter_key": ("SABLE_OPENROUTER_KEY", "OPENROUTER_API_KEY"),
        "openrouter_model": ("SABLE_OPENROUTER_MODEL",),
    }.get(key, (f"SABLE_{key.upper()}",))
    for name in env_names:
        val = os.environ.get(name)
        if val:
            return val.strip()
    return str((settings or {}).get(key) or "").strip()


def env_locked(key: str) -> str | None:
    env_names = {
        "abusech_key": ("SABLE_ABUSECH_KEY", "ABUSECH_AUTH_KEY"),
        "otx_key": ("SABLE_OTX_KEY", "OTX_API_KEY"),
        "nvd_key": ("SABLE_NVD_KEY", "NVD_API_KEY"),
        "hackerone_user": ("SABLE_HACKERONE_USER",),
        "hackerone_token": ("SABLE_HACKERONE_TOKEN", "HACKERONE_API_TOKEN"),
        "bugcrowd_token": ("SABLE_BUGCROWD_TOKEN",),
        "bugcrowd_region": ("SABLE_BUGCROWD_REGION",),
        "openrouter_key": ("SABLE_OPENROUTER_KEY", "OPENROUTER_API_KEY"),
        "openrouter_model": ("SABLE_OPENROUTER_MODEL",),
    }.get(key, ())
    for name in env_names:
        if os.environ.get(name):
            return name
    return None


def default_data_dir(root_dir=None) -> str:
    """Writable data folder. Frozen desktop builds keep data in the user profile, never in the temp bundle."""
    env = os.environ.get("SABLE_DATA_DIR")
    if env:
        return env
    if getattr(sys, "frozen", False):
        if os.name == "nt":
            base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
            return str(Path(base) / "Sable" / "data")
        if sys.platform == "darwin":
            return str(Path.home() / "Library" / "Application Support" / "Sable" / "data")
        return str(Path(os.environ.get("XDG_DATA_HOME") or (Path.home() / ".local" / "share")) / "sable" / "data")
    return str(Path(root_dir or Path(__file__).resolve().parent.parent) / "data")


def is_local_url(url: str) -> bool:
    """True only for http(s) URLs on localhost, loopback or private/LAN addresses."""
    import ipaddress
    import urllib.parse

    try:
        u = urllib.parse.urlsplit((url or "").strip())
        if u.scheme not in ("http", "https") or not u.hostname:
            return False
        host = u.hostname.lower()
        if host in ("localhost", "127.0.0.1", "::1", "0.0.0.0"):
            return True
        try:
            ip = ipaddress.ip_address(host)
            return bool(ip.is_loopback or ip.is_private or ip.is_link_local)
        except ValueError:
            return False
    except Exception:
        return False


def summarize_findings(findings, limit: int = 4) -> str:
    """One-line summary like '1 high, 2 medium: title1; title2'."""
    if not findings:
        return "No findings"
    counts = {}
    for f in findings:
        sev = (f or {}).get("severity", "info")
        counts[sev] = counts.get(sev, 0) + 1
    parts = [f"{counts[s]} {s}" for s in SEV_ORDER if counts.get(s)]
    top = [str(f.get("title", "")) for f in findings[:limit] if f.get("title")]
    head = ", ".join(parts)
    return head + (": " + "; ".join(top) if top else "")
