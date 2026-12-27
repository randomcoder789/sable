"""Sable file inspection: signature scan, static triage, file integrity baseline.

Defensive and read-only. Files are never executed and never uploaded.
Only the local rule file and, optionally when the user supplies an abuse.ch
Auth-Key, the MalwareBazaar hash lookup are contacted.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import math
import os
import re
import struct
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from functools import lru_cache
from pathlib import Path

VERSION = "1.0"

# Standard, harmless antivirus test string (EICAR), used only in memory by selftest_eicar().
# It is assembled from parts at runtime so that the literal 68-byte string never sits on disk;
# antivirus products (rightly) quarantine files that contain it, including this app's own files.
_EICAR_PARTS = (
    "X5O!P%@AP[4\\PZX54(P^)7CC)7}$",
    "EICAR-STANDARD-",
    "ANTIVIRUS-TEST-FILE!$H+H*",
)
EICAR_STRING = "".join(_EICAR_PARTS)

RULES_FILE = Path(__file__).resolve().parent / "rules" / "file_rules.json"

MAX_SCAN_BYTES = 8 * 1024 * 1024          # bytes of one file matched against rules
MAX_SCAN_FILE_SIZE = 32 * 1024 * 1024     # larger files are skipped by scan_path
MAX_TRIAGE_READ = 40 * 1024 * 1024        # triage analyses at most the first 40 MB
MAX_HASH_BYTES = 100 * 1024 * 1024        # hashes cover at most the first 100 MB
MAX_FIM_HASH_SIZE = 25 * 1024 * 1024      # FIM records size only above this
MAX_FIM_CHECK_FILES = 20000

SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", "venv", ".venv", "dist", "build",
    ".next", "target", "vendor",
}
FIM_SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", "venv", ".venv", "dist", "build",
    ".next", "target",
}

EXEC_EXTS = {
    "exe", "scr", "com", "pif", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse",
    "wsf", "hta", "lnk", "jar", "msi",
}
DOC_EXTS = {
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png",
    "gif", "txt", "csv", "zip", "rar", "7z", "mp3", "mp4",
}
SCRIPT_EXTS = {
    "ps1", "psm1", "bat", "cmd", "sh", "bash", "zsh", "py", "js", "mjs", "vbs",
    "vbe", "php", "pl", "rb", "wsf", "hta",
}
FIM_EXEC_EXTS = EXEC_EXTS | {"dll", "sh", "py", "elf", "so"}

EXE_RULE = "exe"
NO_EXT = "no-extension"

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte (0.0 - 8.0)."""
    if not data:
        return 0.0
    n = len(data)
    counts = Counter(data)
    ent = 0.0
    for c in counts.values():
        p = c / n
        ent -= p * math.log2(p)
    return round(ent, 3)


def _printable(text: str) -> str:
    return "".join(ch if 32 <= ord(ch) < 127 else " " for ch in text)


def _sanitize_evidence(raw, limit: int = 160):
    if raw is None:
        return None
    text = _printable(str(raw))
    text = re.sub(r"\s+", " ", text).strip()
    if not text:
        return None
    if len(text) > limit:
        text = text[: limit - 3].rstrip() + "..."
    return text


def _finding(severity, title, detail, advice, mitre=None, evidence=None, **extra):
    f = {
        "severity": severity,
        "title": title,
        "detail": detail,
        "advice": advice,
        "mitre": mitre,
        "evidence": _sanitize_evidence(evidence),
    }
    f.update(extra)
    return f


# ---------------------------------------------------------------------------
# Rule loading and matching (YARA-style)
# ---------------------------------------------------------------------------

@lru_cache(maxsize=1)
def load_rules() -> list:
    """Load and compile the rule file. Bad rules are skipped, never raised."""
    try:
        raw = json.loads(RULES_FILE.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError):
        return []
    rules = []
    for rule in raw.get("rules", []) if isinstance(raw, dict) else []:
        compiled = []
        for s in rule.get("strings", []):
            try:
                if s.get("type") == "regex":
                    compiled.append({
                        "type": "regex",
                        "regex": re.compile(s["value"]),
                    })
                else:
                    value = s.get("value")
                    if not value and isinstance(s.get("parts"), list):
                        # Rules may store a string as parts so the whole string never sits on disk.
                        value = "".join(str(part) for part in s["parts"])
                    if not value:
                        continue
                    compiled.append({
                        "type": "text",
                        "value": value,
                        "nocase": bool(s.get("nocase", False)),
                    })
            except (KeyError, re.error, TypeError):
                continue
        if not compiled:
            continue
        r = dict(rule)
        r["_strings"] = compiled
        r["condition"] = rule.get("condition", "any")
        rules.append(r)
    return rules


def _rule_ranges(rule: dict, text: str, state: dict):
    """Return matched (start, end) ranges if the rule fires, else None."""
    strings = rule["_strings"]
    any_mode = rule.get("condition", "any") == "any"
    ranges = []
    for s in strings:
        if s["type"] == "text":
            needle = s["value"]
            if s["nocase"]:
                if "lower" not in state:
                    state["lower"] = text.lower()
                idx = state["lower"].find(needle.lower())
            else:
                idx = text.find(needle)
            if idx >= 0:
                ranges.append((idx, idx + len(needle)))
                if any_mode:
                    break
        else:
            m = s["regex"].search(text)
            if m:
                ranges.append((m.start(), m.end()))
                if any_mode:
                    break
    if not ranges:
        return None
    if not any_mode and len(ranges) < len(strings):
        return None
    return ranges


def _excerpt(text: str, start: int, end: int) -> str:
    n = len(text)
    start = max(0, min(start, n))
    end = max(start, min(end, n))
    a = max(0, start - 24)
    b = min(n, start + 110)
    raw = text[a:b]
    clean = re.sub(r"\s+", " ", _printable(raw)).strip()
    return clean


def scan_bytes(data: bytes, filename: str = "") -> list:
    """Match the YARA-style rules against up to 8 MB of bytes. Returns findings."""
    if not isinstance(data, (bytes, bytearray)):
        return []
    chunk = bytes(data[:MAX_SCAN_BYTES])
    text = chunk.decode("latin-1")
    state: dict = {}
    findings = []
    for rule in load_rules():
        ranges = _rule_ranges(rule, text, state)
        if not ranges:
            continue
        if rule.get("id") == "eicar_test_file":
            # Do not copy the test string into results, alerts or the local database.
            evidence = "EICAR standard test string matched (bytes are not displayed)"
        else:
            evidence = " | ".join(_excerpt(text, a, b) for a, b in ranges[:3])
        findings.append(_finding(
            rule.get("severity", "medium"),
            rule.get("name") or rule.get("id") or "Signature match",
            rule.get("description") or "A built-in signature rule matched.",
            rule.get("advice") or "Review the file. If you did not expect it, do not run it.",
            rule.get("mitre"),
            evidence,
            file=filename,
            rule=rule.get("id", "rule"),
            category="signature",
        ))
    return findings


# ---------------------------------------------------------------------------
# Path scanning
# ---------------------------------------------------------------------------

def _collect_files(root: Path, recursive: bool, skip_dirs: set, max_files: int):
    """Return (list_of_paths, truncated). Root must exist."""
    files = []
    truncated = False
    if root.is_file():
        return [root], False
    if recursive:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in skip_dirs)
            for fn in sorted(filenames):
                if len(files) >= max_files:
                    truncated = True
                    break
                files.append(Path(dirpath) / fn)
            if truncated:
                break
    else:
        try:
            names = sorted(os.listdir(root))
        except OSError:
            names = []
        for fn in names:
            fp = root / fn
            try:
                if not fp.is_file():
                    continue
            except OSError:
                continue
            if len(files) >= max_files:
                truncated = True
                break
            files.append(fp)
    return files, truncated


def _double_extension(name: str):
    """Return (previous_ext, final_ext) if the name has a disguised double extension."""
    parts = name.lower().split(".")
    if len(parts) < 3:
        return None
    final_ext = parts[-1]
    prev_ext = parts[-2]
    if final_ext in EXEC_EXTS and prev_ext in DOC_EXTS:
        return prev_ext, final_ext
    return None


def _double_extension_finding(name: str, rel: str):
    exts = _double_extension(name)
    if not exts:
        return None
    prev_ext, final_ext = exts
    return _finding(
        "medium",
        "Double file extension can hide an executable",
        f"'{name}' ends in '.{final_ext}' but looks like a '.{prev_ext}' file. Attackers use double extensions to make programs look like documents or media.",
        "Do not open it unless you trust the sender and expected this file. If it is unexpected, delete it and do not run it.",
        "T1036.007",
        name,
        file=rel,
        rule="double_extension",
        category="filename",
    )


def scan_path(path: str, recursive: bool = True, max_files: int = 2000) -> dict:
    """Scan a file or folder with the built-in signature rules and filename checks."""
    p = Path(str(path)).expanduser()
    try:
        exists = p.exists()
    except OSError:
        exists = False
    if not exists:
        return {"error": f"Path not found: {path}"}

    single = p.is_file()
    root = p if not single else p
    notes = []
    if single:
        files = [p]
        truncated = False
        base = p.parent
    else:
        files, truncated = _collect_files(p, recursive, SKIP_DIRS, max(1, int(max_files)))
        base = p

    scanned = 0
    skipped = 0
    findings = []
    size_skips = 0
    read_skips = 0
    for fp in files:
        try:
            rel = fp.name if single else fp.relative_to(base).as_posix()
        except ValueError:
            rel = fp.name
        try:
            size = fp.stat().st_size
        except OSError as exc:
            skipped += 1
            read_skips += 1
            if len(notes) < 8:
                notes.append(f"Could not read {rel}: {exc}")
            continue
        if size > MAX_SCAN_FILE_SIZE:
            skipped += 1
            size_skips += 1
            continue
        try:
            with open(fp, "rb") as fh:
                data = fh.read(MAX_SCAN_BYTES)
        except OSError as exc:
            skipped += 1
            read_skips += 1
            if len(notes) < 8:
                notes.append(f"Could not read {rel}: {exc}")
            continue
        scanned += 1
        findings.extend(scan_bytes(data, rel))
        dbl = _double_extension_finding(fp.name, rel)
        if dbl:
            findings.append(dbl)

    if truncated:
        notes.append(f"Scan stopped at the limit of {max_files} files; some files were not checked.")
    if size_skips:
        notes.append(f"{size_skips} file(s) larger than {MAX_SCAN_FILE_SIZE // (1024 * 1024)} MB were skipped.")
    if read_skips:
        notes.append(f"{read_skips} file(s) could not be read.")

    # Remove exact duplicates on (rule, file) and cap.
    seen = set()
    unique = []
    for f in findings:
        key = (f.get("rule"), f.get("file"), f.get("evidence"))
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)
    if len(unique) > 200:
        notes.append(f"{len(unique) - 200} additional finding(s) were omitted (showing the first 200).")
        unique = unique[:200]

    return {
        "target": str(path),
        "scanned_files": scanned,
        "skipped_files": skipped,
        "truncated": truncated,
        "findings": unique,
        "notes": notes,
    }


def selftest_eicar() -> dict:
    """Prove the signature engine works using the EICAR test string, in memory only."""
    findings = scan_bytes(EICAR_STRING.encode("ascii"), "eicar-selftest (in memory)")
    hit = any(f.get("rule") == "eicar_test_file" for f in findings)
    notes = [
        "This self-test used the standard, harmless EICAR antivirus test string in memory.",
        "No file was written and nothing was executed.",
    ]
    if hit:
        notes.append("The eicar_test_file rule fired as expected.")
    else:
        notes.append("The eicar_test_file rule did NOT fire. Check sable/rules/file_rules.json.")
    return {"findings": findings, "notes": notes}


# ---------------------------------------------------------------------------
# Static triage (never executes the file)
# ---------------------------------------------------------------------------

_TYPE_DETAILS = {
    "pe-exe": "Windows portable executable (PE)",
    "pe-other": "Windows MZ executable with an invalid or truncated PE header",
    "elf": "ELF executable or library (Linux/Unix)",
    "pdf": "PDF document",
    "zip": "ZIP archive (also DOCX, XLSX, JAR or APK)",
    "ole2": "OLE2 compound document (legacy Office file)",
    "rtf": "RTF document (can carry exploits and embedded objects)",
    "rar": "RAR archive",
    "7z": "7-Zip archive",
    "gzip": "GZIP compressed data",
    "image-png": "PNG image",
    "image-jpeg": "JPEG image",
    "image-gif": "GIF image",
    "image-webp": "WebP image",
    "script": "Script or plain-text code",
    "text": "Plain text",
    "binary": "Binary data (unknown format)",
}

_MACHINES = {
    0x014C: "x86", 0x8664: "x64", 0x01C0: "ARM", 0x01C4: "ARMv7",
    0xAA64: "ARM64", 0x0200: "Itanium",
}
_SUBSYSTEMS = {
    1: "native", 2: "Windows GUI", 3: "Windows console", 9: "Windows CE",
    10: "EFI application", 11: "EFI boot service driver", 12: "EFI runtime driver",
    16: "Windows boot application",
}

_SUSPICIOUS_APIS = {
    "CreateRemoteThread": "injection",
    "CreateRemoteThreadEx": "injection",
    "VirtualAllocEx": "injection",
    "WriteProcessMemory": "injection",
    "NtUnmapViewOfSection": "injection",
    "QueueUserAPC": "injection",
    "SetThreadContext": "injection",
    "ResumeThread": "injection",
    "SetWindowsHookEx": "keylog",
    "GetAsyncKeyState": "keylog",
    "GetKeyState": "keylog",
    "GetKeyboardState": "keylog",
    "URLDownloadToFile": "download",
    "InternetOpenUrl": "download",
    "InternetReadFile": "download",
    "WinExec": "exec",
    "ShellExecute": "exec",
    "CreateProcess": "exec",
    "IsDebuggerPresent": "evasion",
    "CheckRemoteDebuggerPresent": "evasion",
    "AdjustTokenPrivileges": "priv",
    "LookupPrivilegeValue": "priv",
    "OpenProcessToken": "priv",
    "CryptEncrypt": "ransom",
    "CryptGenKey": "ransom",
    "CryptAcquireContext": "ransom",
}

_URL_RE = re.compile(r"https?://[^\s\"'<>\)\]\}]{4,200}", re.IGNORECASE)
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,12}")
_BTC_LEGACY_RE = re.compile(r"\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b")
_BTC_BECH32_RE = re.compile(r"\bbc1[02-9ac-hj-np-z]{11,71}\b")
_ASCII_RUN_RE = re.compile(r"[\x20-\x7e]{6,}")

_COMMAND_KEYWORDS = (
    "powershell -enc", "powershell.exe -enc", "-encodedcommand", "frombase64string",
    "downloadstring", "cmd.exe /c", "schtasks /create", "schtasks.exe /create",
    "vssadmin delete shadows", "bcdedit", "wevtutil cl", "certutil -urlcache",
    "bitsadmin /transfer",
)


def _cstr(data: bytes, off, maxlen: int = 128) -> str:
    if off is None or off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off, min(len(data), off + maxlen))
    if end == -1:
        end = min(len(data), off + maxlen)
    raw = data[off:end]
    return "".join(chr(b) for b in raw if 32 <= b < 127)


def _detect_type(data: bytes, name: str) -> str:
    if len(data) >= 0x40 and data[:2] == b"MZ":
        e = struct.unpack_from("<I", data, 0x3C)[0]
        if e + 24 <= len(data) and data[e:e + 4] == b"PE\x00\x00":
            return "pe"
        return "mz-other"
    if data[:4] == b"\x7fELF":
        return "elf"
    if data[:5] == b"%PDF-":
        return "pdf"
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return "zip"
    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "ole2"
    if data[:5] == b"{\\rtf":
        return "rtf"
    if data[:7] == b"Rar!\x1a\x07\x00" or data[:8] == b"Rar!\x1a\x07\x01\x00":
        return "rar"
    if data[:6] == b"7z\xbc\xaf\x27\x1c":
        return "7z"
    if data[:2] == b"\x1f\x8b":
        return "gzip"
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "image-png"
    if data[:3] == b"\xff\xd8\xff":
        return "image-jpeg"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "image-gif"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image-webp"

    sample = data[:4096]
    if sample:
        text_bytes = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b < 127)
        ratio = text_bytes / len(sample)
    else:
        ratio = 0.0
    is_text = ratio >= 0.85 and b"\x00" not in sample[:512]
    ext = Path(name).suffix.lower().lstrip(".")
    if data[:2] == b"#!" or (is_text and ext in SCRIPT_EXTS):
        return "script"
    if is_text:
        return "text"
    return "binary"


def _parse_pe(data: bytes) -> dict:
    """Parse PE headers, sections and imports. Raises ValueError on invalid data."""
    n = len(data)
    if n < 0x40 or data[:2] != b"MZ":
        raise ValueError("Not an MZ file")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if e_lfanew + 24 > n or data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("PE signature not found")

    coff = e_lfanew + 4
    machine, nsec, timestamp, _sym_ptr, _nsym, opt_size, characteristics = struct.unpack_from(
        "<HHIIIHH", data, coff
    )
    opt = coff + 20
    if opt + 2 > n:
        raise ValueError("Optional header is truncated")
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic == 0x10B:
        is64, dd_off, nrva_off, min_opt = False, opt + 96, opt + 92, 96
    elif magic == 0x20B:
        is64, dd_off, nrva_off, min_opt = True, opt + 112, opt + 108, 112
    else:
        raise ValueError(f"Unknown optional header magic 0x{magic:x}")
    if opt_size < min_opt or opt + opt_size > n:
        raise ValueError("Optional header is out of bounds")

    entry_point = struct.unpack_from("<I", data, opt + 16)[0]
    size_of_headers = struct.unpack_from("<I", data, opt + 60)[0]
    subsystem = struct.unpack_from("<H", data, opt + 68)[0]
    nrva = struct.unpack_from("<I", data, nrva_off)[0]
    data_dirs = []
    for i in range(min(nrva, 16)):
        off = dd_off + i * 8
        if off + 8 > opt + opt_size or off + 8 > n:
            break
        data_dirs.append(struct.unpack_from("<II", data, off))

    # Compile timestamp
    timestamp_suspicious = False
    compile_time = None
    if timestamp == 0:
        timestamp_suspicious = True
    else:
        try:
            dt = datetime.datetime.fromtimestamp(timestamp, datetime.timezone.utc)
            compile_time = dt.strftime("%Y-%m-%dT%H:%M:%SZ")
            if dt > datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1):
                timestamp_suspicious = True
        except (OverflowError, OSError, ValueError):
            timestamp_suspicious = True

    # Sections
    sections = []
    sec_off = opt + opt_size
    for i in range(min(nsec, 96)):
        off = sec_off + i * 40
        if off + 40 > n:
            break
        raw_name = data[off:off + 8].split(b"\x00", 1)[0]
        name = "".join(chr(b) if 32 <= b < 127 else "." for b in raw_name) or f"section{i}"
        vsize, vaddr, rsize, rptr = struct.unpack_from("<IIII", data, off + 8)
        chars = struct.unpack_from("<I", data, off + 36)[0]
        if rptr < n and rsize:
            chunk = data[rptr:rptr + min(rsize, 2 * 1024 * 1024)]
        else:
            chunk = b""
        sections.append({
            "name": name,
            "virtual_address": vaddr,
            "virtual_size": vsize,
            "raw_size": rsize,
            "raw_ptr": rptr,
            "entropy": _entropy(chunk),
            "readable": bool(chars & 0x40000000),
            "writable": bool(chars & 0x80000000),
            "executable": bool(chars & 0x20000000),
        })

    def rva_to_off(rva):
        for s in sections:
            span = max(s["virtual_size"], s["raw_size"])
            if s["virtual_address"] <= rva < s["virtual_address"] + span:
                delta = rva - s["virtual_address"]
                if delta < s["raw_size"]:
                    off = s["raw_ptr"] + delta
                    if 0 <= off < n:
                        return off
                return None
        if rva < size_of_headers and rva < n:
            return rva
        return None

    # Imports (best effort, never fatal)
    imports = []
    imports_error = None
    imp_rva, imp_size = data_dirs[1] if len(data_dirs) > 1 else (0, 0)
    if imp_rva:
        try:
            off = rva_to_off(imp_rva)
            if off is None:
                raise ValueError("Import directory RVA is not mapped by any section")
            total_funcs = 0
            step = 8 if is64 else 4
            for _ in range(40):
                if off + 20 > n:
                    raise ValueError("Import descriptor is out of bounds")
                oft, _ts, _fwd, name_rva, ft = struct.unpack_from("<IIIII", data, off)
                if not (oft or name_rva or ft):
                    break
                noff = rva_to_off(name_rva) if name_rva else None
                dll = _cstr(data, noff, 128) if noff is not None else ""
                funcs = []
                thunk_rva = oft or ft
                toff = rva_to_off(thunk_rva) if thunk_rva else None
                if toff is not None:
                    for _j in range(200):
                        if toff + step > n or total_funcs >= 400:
                            break
                        if is64:
                            val = struct.unpack_from("<Q", data, toff)[0]
                            ordinal = bool(val & (1 << 63))
                            addr = val & 0x7FFFFFFFFFFFFFFF
                        else:
                            val = struct.unpack_from("<I", data, toff)[0]
                            ordinal = bool(val & 0x80000000)
                            addr = val & 0x7FFFFFFF
                        if val == 0:
                            break
                        if ordinal:
                            funcs.append(f"ordinal_{addr}")
                            total_funcs += 1
                        else:
                            foff = rva_to_off(addr)
                            if foff is not None and foff + 2 < n:
                                fn = _cstr(data, foff + 2, 96)
                                if fn:
                                    funcs.append(fn)
                                    total_funcs += 1
                        toff += step
                imports.append({"dll": dll, "functions": funcs[:60]})
                if total_funcs >= 400:
                    break
                off += 20
        except Exception as exc:  # noqa: BLE001 - keep triage robust on hostile files
            imports_error = str(exc)

    public_sections = [
        {k: v for k, v in s.items() if k not in ("raw_ptr", "virtual_address")}
        for s in sections
    ]
    return {
        "machine": f"0x{machine:04x}",
        "machine_name": _MACHINES.get(machine, "unknown"),
        "is_64bit": is64,
        "is_dll": bool(characteristics & 0x2000),
        "is_executable": bool(characteristics & 0x0002),
        "compile_time": compile_time,
        "timestamp_raw": timestamp,
        "timestamp_suspicious": timestamp_suspicious,
        "entry_point": f"0x{entry_point:x}",
        "subsystem": subsystem,
        "subsystem_name": _SUBSYSTEMS.get(subsystem, "unknown"),
        "sections": public_sections,
        "imports": imports,
        "imports_error": imports_error,
    }


def _pe_findings(pe: dict, filename: str) -> list:
    out = []
    if pe.get("timestamp_suspicious"):
        out.append(_finding(
            "low",
            "PE compile timestamp is zero or in the future",
            "The compile timestamp in the PE header is 0 or later than today. Legitimate compilers rarely produce this; timestamps are also easy to fake.",
            "Treat this as a weak signal only. Combine it with other results such as imports, signatures and the file's source.",
            None,
            f"timestamp_raw={pe.get('timestamp_raw')} compile_time={pe.get('compile_time')}",
            file=filename, rule="pe_timestamp", category="heuristic",
        ))
    for s in pe.get("sections", []):
        if s["entropy"] > 7.2 and s["raw_size"] >= 1024:
            out.append(_finding(
                "medium",
                "High-entropy section (possibly packed or encrypted)",
                f"Section '{s['name']}' has entropy {s['entropy']} of 8.0. Packed or encrypted code looks like this, but so do compressed resources and some protectors.",
                "Do not run the file unless you trust its source. Check its digital signature and scan it on a service you trust if needed.",
                "T1027",
                f"section={s['name']} entropy={s['entropy']} raw_size={s['raw_size']}",
                file=filename, rule="pe_high_entropy_section", category="heuristic",
            ))
        if s["writable"] and s["executable"]:
            out.append(_finding(
                "medium",
                "Writable and executable PE section",
                f"Section '{s['name']}' is marked writable and executable. Self-modifying or unpacking code uses this, and so do some older compilers and protectors.",
                "Review the file's source and signature. Do not run it if it arrived unexpectedly.",
                "T1027",
                f"section={s['name']} flags=W+X raw_size={s['raw_size']}",
                file=filename, rule="pe_wx_section", category="heuristic",
            ))

    matched = []
    for imp in pe.get("imports", []):
        for fn in imp.get("functions", []):
            base = fn
            if fn.endswith(("A", "W")) and fn[:-1] in _SUSPICIOUS_APIS:
                base = fn[:-1]
            if base in _SUSPICIOUS_APIS and base not in matched:
                matched.append(base)
    if matched:
        matched_set = set(matched)
        categories = {_SUSPICIOUS_APIS[m] for m in matched}
        strong = (
            {"VirtualAllocEx", "WriteProcessMemory"} <= matched_set
            or {"SetWindowsHookEx", "GetAsyncKeyState"} <= matched_set
            or {"CreateRemoteThread", "VirtualAllocEx"} <= matched_set
        )
        if len(matched) >= 3:
            severity = "high"
            title = "Suspicious Windows API combination in imports"
            advice = "Do not run this file unless you trust it and know why it uses these APIs. If it arrived by email, chat or an unknown download, delete it."
        elif strong:
            severity = "medium"
            title = "Strong suspicious API pair in imports"
            advice = "These APIs are common in process injection and keyloggers. Confirm the file is signed and from a trusted source before you run it."
        else:
            severity = "low"
            title = "Notable Windows API imports (review)"
            advice = "Many legitimate programs import these functions. Treat this as a weak signal and check the file's source and signature."
        if "injection" in categories:
            mitre = "T1055"
        elif "keylog" in categories:
            mitre = "T1056.001"
        elif "download" in categories:
            mitre = "T1105"
        else:
            mitre = None
        out.append(_finding(
            severity, title,
            f"The import table calls {len(matched)} API(s) that malware often uses: {', '.join(matched)}.",
            advice, mitre, ", ".join(matched),
            file=filename, rule="pe_suspicious_imports", category="heuristic",
        ))
    return out


def _hash_file(path: Path, max_bytes: int = MAX_HASH_BYTES):
    """Return (hashes dict, bytes_hashed, truncated). May raise OSError."""
    md5 = hashlib.md5()
    sha1 = hashlib.sha1()
    sha256 = hashlib.sha256()
    total = 0
    truncated = False
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            if total + len(chunk) > max_bytes:
                chunk = chunk[: max_bytes - total]
                truncated = True
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
            total += len(chunk)
            if truncated:
                break
    return {"md5": md5.hexdigest(), "sha1": sha1.hexdigest(), "sha256": sha256.hexdigest()}, total, truncated


def _extract_indicators(strings: list) -> dict:
    urls, ips, emails, wallets, commands, registry = [], [], [], [], [], []
    ip_seen, url_seen, email_seen, wallet_seen = set(), set(), set(), set()

    def add(bucket, seen, value, cap):
        value = value.strip().strip(".,;:!?")
        if not value or value in seen:
            return
        seen.add(value)
        if len(bucket) < cap:
            bucket.append(value)

    for s in strings:
        for m in _URL_RE.finditer(s):
            add(urls, url_seen, m.group(0), 30)
        for m in _IPV4_RE.finditer(s):
            ip = m.group(0)
            try:
                if all(0 <= int(o) <= 255 for o in ip.split(".")) and ip not in ("0.0.0.0", "255.255.255.255"):
                    add(ips, ip_seen, ip, 30)
            except ValueError:
                pass
        for m in _EMAIL_RE.finditer(s):
            add(emails, email_seen, m.group(0), 15)
        for rx in (_BTC_LEGACY_RE, _BTC_BECH32_RE):
            for m in rx.finditer(s):
                add(wallets, wallet_seen, m.group(0), 10)
        low = s.lower()
        for kw in _COMMAND_KEYWORDS:
            if kw in low and len(commands) < 20:
                entry = s.strip()[:140]
                if entry not in commands:
                    commands.append(entry)
                break
        if "currentversion\\run" in low and len(registry) < 10:
            entry = s.strip()[:140]
            if entry not in registry:
                registry.append(entry)
    return {
        "urls": urls,
        "ips": ips,
        "emails": emails,
        "wallet_addresses": wallets,
        "commands": commands,
        "registry": registry,
    }


def _malwarebazaar_lookup(sha256: str, api_key: str, timeout: float = 12.0) -> dict:
    """Look up a SHA-256 hash with the free MalwareBazaar API. Never uploads a file."""
    url = "https://mb-api.abuse.ch/api/v1/"
    body = urllib.parse.urlencode({"query": "get_info", "hash": sha256}).encode("ascii")
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "Auth-Key": api_key,
        "Content-Type": "application/x-www-form-urlencoded",
        "User-Agent": "Sable/1.0 (local security app)",
    })
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read(4 * 1024 * 1024).decode("utf-8", "replace"))
    except urllib.error.HTTPError as exc:
        return {"found": None, "error": f"HTTP {exc.code} from MalwareBazaar (is your abuse.ch Auth-Key valid?)"}
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        reason = getattr(exc, "reason", exc)
        return {"found": None, "error": f"Could not reach MalwareBazaar: {reason}"}
    except ValueError:
        return {"found": None, "error": "MalwareBazaar returned a response that was not valid JSON"}

    status = payload.get("query_status") if isinstance(payload, dict) else None
    if status == "ok" and isinstance(payload.get("data"), list) and payload["data"]:
        rec = payload["data"][0] if isinstance(payload["data"][0], dict) else {}
        return {
            "found": True,
            "signature": rec.get("signature"),
            "file_type": rec.get("file_type"),
            "tags": rec.get("tags"),
            "first_seen": rec.get("first_seen"),
            "reporter": rec.get("reporter"),
            "delivery": rec.get("delivery"),
        }
    if status == "hash_not_found":
        return {"found": False, "note": "No record in MalwareBazaar. This does not prove the file is clean."}
    if status == "illegal_auth_key":
        return {"found": None, "error": "MalwareBazaar rejected the abuse.ch Auth-Key"}
    return {"found": None, "error": f"Unexpected MalwareBazaar response: {status!r}"}


def triage_file(path: str, abusech_key: str | None = None, timeout: float = 12.0) -> dict:
    """Static triage of one file. The file is never executed and never uploaded."""
    p = Path(str(path)).expanduser()
    notes = []
    try:
        st = p.stat()
    except OSError:
        return {"error": f"File not found: {path}"}
    if not p.is_file():
        return {"error": f"Not a file: {path}"}

    name = p.name
    size = st.st_size
    findings = []

    try:
        hashes, hashed_bytes, hash_truncated = _hash_file(p)
    except OSError as exc:
        return {"error": f"Could not read file: {exc}"}
    if hash_truncated:
        notes.append("File is larger than 100 MB: hashes cover the first 100 MB only.")

    try:
        with open(p, "rb") as fh:
            analysis = fh.read(MAX_TRIAGE_READ)
    except OSError as exc:
        return {"error": f"Could not read file: {exc}"}
    if size > MAX_TRIAGE_READ:
        notes.append("File is larger than 40 MB: analysis covers the first 40 MB only.")

    raw_type = _detect_type(analysis, name)
    pe = None
    if raw_type == "pe":
        try:
            pe = _parse_pe(analysis)
            ftype = "pe-exe"
            type_detail = (
                f"Windows {'DLL' if pe['is_dll'] else 'executable'} "
                f"({'PE32+' if pe['is_64bit'] else 'PE32'}, {pe['machine_name']}"
                f"{', ' + pe['subsystem_name'] + ' subsystem' if pe['subsystem_name'] != 'unknown' else ''})"
            )
        except Exception as exc:  # noqa: BLE001 - hostile input must not break triage
            ftype = "pe-other"
            pe = None
            type_detail = _TYPE_DETAILS["pe-other"]
            notes.append(f"PE header could not be fully parsed: {exc}")
    elif raw_type == "mz-other":
        ftype = "pe-other"
        type_detail = _TYPE_DETAILS["pe-other"]
    else:
        ftype = raw_type
        type_detail = _TYPE_DETAILS.get(ftype, ftype)

    # Overall entropy (first 1 MB). High entropy is normal for compressed/media formats.
    overall_entropy = _entropy(analysis[: 1024 * 1024])
    if ftype in ("pe-exe", "pe-other", "elf", "binary", "script", "text"):
        if overall_entropy > 7.2:
            findings.append(_finding(
                "low",
                "High overall entropy (packed, encrypted or compressed data)",
                f"The first part of the file has entropy {overall_entropy} of 8.0. Packed, encrypted or compressed content looks like this; it is not proof of malware by itself.",
                "Use the other results together: signature matches, imports, indicators and where the file came from.",
                "T1027", f"entropy={overall_entropy}",
                file=name, rule="high_entropy", category="heuristic",
            ))

    if pe is not None:
        findings.extend(_pe_findings(pe, name))

    # Signature findings on the analysed bytes.
    yara_findings = scan_bytes(analysis, name)
    findings.extend(yara_findings)

    # Strings and indicators from up to 2 MB.
    text = analysis[: 2 * 1024 * 1024].decode("latin-1")
    strings = []
    seen = set()
    for m in _ASCII_RUN_RE.finditer(text):
        s = m.group(0).strip()
        if len(s) < 6 or s in seen:
            continue
        seen.add(s)
        strings.append(s)
        if len(strings) >= 600:
            break
    indicators = _extract_indicators(strings)

    # Optional hash reputation lookup.
    malwarebazaar = None
    if abusech_key:
        malwarebazaar = _malwarebazaar_lookup(hashes["sha256"], abusech_key, timeout)
        if malwarebazaar.get("found") is True:
            family = malwarebazaar.get("signature") or "unknown family"
            detail_parts = [f"MalwareBazaar lists this SHA-256 as a known malware sample (signature: {family})."]
            if malwarebazaar.get("file_type"):
                detail_parts.append(f"File type: {malwarebazaar['file_type']}.")
            if malwarebazaar.get("first_seen"):
                detail_parts.append(f"First seen: {malwarebazaar['first_seen']}.")
            findings.append(_finding(
                "high",
                f"File hash is a known malware sample in MalwareBazaar ({family})",
                " ".join(detail_parts),
                "Do not run this file. Quarantine or delete it, and check how it arrived on this machine.",
                None, family,
                file=name, rule="malwarebazaar_known_malware", category="malwarebazaar",
            ))
        elif malwarebazaar.get("found") is False:
            notes.append(malwarebazaar.get("note", "No record in MalwareBazaar. This does not prove the file is clean."))
        else:
            notes.append("MalwareBazaar lookup failed: " + str(malwarebazaar.get("error", "unknown error")))
    else:
        notes.append("Add a free abuse.ch Auth-Key in Settings to look up file hashes on MalwareBazaar.")

    # Overall risk rating.
    sevs = {f.get("severity") for f in findings}
    if sevs & {"critical", "high"}:
        risk = "high"
    elif "medium" in sevs:
        risk = "medium"
    else:
        risk = "low"
    notes.append("Static triage only. The file was not executed or uploaded.")
    notes.append("A low risk rating does not prove the file is safe.")

    return {
        "target": str(path),
        "file_name": name,
        "size": size,
        "hashes": hashes,
        "type": ftype,
        "type_detail": type_detail,
        "entropy": overall_entropy,
        "pe": pe,
        "yara": {"findings": yara_findings},
        "strings_sample": strings[:40],
        "indicators": indicators,
        "findings": findings,
        "risk": risk,
        "malwarebazaar": malwarebazaar,
        "notes": notes,
    }


# ---------------------------------------------------------------------------
# File integrity monitoring (baseline and compare)
# ---------------------------------------------------------------------------

def _fim_collect(root: Path, single: bool, max_files: int):
    """Return (entries [(rel, Path)], truncated, notes). entries is None on error."""
    notes = []
    truncated = False
    entries = []
    if single:
        try:
            if root.is_file():
                entries.append((root.name, root))
        except OSError:
            pass
        return entries, truncated, notes
    if not root.is_dir():
        return None, truncated, notes
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in FIM_SKIP_DIRS)
        for fn in sorted(filenames):
            if len(entries) >= max_files:
                truncated = True
                break
            fp = Path(dirpath) / fn
            try:
                rel = fp.relative_to(root).as_posix()
            except ValueError:
                rel = fn
            entries.append((rel, fp))
        if truncated:
            break
    return entries, truncated, notes


def _fim_hash_file(fp: Path):
    """Return (sha256|None, size|None, note|None)."""
    try:
        st = fp.stat()
    except OSError as exc:
        return None, None, f"Could not stat {fp.name}: {exc}"
    if st.st_size > MAX_FIM_HASH_SIZE:
        return None, st.st_size, None
    h = hashlib.sha256()
    try:
        with open(fp, "rb") as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                h.update(chunk)
    except OSError as exc:
        return None, st.st_size, f"Could not read {fp.name}: {exc}"
    return h.hexdigest(), st.st_size, None


def fim_baseline(path: str, max_files: int = 3000) -> dict:
    """Create a file-integrity baseline (SHA-256 and size) for a file or folder."""
    p = Path(str(path)).expanduser()
    try:
        exists = p.exists()
    except OSError:
        exists = False
    if not exists:
        return {"error": f"Path not found: {path}"}
    try:
        resolved = p.resolve()
    except OSError:
        resolved = p.absolute()
    single = resolved.is_file()

    entries, truncated, notes = _fim_collect(resolved, single, max(1, int(max_files)))
    if entries is None:
        return {"error": f"Path not found: {path}"}

    files = {}
    large = 0
    errors = 0
    for rel, fp in entries:
        sha, size, note = _fim_hash_file(fp)
        if size is None:
            errors += 1
            if len(notes) < 8 and note:
                notes.append(note)
            continue
        if sha is None:
            large += 1
        files[rel] = {"sha256": sha, "size": size}

    if truncated:
        notes.append(f"Baseline stopped at the limit of {max_files} files; some files are not covered.")
    if large:
        notes.append(f"{large} file(s) larger than 25 MB were recorded by size only.")
    if errors:
        notes.append(f"{errors} file(s) could not be read and are not covered.")

    return {
        "path": str(resolved),
        "created_at": _now_iso(),
        "single_file": single,
        "files": files,
        "truncated": truncated,
        "notes": notes,
    }


def fim_check(baseline: dict) -> dict:
    """Compare the current state of the baseline path with a stored baseline."""
    if not isinstance(baseline, dict) or not baseline.get("path") or not isinstance(baseline.get("files"), dict):
        return {"error": "Invalid baseline data."}
    root = Path(str(baseline["path"]))
    try:
        exists = root.exists()
    except OSError:
        exists = False
    if not exists:
        return {"error": f"Baseline path no longer exists: {baseline['path']}"}

    single = bool(baseline.get("single_file")) or root.is_file()
    entries, truncated, notes = _fim_collect(root, single, MAX_FIM_CHECK_FILES)
    if entries is None:
        return {"error": f"Baseline path is not a folder or file: {baseline['path']}"}

    current = {}
    errors = 0
    for rel, fp in entries:
        sha, size, note = _fim_hash_file(fp)
        if size is None:
            errors += 1
            if len(notes) < 8 and note:
                notes.append(note)
            continue
        current[rel] = {"sha256": sha, "size": size}
    if truncated:
        notes.append(f"Folder has more than {MAX_FIM_CHECK_FILES} files; comparison covers the first {MAX_FIM_CHECK_FILES}.")
    if errors:
        notes.append(f"{errors} file(s) could not be read during this check.")

    before = baseline["files"]
    before_keys = set(before.keys())
    current_keys = set(current.keys())
    added = sorted(current_keys - before_keys)
    removed = sorted(before_keys - current_keys)
    modified = []
    unchanged = 0
    for rel in sorted(before_keys & current_keys):
        b = before[rel] if isinstance(before[rel], dict) else {}
        c = current[rel]
        b_sha, c_sha = b.get("sha256"), c.get("sha256")
        if b_sha and c_sha:
            changed = b_sha != c_sha
        else:
            changed = b.get("size") != c.get("size")
        if changed:
            modified.append({"path": rel, "before": b_sha, "after": c_sha})
        else:
            unchanged += 1

    findings = []
    for m in modified:
        rel = m["path"]
        findings.append(_finding(
            "medium",
            f"File changed since baseline: {rel}",
            f"'{rel}' has different content from the saved baseline. Content change: {str(m['before'])[:12]}... -> {str(m['after'])[:12]}...",
            "Check whether you or an app made this change. If not, investigate the file and restore it from a known-good copy.",
            "T1565", rel,
            file=rel, rule="fim_modified", category="integrity",
        ))
    for rel in added:
        ext = Path(rel).suffix.lower().lstrip(".")
        is_exec = ext in FIM_EXEC_EXTS
        findings.append(_finding(
            "medium" if is_exec else "low",
            f"New file since baseline: {rel}",
            f"'{rel}' appeared in the monitored folder after the baseline was saved." + (" It has an executable or script extension." if is_exec else ""),
            "Confirm that you expected this new file. If you did not add it, check what created it before you open it.",
            None, rel,
            file=rel, rule="fim_added", category="integrity",
        ))
    for rel in removed:
        findings.append(_finding(
            "info",
            f"File removed since baseline: {rel}",
            f"'{rel}' was in the baseline but is no longer in the folder.",
            "Confirm that you or an app removed this file. If not, find out what removed it.",
            None, rel,
            file=rel, rule="fim_removed", category="integrity",
        ))

    if len(findings) > 100:
        omitted = len(findings) - 100
        findings = findings[:100]
        notes.append(f"{omitted} additional change(s) were omitted from the finding list.")

    return {
        "path": baseline["path"],
        "checked_at": _now_iso(),
        "added": added,
        "removed": removed,
        "modified": modified,
        "unchanged": unchanged,
        "findings": findings,
        "notes": notes,
    }
