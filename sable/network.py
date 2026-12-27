"""Sable network module: live socket snapshot and offline packet-capture inspection.

Defensive and read-only.  ``get_connections`` reads the local OS socket table
(``ss`` / ``netstat`` / ``lsof``).  ``analyze_pcap`` decodes pcap or pcapng
bytes in pure Python and applies Zeek/Suricata-style heuristics.  Nothing in
this module sends packets, probes hosts, downloads data or executes captures.

Finding schema shared by all Sable modules::

    {"severity": "critical"|"high"|"medium"|"low"|"info",
     "title": str, "detail": str, "advice": str,
     "mitre": str|None, "evidence": str|None}
"""
from __future__ import annotations

import csv
import io
import locale
import math
import platform
import re
import shutil
import socket
import struct
import subprocess
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any, Iterable, Iterator, Optional

Finding = dict[str, Any]

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

BACKDOOR_PORTS: frozenset[int] = frozenset({4444, 1337, 31337, 6667, 6666})
RISKY_LISTEN_HIGH = {23: "Telnet", 445: "SMB", 3389: "RDP", 5900: "VNC", 2375: "Docker API"}
RISKY_LISTEN_MEDIUM = {
    21: "FTP",
    135: "MSRPC",
    139: "NetBIOS",
    1433: "MSSQL",
    1521: "Oracle DB",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    9200: "Elasticsearch",
    11211: "Memcached",
    27017: "MongoDB",
}
RISKY_LISTEN_PORTS = {**RISKY_LISTEN_HIGH, **RISKY_LISTEN_MEDIUM}
WILDCARD_ADDRS = {"0.0.0.0", "::", "*", "[::]", ""}

PLAINTEXT_PROTOCOLS = {21: "FTP", 23: "Telnet", 110: "POP3", 143: "IMAP"}
EXECUTABLE_EXTENSIONS = (
    ".exe",
    ".scr",
    ".msi",
    ".ps1",
    ".hta",
    ".vbs",
    ".bat",
    ".cmd",
    ".dll",
)
WEB_SCANNER_RE = re.compile(
    r"sqlmap|nikto|\bnmap\b|masscan|nuclei|zgrab|acunetix|wpscan|dirbuster|gobuster",
    re.IGNORECASE,
)
HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"OPTIONS ", b"PATCH ", b"DELETE ", b"TRACE ", b"CONNECT ")
_HTTP_METHOD_WORDS = {"GET", "POST", "PUT", "HEAD", "OPTIONS", "PATCH", "DELETE", "TRACE", "CONNECT"}
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------


def _finding(
    severity: str,
    title: str,
    detail: str,
    advice: str,
    mitre: Optional[str] = None,
    evidence: Optional[str] = None,
) -> Finding:
    return {
        "severity": severity,
        "title": title,
        "detail": detail,
        "advice": advice,
        "mitre": mitre,
        "evidence": _clip(evidence) if evidence is not None else None,
    }


def _clip(text: Any, limit: int = 300) -> str:
    value = str(text).replace("\r", " ").replace("\n", " ").strip()
    if len(value) > limit:
        return value[: limit - 3].rstrip() + "..."
    return value


def _decode(raw: bytes) -> str:
    if not raw:
        return ""
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        enc = locale.getpreferredencoding(False) or "utf-8"
        try:
            return raw.decode(enc, errors="replace")
        except (LookupError, UnicodeDecodeError):
            return raw.decode("utf-8", errors="replace")


def _run_cmd(args: list[str], timeout: int = 12) -> tuple[Optional[str], Optional[str]]:
    """Run a local read-only OS command. Returns (stdout, error)."""
    try:
        proc = subprocess.run(
            args,
            shell=False,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return None, f"{args[0]} not found"
    except subprocess.TimeoutExpired:
        return None, f"{args[0]} timed out after {timeout}s"
    except OSError as exc:
        return None, f"{args[0]} failed: {exc}"
    text = _decode(proc.stdout)
    if proc.returncode != 0 and not text.strip():
        return None, f"{args[0]} exited with code {proc.returncode}: {_decode(proc.stderr).strip()[:200]}"
    return text, None


def _split_host_port(text: str) -> tuple[str, int]:
    """Split 'host:port', '[::]:port' or '1.2.3.4%lo:53'. Returns (host, port)."""
    value = (text or "").strip()
    if not value:
        return "", 0
    host, _, port_s = value.rpartition(":")
    if not host:
        host, port_s = value, ""
    if "%" in host:
        host = host.split("%", 1)[0]
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    port = 0
    if port_s and port_s != "*":
        try:
            port = int(port_s)
        except ValueError:
            port = 0
    if port < 0 or port > 65535:
        port = 0
    return host.strip(), port


def _port_from_top(text: str) -> int:
    _, port = _split_host_port(text)
    return port


def _fmt_ep(ip: str, port: int) -> str:
    if port:
        if ":" in ip:
            return f"[{ip}]:{port}"
        return f"{ip}:{port}"
    return ip


def _entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    total = float(len(value))
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _iso_ts(ts: Optional[float]) -> Optional[str]:
    if ts is None:
        return None
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError):
        return None


# ---------------------------------------------------------------------------
# Live connection snapshot
# ---------------------------------------------------------------------------


def _parse_linux_ss(text: str) -> list[dict[str, Any]]:
    connections: list[dict[str, Any]] = []
    for line in text.splitlines():
        tokens = line.split()
        if len(tokens) < 6:
            continue
        proto = tokens[0].lower()
        if proto not in ("tcp", "udp"):
            continue
        state = tokens[1].upper()
        local_host, local_port = _split_host_port(tokens[4])
        remote_host, remote_port = _split_host_port(tokens[5])
        rest = " ".join(tokens[6:])
        pid: Optional[int] = None
        process: Optional[str] = None
        match = re.search(r'users:\(\("([^"]*)",pid=(\d+)', rest)
        if match:
            process = match.group(1) or None
            try:
                pid = int(match.group(2))
            except ValueError:
                pid = None
        if state == "LISTEN":
            kind = "listen"
        elif state in ("ESTAB", "ESTABLISHED"):
            kind = "established"
        elif proto == "udp":
            kind = "udp"
        else:
            kind = "other"
        connections.append(
            {
                "proto": proto,
                "local_addr": local_host,
                "local_port": local_port,
                "remote_addr": remote_host,
                "remote_port": remote_port,
                "state": state or ("UDP" if proto == "udp" else "UNKNOWN"),
                "pid": pid,
                "process": process,
                "kind": kind,
            }
        )
    return connections


def _linux_ss_connections() -> tuple[Optional[list[dict[str, Any]]], Optional[str]]:
    ss_path = shutil.which("ss")
    if not ss_path:
        return None, "ss not found"
    out, err = _run_cmd([ss_path, "-tunap"])
    if out is None:
        return None, err or "ss failed"
    return _parse_linux_ss(out), None


def _proc_hex_addr(hex_addr: str, family: int) -> str:
    """Decode /proc/net address hex (host byte order per 32-bit word)."""
    try:
        if family == 4:
            return socket.inet_ntop(socket.AF_INET, struct.pack("<I", int(hex_addr, 16)))
        words = [int(hex_addr[i : i + 8], 16) for i in range(0, 32, 8)]
        raw = b"".join(struct.pack("<I", word) for word in words)
        return socket.inet_ntop(socket.AF_INET6, raw)
    except (ValueError, OSError):
        return ""


def _linux_proc_connections() -> tuple[list[dict[str, Any]], bool]:
    connections: list[dict[str, Any]] = []
    readable = False
    specs = (
        ("/proc/net/tcp", "tcp", 4),
        ("/proc/net/tcp6", "tcp", 6),
        ("/proc/net/udp", "udp", 4),
        ("/proc/net/udp6", "udp", 6),
    )
    for path, proto, family in specs:
        try:
            with open(path, "r", encoding="ascii", errors="replace") as handle:
                lines = handle.read().splitlines()
        except OSError:
            continue
        readable = True
        for line in lines[1:]:
            parts = line.split()
            if len(parts) < 4 or ":" not in parts[1] or ":" not in parts[2]:
                continue
            lh, lp = parts[1].split(":", 1)
            rh, rp = parts[2].split(":", 1)
            try:
                local_port = int(lp, 16)
                remote_port = int(rp, 16)
                state_hex = parts[3].upper()
            except ValueError:
                continue
            local_host = _proc_hex_addr(lh, family)
            remote_host = _proc_hex_addr(rh, family)
            if not local_host:
                continue
            if state_hex == "0A":
                kind, state = "listen", "LISTEN"
            elif state_hex == "01":
                kind, state = "established", "ESTAB"
            elif proto == "udp":
                kind, state = "udp", "UDP"
            else:
                kind, state = "other", f"STATE_{state_hex}"
            connections.append(
                {
                    "proto": proto,
                    "local_addr": local_host,
                    "local_port": local_port,
                    "remote_addr": remote_host,
                    "remote_port": remote_port,
                    "state": state,
                    "pid": None,
                    "process": None,
                    "kind": kind,
                }
            )
    return connections, readable


def _windows_pid_names() -> dict[int, str]:
    mapping: dict[int, str] = {}
    out, err = _run_cmd(["tasklist", "/fo", "csv", "/nh"])
    if not out:
        return mapping
    for row in csv.reader(io.StringIO(out)):
        if len(row) < 2:
            continue
        try:
            mapping[int(row[1].strip())] = row[0].strip()
        except ValueError:
            continue
    return mapping


def _windows_connections() -> tuple[Optional[list[dict[str, Any]]], Optional[str]]:
    netstat = shutil.which("netstat")
    if not netstat:
        return None, "netstat not found"
    out, err = _run_cmd([netstat, "-ano"])
    if out is None:
        return None, err or "netstat failed"
    names = _windows_pid_names()
    connections: list[dict[str, Any]] = []
    for line in out.splitlines():
        tokens = line.split()
        if len(tokens) < 4:
            continue
        proto_raw = tokens[0].upper()
        if proto_raw not in ("TCP", "UDP"):
            continue
        local_host, local_port = _split_host_port(tokens[1])
        remote_host, remote_port = _split_host_port(tokens[2])
        if proto_raw == "TCP":
            if len(tokens) < 5:
                continue
            state = tokens[3].upper()
            pid_token = tokens[4]
        else:
            state = "UDP"
            pid_token = tokens[3]
        pid: Optional[int] = None
        try:
            pid = int(pid_token)
        except ValueError:
            pid = None
        if state == "LISTENING":
            kind = "listen"
        elif state == "ESTABLISHED":
            kind = "established"
        elif proto_raw == "UDP":
            kind = "udp"
        else:
            kind = "other"
        connections.append(
            {
                "proto": proto_raw.lower(),
                "local_addr": local_host,
                "local_port": local_port,
                "remote_addr": remote_host,
                "remote_port": remote_port,
                "state": state,
                "pid": pid,
                "process": names.get(pid) if pid is not None else None,
                "kind": kind,
            }
        )
    return connections, None


_LSOF_NAME_RE = re.compile(
    r"(\[[0-9a-fA-F:]+\]|[^\s:>]+|\*):(\d+|\*)(?:->(\[[0-9a-fA-F:]+\]|[^\s:>]+|\*):(\d+|\*))?"
)


def _macos_connections() -> tuple[Optional[list[dict[str, Any]]], Optional[str]]:
    lsof = shutil.which("lsof")
    if not lsof:
        return None, "lsof not found"
    out, err = _run_cmd([lsof, "-nP", "-i"])
    if out is None:
        return None, err or "lsof failed"
    connections: list[dict[str, Any]] = []
    for line in out.splitlines():
        if not line or line.startswith("COMMAND"):
            continue
        tokens = line.split()
        if len(tokens) < 9:
            continue
        command = tokens[0]
        try:
            pid = int(tokens[1])
        except ValueError:
            pid = None
        proto = "udp" if "UDP" in line else "tcp"
        match = _LSOF_NAME_RE.search(line)
        if not match:
            continue
        local_host = match.group(1).strip("[]")
        remote_host = (match.group(3) or "").strip("[]")
        try:
            local_port = int(match.group(2) or 0)
        except ValueError:
            local_port = 0
        try:
            remote_port = int(match.group(4) or 0)
        except ValueError:
            remote_port = 0
        if "(LISTEN)" in line:
            state, kind = "LISTEN", "listen"
        elif "(ESTABLISHED)" in line:
            state, kind = "ESTAB", "established"
        elif remote_host:
            state, kind = "ESTAB", "established"
        elif proto == "udp":
            state, kind = "UDP", "udp"
        else:
            state, kind = "UNKNOWN", "other"
        connections.append(
            {
                "proto": proto,
                "local_addr": local_host,
                "local_port": local_port,
                "remote_addr": remote_host,
                "remote_port": remote_port,
                "state": state,
                "pid": pid,
                "process": command or None,
                "kind": kind,
            }
        )
    return connections, None


def get_connections(ioc: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    """Snapshot live TCP/UDP sockets and flag a few clear risks.

    Read-only: runs only the OS socket listing command for this platform.
    ``ioc`` may contain ``{"ips": [...]}`` with known-bad remote IPs.
    """
    system = platform.system() or "Unknown"
    notes: list[str] = []
    connections: list[dict[str, Any]] = []
    supported = True

    if system == "Linux":
        conns, err = _linux_ss_connections()
        if conns is None:
            notes.append(f"ss failed ({err}); used /proc/net fallback without process names.")
            conns, readable = _linux_proc_connections()
            if not readable:
                supported = False
                notes.append("Could not read socket tables from ss or /proc/net.")
        connections = conns or []
    elif system == "Windows":
        conns, err = _windows_connections()
        if conns is None:
            supported = False
            notes.append(f"Could not list connections: {err}")
        else:
            connections = conns
    elif system == "Darwin":
        conns, err = _macos_connections()
        if conns is None:
            supported = False
            notes.append(f"Could not list connections: {err}")
        else:
            connections = conns
    else:
        supported = False
        notes.append(f"Live connection listing is not supported on {system}.")

    # Normalise numeric fields so the result is always JSON-safe.
    clean: list[dict[str, Any]] = []
    for conn in connections:
        clean.append(
            {
                "proto": str(conn.get("proto", "tcp")),
                "local_addr": str(conn.get("local_addr", "")),
                "local_port": int(conn.get("local_port") or 0),
                "remote_addr": str(conn.get("remote_addr", "")),
                "remote_port": int(conn.get("remote_port") or 0),
                "state": str(conn.get("state", "")),
                "pid": int(conn["pid"]) if isinstance(conn.get("pid"), int) else None,
                "process": conn.get("process") or None,
                "kind": str(conn.get("kind", "other")),
            }
        )

    ioc_ips: set[str] = set()
    if isinstance(ioc, dict):
        for value in ioc.get("ips") or []:
            if isinstance(value, str) and value.strip():
                ioc_ips.add(value.strip())

    findings: list[Finding] = []
    seen_backdoor: set[tuple[str, int, Optional[str]]] = set()
    seen_listen: set[tuple[str, int]] = set()
    seen_ioc: set[tuple[str, int, Optional[str]]] = set()

    for conn in clean:
        proto = conn["proto"]
        remote_addr = conn["remote_addr"]
        remote_port = conn["remote_port"]
        process = conn["process"]
        proc_label = process or "unknown process"

        if conn["kind"] == "established" and remote_port in BACKDOOR_PORTS:
            key = (remote_addr, remote_port, process)
            if key not in seen_backdoor:
                seen_backdoor.add(key)
                findings.append(
                    _finding(
                        "high",
                        f"Connection to a common backdoor/IRC port {remote_port}",
                        f"An established {proto.upper()} connection to {_fmt_ep(remote_addr, remote_port)} "
                        f"was seen ({proc_label}). Port {remote_port} is often used by backdoors, "
                        "reverse shells or IRC botnets, but some legitimate software also uses it.",
                        "Confirm which program owns this connection. If you do not recognise it, "
                        "disconnect the machine from the network, keep the process list as evidence, "
                        "and investigate the program before you reconnect.",
                        "T1571",
                        f"{_fmt_ep(remote_addr, remote_port)} ({proc_label})",
                    )
                )

        if (
            conn["kind"] == "listen"
            and proto == "tcp"
            and conn["local_port"] in RISKY_LISTEN_PORTS
            and conn["local_addr"].strip().lower() in WILDCARD_ADDRS
        ):
            port = conn["local_port"]
            if (proto, port) not in seen_listen:
                seen_listen.add((proto, port))
                service = RISKY_LISTEN_PORTS[port]
                severity = "high" if port in RISKY_LISTEN_HIGH else "medium"
                findings.append(
                    _finding(
                        severity,
                        f"Port {port} ({service}) is listening on all interfaces",
                        f"{proto.upper()} port {port} ({service}) is bound to {conn['local_addr']}, "
                        f"so other machines on the network may reach it ({proc_label}). "
                        "Remote-access and database services should not normally be open to every interface.",
                        f"If you do not need {service} from other machines, stop it or bind it to "
                        f"127.0.0.1. Otherwise block port {port} in the firewall and require a strong "
                        "password or key.",
                        "T1133",
                        f"{proto} {conn['local_addr']}:{port} ({proc_label})",
                    )
                )

        if conn["kind"] == "established" and remote_addr in ioc_ips:
            key = (remote_addr, remote_port, process)
            if key not in seen_ioc:
                seen_ioc.add(key)
                findings.append(
                    _finding(
                        "high",
                        "Remote IP matched a threat-intel blocklist",
                        f"An established {proto.upper()} connection to {_fmt_ep(remote_addr, remote_port)} "
                        f"was seen ({proc_label}). This IP is on the loaded threat-intel blocklist. "
                        "Blocklists can contain false positives, so confirm before you act.",
                        "Identify the program that opened this connection. If you do not trust it, "
                        "close the program, block the IP at the firewall and run a full endpoint check.",
                        "T1071",
                        f"{_fmt_ep(remote_addr, remote_port)} ({proc_label})",
                    )
                )

    hidden = sum(1 for c in clean if c["pid"] is None and c["kind"] in ("listen", "established"))
    if hidden:
        notes.append(
            f"Process names are hidden for {hidden} socket(s). Run with higher privileges to see them."
        )
    if not clean and supported:
        notes.append("No TCP/UDP sockets were listed. The OS command returned an empty table.")

    kind_rank = {"listen": 0, "established": 1, "udp": 2, "other": 3}
    clean.sort(
        key=lambda c: (
            kind_rank.get(c["kind"], 9),
            c["proto"],
            c["local_port"],
            c["remote_addr"],
            c["remote_port"],
            str(c["process"] or ""),
        )
    )
    findings.sort(key=lambda f: _SEVERITY_RANK.get(f["severity"], 9))
    return {
        "supported": supported,
        "os": system,
        "connections": clean,
        "findings": findings,
        "notes": notes,
    }


# ---------------------------------------------------------------------------
# Capture file readers
# ---------------------------------------------------------------------------

_PCAP_MAGICS: dict[bytes, tuple[str, float]] = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000.0),  # little-endian, microseconds
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000.0),  # big-endian, microseconds
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000.0),  # little-endian, nanoseconds
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000.0),  # big-endian, nanoseconds
}
_PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"


def _iter_pcap_classic(data: bytes, endian: str, frac_den: float) -> Iterator[tuple[float, int, bytes]]:
    (_magic, _vmaj, _vmin, _tz, _sig, _snaplen, linktype) = struct.unpack_from(endian + "IHHiIII", data, 0)
    linktype &= 0x0FFFFFFF
    offset = 24
    total = len(data)
    while offset + 16 <= total:
        ts_sec, ts_frac, incl_len, _orig_len = struct.unpack_from(endian + "IIII", data, offset)
        offset += 16
        if incl_len > total - offset:
            break  # truncated capture
        frame = data[offset : offset + incl_len]
        offset += incl_len
        yield (ts_sec + ts_frac / frac_den, linktype, frame)


def _iter_pcapng(data: bytes) -> Iterator[tuple[float, int, bytes]]:
    offset = 0
    total = len(data)
    endian = "<"
    interfaces: list[tuple[int, float, float]] = []  # (linktype, ts resolution seconds, ts offset)
    while offset + 12 <= total:
        raw_type = data[offset : offset + 4]
        if raw_type == _PCAPNG_SHB:
            bom = data[offset + 8 : offset + 12]
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                raise ValueError("Not a pcap or pcapng file")
            block_type = 0x0A0D0D0A
        else:
            block_type = struct.unpack_from(endian + "I", data, offset)[0]
        block_len = struct.unpack_from(endian + "I", data, offset + 4)[0]
        if block_len < 12 or block_len % 4 != 0 or offset + block_len > total:
            break  # truncated or malformed block
        body = data[offset + 8 : offset + block_len - 4]
        offset += block_len

        if block_type == 0x0A0D0D0A:  # Section Header Block
            interfaces = []
        elif block_type == 1:  # Interface Description Block
            if len(body) < 8:
                continue
            linktype = struct.unpack_from(endian + "H", body, 0)[0]
            resolution = 1e-6
            ts_offset = 0.0
            opt = 8
            while opt + 4 <= len(body):
                code, opt_len = struct.unpack_from(endian + "HH", body, opt)
                opt += 4
                if code == 0:
                    break
                value = body[opt : opt + opt_len]
                opt += (opt_len + 3) & ~3
                if code == 9 and opt_len >= 1:  # if_tsresol
                    exponent = value[0]
                    if exponent & 0x80:
                        resolution = 2.0 ** -(exponent & 0x7F)
                    else:
                        resolution = 10.0 ** -exponent
                elif code == 14 and opt_len >= 8:  # if_tsoffset (seconds)
                    ts_offset = float(struct.unpack_from(endian + "q", value, 0)[0])
            interfaces.append((linktype, resolution, ts_offset))
        elif block_type == 6:  # Enhanced Packet Block
            if len(body) < 20:
                continue
            iface_id, ts_high, ts_low, cap_len, _orig_len = struct.unpack_from(endian + "IIIII", body, 0)
            if iface_id < len(interfaces):
                linktype, resolution, ts_offset = interfaces[iface_id]
            else:
                linktype, resolution, ts_offset = 1, 1e-6, 0.0
            if 20 + cap_len > len(body):
                continue
            frame = body[20 : 20 + cap_len]
            ts = ((ts_high << 32) | ts_low) * resolution + ts_offset
            yield (ts, linktype, frame)
        elif block_type == 3:  # Simple Packet Block
            if len(body) < 4:
                continue
            orig_len = struct.unpack_from(endian + "I", body, 0)[0]
            linktype, _resolution, ts_offset = interfaces[0] if interfaces else (1, 1e-6, 0.0)
            available = len(body) - 4
            cap_len = min(orig_len, available)
            yield (ts_offset, linktype, body[4 : 4 + cap_len])
        elif block_type == 2:  # Obsolete Packet Block
            if len(body) < 20:
                continue
            iface_id, _drops, ts_high, ts_low, cap_len, _orig_len = struct.unpack_from(endian + "HHIIII", body, 0)
            if iface_id < len(interfaces):
                linktype, resolution, ts_offset = interfaces[iface_id]
            else:
                linktype, resolution, ts_offset = 1, 1e-6, 0.0
            if 20 + cap_len > len(body):
                continue
            ts = ((ts_high << 32) | ts_low) * resolution + ts_offset
            yield (ts, linktype, body[20 : 20 + cap_len])


# ---------------------------------------------------------------------------
# Protocol decoders
# ---------------------------------------------------------------------------


def _parse_ipv4(frame: bytes, off: int) -> Optional[tuple[int, str, str, int, int, bytes]]:
    if len(frame) < off + 20:
        return None
    vihl = frame[off]
    if (vihl >> 4) != 4:
        return None
    ihl = (vihl & 0x0F) * 4
    if ihl < 20 or len(frame) < off + ihl:
        return None
    total_len = struct.unpack_from(">H", frame, off + 2)[0]
    proto = frame[off + 9]
    src = socket.inet_ntop(socket.AF_INET, frame[off + 12 : off + 16])
    dst = socket.inet_ntop(socket.AF_INET, frame[off + 16 : off + 20])
    end = off + total_len if total_len >= ihl else len(frame)
    if end > len(frame) or end < off + ihl:
        end = len(frame)
    return (4, src, dst, proto, end - off, frame[off + ihl : end])


def _parse_ipv6(frame: bytes, off: int) -> Optional[tuple[int, str, str, int, int, bytes]]:
    if len(frame) < off + 40:
        return None
    if (frame[off] >> 4) != 6:
        return None
    payload_len = struct.unpack_from(">H", frame, off + 4)[0]
    next_header = frame[off + 6]
    src = socket.inet_ntop(socket.AF_INET6, frame[off + 8 : off + 24])
    dst = socket.inet_ntop(socket.AF_INET6, frame[off + 24 : off + 40])
    pos = off + 40
    end = off + 40 + payload_len if payload_len else len(frame)
    if end > len(frame) or end < pos:
        end = len(frame)
    hops = 0
    while next_header in (0, 43, 60, 44, 51) and hops < 8:
        if next_header == 44:  # Fragment header: fixed 8 bytes
            if pos + 8 > end:
                return None
            next_header = frame[pos]
            pos += 8
        elif next_header == 51:  # Authentication header
            if pos + 2 > end:
                return None
            following = frame[pos]
            header_len = (frame[pos + 1] + 2) * 4
            pos += header_len
            next_header = following
        else:  # Hop-by-hop, routing, destination options
            if pos + 2 > end:
                return None
            following = frame[pos]
            header_len = (frame[pos + 1] + 1) * 8
            pos += header_len
            next_header = following
        hops += 1
        if pos > end:
            return None
    if next_header == 50:  # ESP: encrypted, no transport header visible
        return (6, src, dst, 50, end - off, b"")
    return (6, src, dst, next_header, end - off, frame[pos:end])


def _decode_l3(frame: bytes, linktype: int) -> Optional[tuple[int, str, str, int, int, bytes]]:
    if not frame:
        return None
    if linktype == 1:  # Ethernet
        if len(frame) < 14:
            return None
        ethertype = struct.unpack_from(">H", frame, 12)[0]
        off = 14
        while ethertype in (0x8100, 0x88A8, 0x9100):  # 802.1Q / 802.1ad
            if len(frame) < off + 4:
                return None
            ethertype = struct.unpack_from(">H", frame, off + 2)[0]
            off += 4
        if ethertype == 0x0800:
            return _parse_ipv4(frame, off)
        if ethertype == 0x86DD:
            return _parse_ipv6(frame, off)
        return None
    if linktype == 101:  # Raw IP
        if (frame[0] >> 4) == 4:
            return _parse_ipv4(frame, 0)
        if (frame[0] >> 4) == 6:
            return _parse_ipv6(frame, 0)
        return None
    if linktype == 113:  # Linux cooked capture v1
        if len(frame) < 16:
            return None
        proto = struct.unpack_from(">H", frame, 14)[0]
        if proto == 0x0800:
            return _parse_ipv4(frame, 16)
        if proto == 0x86DD:
            return _parse_ipv6(frame, 16)
        return None
    if linktype == 276:  # Linux cooked capture v2
        if len(frame) < 20:
            return None
        proto = struct.unpack_from(">H", frame, 0)[0]
        if proto == 0x0800:
            return _parse_ipv4(frame, 20)
        if proto == 0x86DD:
            return _parse_ipv6(frame, 20)
        return None
    if linktype == 0:  # BSD loopback / null
        if len(frame) >= 4 and (frame[4] >> 4) in (4, 6):
            return _parse_ipv4(frame, 4) if (frame[4] >> 4) == 4 else _parse_ipv6(frame, 4)
        if (frame[0] >> 4) == 4:
            return _parse_ipv4(frame, 0)
        if (frame[0] >> 4) == 6:
            return _parse_ipv6(frame, 0)
        return None
    return None


def _parse_dns_name(data: bytes, offset: int) -> tuple[Optional[str], Optional[int]]:
    labels: list[str] = []
    pos = offset
    end_offset: Optional[int] = None
    jumps = 0
    total_len = len(data)
    total_chars = 0
    while True:
        if pos >= total_len:
            return None, None
        length = data[pos]
        if length == 0:
            pos += 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= total_len:
                return None, None
            pointer = ((length & 0x3F) << 8) | data[pos + 1]
            if end_offset is None:
                end_offset = pos + 2
            jumps += 1
            if jumps > 24 or pointer >= total_len:
                return None, None
            pos = pointer
            continue
        if length & 0xC0:
            return None, None
        pos += 1
        if pos + length > total_len:
            return None, None
        labels.append(data[pos : pos + length].decode("ascii", errors="replace").lower())
        total_chars += length + 1
        pos += length
        if total_chars > 260:
            return None, None
    return ".".join(labels), (end_offset if end_offset is not None else pos)


def _parse_dns_query(payload: bytes) -> Optional[str]:
    if len(payload) < 12:
        return None
    flags = struct.unpack_from(">H", payload, 2)[0]
    if flags & 0x8000:  # response, not a query
        return None
    qdcount = struct.unpack_from(">H", payload, 4)[0]
    if qdcount < 1:
        return None
    name, _end = _parse_dns_name(payload, 12)
    if not name:
        return None
    return name.rstrip(".").lower() or None


def _parse_http(payload: bytes) -> Optional[dict[str, Any]]:
    """Parse one HTTP/1.x request at the start of a TCP payload."""
    head_end = payload.find(b"\r\n\r\n")
    sep_len = 4
    if head_end < 0:
        head_end = payload.find(b"\n\n")
        sep_len = 2
    head = payload[:head_end] if head_end >= 0 else payload[:4096]
    lines = head.split(b"\n")
    if not lines:
        return None
    request_line = lines[0].rstrip(b"\r").decode("latin-1", errors="replace")
    parts = request_line.split(" ")
    if len(parts) < 3 or parts[0] not in _HTTP_METHOD_WORDS or not parts[2].startswith("HTTP/1."):
        return None
    method = parts[0]
    path = parts[1][:500]
    headers: dict[str, str] = {}
    for raw_line in lines[1:]:
        line = raw_line.rstrip(b"\r")
        if b":" not in line:
            continue
        key, _, value = line.partition(b":")
        name = key.decode("latin-1", errors="replace").strip().lower()
        if name and name not in headers:
            headers[name] = value.decode("latin-1", errors="replace").strip()
    host = headers.get("host", "").strip().lower().rstrip(".")
    if host.startswith("[") and "]" in host:
        # Keep IPv6 literal host (with optional port stripped).
        host = host.split("]", 1)[0] + "]"
    elif ":" in host:
        host = host.split(":", 1)[0]
    user_agent = headers.get("user-agent", "")[:200]
    body = payload[head_end + sep_len : head_end + sep_len + 2048] if head_end >= 0 else b""
    body_lower = body.lower()
    has_password = b"password=" in body_lower or b"passwd=" in body_lower or b"pwd=" in body_lower
    return {
        "method": method,
        "path": path,
        "host": host,
        "user_agent": user_agent,
        "has_auth": "authorization" in headers,
        "has_password": has_password,
    }


def _parse_tls_sni(payload: bytes) -> Optional[str]:
    """Extract the SNI host name from a TLS ClientHello record, if present."""
    size = len(payload)
    if size < 9 or payload[0] != 0x16 or payload[1] != 0x03:
        return None
    record_len = struct.unpack_from(">H", payload, 3)[0]
    end = min(size, 5 + record_len)
    if payload[5] != 0x01:
        return None
    pos = 9  # handshake type (1) + length (3) already checked
    pos += 34  # client_version (2) + random (32)
    if pos + 1 > end:
        return None
    session_id_len = payload[pos]
    pos += 1 + session_id_len
    if pos + 2 > end:
        return None
    cipher_len = struct.unpack_from(">H", payload, pos)[0]
    pos += 2 + cipher_len
    if pos + 1 > end:
        return None
    compression_len = payload[pos]
    pos += 1 + compression_len
    if pos + 2 > end:
        return None
    extensions_len = struct.unpack_from(">H", payload, pos)[0]
    pos += 2
    ext_end = min(end, pos + extensions_len)
    while pos + 4 <= ext_end:
        ext_type, ext_len = struct.unpack_from(">HH", payload, pos)
        pos += 4
        if pos + ext_len > ext_end:
            break
        if ext_type == 0:  # server_name
            cursor = pos
            if cursor + 2 > pos + ext_len:
                return None
            list_len = struct.unpack_from(">H", payload, cursor)[0]
            cursor += 2
            stop = min(pos + ext_len, cursor + list_len)
            while cursor + 3 <= stop:
                name_type = payload[cursor]
                name_len = struct.unpack_from(">H", payload, cursor + 1)[0]
                cursor += 3
                if cursor + name_len > stop:
                    break
                if name_type == 0:
                    name = payload[cursor : cursor + name_len].decode("ascii", errors="ignore").lower().rstrip(".")
                    return name or None
                cursor += name_len
            return None
        pos += ext_len
    return None


# ---------------------------------------------------------------------------
# PCAP analysis
# ---------------------------------------------------------------------------


def _ioc_set(ioc: Optional[dict[str, Any]], key: str) -> set[str]:
    values: set[str] = set()
    if not isinstance(ioc, dict):
        return values
    raw = ioc.get(key)
    if not raw:
        return values
    for item in raw:
        if isinstance(item, str):
            cleaned = item.strip().lower()
            if cleaned:
                values.add(cleaned)
    return values


def _domain_in(name: str, indicators: set[str]) -> Optional[str]:
    """Return the matching indicator if name equals or is a subdomain of one."""
    if not name or not indicators:
        return None
    if name in indicators:
        return name
    labels = name.split(".")
    for idx in range(1, len(labels) - 1):
        suffix = ".".join(labels[idx:])
        if suffix in indicators:
            return suffix
    return None


def analyze_pcap(
    data: bytes,
    filename: str = "capture.pcap",
    ioc: Optional[dict[str, Any]] = None,
    max_packets: int = 200000,
) -> dict[str, Any]:
    """Analyse pcap/pcapng bytes offline and return flows, hosts and heuristic findings.

    ``ioc`` is optional: ``{"ips": [...], "domains": [...], "hosts": [...], "urls": [...]}``.
    Raises ``ValueError`` if the data is not a capture file.
    """
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise ValueError("Not a pcap or pcapng file")
    data = bytes(data)
    if len(data) < 12:
        raise ValueError("Not a pcap or pcapng file")
    head = data[:4]
    if head in _PCAP_MAGICS:
        fmt = "pcap"
        endian, frac_den = _PCAP_MAGICS[head]
        if len(data) < 24:
            raise ValueError("Not a pcap or pcapng file")
        packet_iter = _iter_pcap_classic(data, endian, frac_den)
    elif head == _PCAPNG_SHB:
        fmt = "pcapng"
        packet_iter = _iter_pcapng(data)
    else:
        raise ValueError("Not a pcap or pcapng file")

    ioc_ips = _ioc_set(ioc, "ips")
    ioc_domains = _ioc_set(ioc, "domains") | _ioc_set(ioc, "hosts")
    ioc_urls = _ioc_set(ioc, "urls")
    if ioc_urls:
        for url in list(ioc_urls):
            host_part = re.sub(r"^[a-z][a-z0-9+.-]*://", "", url).split("/", 1)[0].split(":", 1)[0]
            if host_part:
                ioc_domains = ioc_domains | {host_part}

    notes: list[str] = []
    packets = 0
    bytes_processed = 0
    skipped = 0
    truncated = False
    first_ts: Optional[float] = None
    last_ts: Optional[float] = None

    protocols: Counter[str] = Counter({"TCP": 0, "UDP": 0, "ICMP": 0, "other": 0})
    talkers: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    conversations: dict[tuple[str, int, str, int, str], list[int]] = defaultdict(lambda: [0, 0])
    dns_counter: Counter[str] = Counter()
    dns_base: dict[str, dict[str, Any]] = {}
    http_stats: dict[tuple[str, str, str], dict[str, Any]] = {}
    sni_counter: Counter[str] = Counter()
    scanner_agents: Counter[str] = Counter()
    syn_dports: dict[str, set[int]] = defaultdict(set)
    backdoor_hits: dict[tuple[str, int, str], list[int]] = defaultdict(lambda: [0, "", ""])
    plaintext_hits: dict[tuple[int, str], int] = defaultdict(int)
    ioc_ip_hits: dict[str, dict[str, Any]] = {}

    tls_pending: dict[tuple[str, int, str, int], tuple[int, bytes]] = {}

    def note_ioc_ip(ip: str, direction: str, src_ip: str, dst_ip: str) -> None:
        entry = ioc_ip_hits.get(ip)
        if entry is None:
            entry = {"packets": 0, "direction": direction, "sample": f"{src_ip} -> {dst_ip}"}
            ioc_ip_hits[ip] = entry
        entry["packets"] += 1
        if direction == "dst":
            entry["direction"] = "dst"
        elif entry["direction"] != "dst":
            entry["direction"] = "src"

    frames_seen = 0
    for ts, linktype, frame in packet_iter:
        if frames_seen >= max_packets:
            truncated = True
            break
        frames_seen += 1
        try:
            info = _decode_l3(frame, linktype)
            if info is None:
                skipped += 1
                continue
            _ver, src, dst, proto, ip_len, l4 = info
            packets += 1
            bytes_processed += ip_len
            if ts is not None:
                if first_ts is None:
                    first_ts = ts
                last_ts = ts

            talker = talkers[src]
            talker[0] += 1
            talker[1] += ip_len
            talker = talkers[dst]
            talker[0] += 1
            talker[1] += ip_len

            if ioc_ips:
                if dst in ioc_ips:
                    note_ioc_ip(dst, "dst", src, dst)
                if src in ioc_ips:
                    note_ioc_ip(src, "src", src, dst)

            if proto == 6:  # TCP
                protocols["TCP"] += 1
                if len(l4) < 20:
                    skipped += 1
                    continue
                sport, dport, seq, _ack, off_flags = struct.unpack_from(">HHIIH", l4, 0)
                data_off = ((off_flags >> 12) & 0x0F) * 4
                if data_off < 20 or data_off > len(l4):
                    skipped += 1
                    continue
                flags = off_flags & 0x1FF
                payload = l4[data_off:]
                conv = conversations[(src, sport, dst, dport, "TCP")]
                conv[0] += 1
                conv[1] += ip_len

                if (flags & 0x02) and not (flags & 0x10):  # SYN without ACK
                    syn_dports[src].add(dport)

                if payload:
                    if dport in BACKDOOR_PORTS:
                        hit = backdoor_hits[(dst, dport, "TCP")]
                        hit[0] += 1
                        hit[1] = f"{_fmt_ep(src, sport)} -> {_fmt_ep(dst, dport)}"
                        hit[2] = hit[2] or payload[:80].decode("latin-1", errors="replace")
                    if sport in BACKDOOR_PORTS:
                        hit = backdoor_hits[(src, sport, "TCP")]
                        hit[0] += 1
                        hit[1] = f"{_fmt_ep(src, sport)} -> {_fmt_ep(dst, dport)}"
                        hit[2] = hit[2] or payload[:80].decode("latin-1", errors="replace")
                    for port, service in PLAINTEXT_PROTOCOLS.items():
                        if dport == port or sport == port:
                            plaintext_hits[(port, service)] += 1

                    first = payload[0]
                    if first in b"GPHDOTC":  # quick prefilter for HTTP method starts
                        if payload.startswith(HTTP_METHODS):
                            parsed = _parse_http(payload)
                            if parsed:
                                key = (parsed["method"], parsed["host"], parsed["path"])
                                stat = http_stats.get(key)
                                if stat is None:
                                    stat = {
                                        "count": 0,
                                        "user_agent": parsed["user_agent"],
                                        "has_auth": False,
                                        "has_password": False,
                                    }
                                    http_stats[key] = stat
                                stat["count"] += 1
                                stat["has_auth"] = stat["has_auth"] or parsed["has_auth"]
                                stat["has_password"] = stat["has_password"] or parsed["has_password"]
                                if parsed["user_agent"]:
                                    ua_match = WEB_SCANNER_RE.search(parsed["user_agent"])
                                    if ua_match:
                                        scanner_agents[ua_match.group(0).lower()] += 1

                    # TLS ClientHello with SNI.  Look for a pending split hello first,
                    # because a continuation segment does not start with 0x16.
                    flow = (src, sport, dst, dport)
                    pending = tls_pending.get(flow)
                    buffer: Optional[bytes] = None
                    if pending is not None and seq == pending[0]:
                        tls_pending.pop(flow, None)
                        buffer = pending[1] + payload
                    elif first == 0x16 and len(payload) >= 6 and payload[1] == 0x03 and payload[5] == 0x01:
                        if pending is not None:
                            tls_pending.pop(flow, None)
                        buffer = payload
                    if buffer is not None and len(buffer) >= 9:
                        hello_need = 5 + struct.unpack_from(">H", buffer, 3)[0]
                        if len(buffer) < hello_need and len(buffer) < 33000:
                            if len(tls_pending) < 512:
                                tls_pending[flow] = (seq + len(payload), buffer)
                        else:
                            sni = _parse_tls_sni(buffer)
                            if sni:
                                sni_counter[sni] += 1

            elif proto == 17:  # UDP
                protocols["UDP"] += 1
                if len(l4) < 8:
                    skipped += 1
                    continue
                sport, dport, udp_len, _csum = struct.unpack_from(">HHHH", l4, 0)
                if 8 <= udp_len <= len(l4):
                    payload = l4[8:udp_len]
                else:
                    payload = l4[8:]
                conv = conversations[(src, sport, dst, dport, "UDP")]
                conv[0] += 1
                conv[1] += ip_len
                if dport in BACKDOOR_PORTS or (sport in BACKDOOR_PORTS and payload):
                    port = dport if dport in BACKDOOR_PORTS else sport
                    hit = backdoor_hits[(dst if dport in BACKDOOR_PORTS else src, port, "UDP")]
                    hit[0] += 1
                    hit[1] = f"{_fmt_ep(src, sport)} -> {_fmt_ep(dst, dport)}"
                    hit[2] = hit[2] or payload[:80].decode("latin-1", errors="replace")
                if sport == 53 or dport == 53:
                    qname = _parse_dns_query(payload)
                    if qname:
                        dns_counter[qname] += 1
                        parts = qname.split(".")
                        base = ".".join(parts[-2:]) if len(parts) >= 2 else qname
                        sub_labels = parts[:-2] if len(parts) > 2 else []
                        stats = dns_base.get(base)
                        if stats is None:
                            stats = {"subs": set(), "long": 0, "hard": 0}
                            dns_base[base] = stats
                        if len(qname) > 52:
                            stats["long"] += 1
                        if sub_labels:
                            stats["subs"].add(".".join(sub_labels))
                            for label in sub_labels:
                                if len(label) >= 16 and _entropy(label) > 3.6:
                                    stats["hard"] += 1
                                    break

            elif proto in (1, 58):  # ICMP / ICMPv6
                protocols["ICMP"] += 1
                conv = conversations[(src, 0, dst, 0, "ICMP")]
                conv[0] += 1
                conv[1] += ip_len
            else:
                protocols["other"] += 1
                conv = conversations[(src, 0, dst, 0, f"IP-{proto}")]
                conv[0] += 1
                conv[1] += ip_len

        except Exception:  # malformed packet must never stop the analysis
            skipped += 1
            continue

    # ------------------------------------------------------------------
    # Build findings from the collected statistics
    # ------------------------------------------------------------------
    findings: dict[str, Finding] = {}

    def add(
        key: str,
        severity: str,
        title: str,
        detail: str,
        advice: str,
        mitre: Optional[str] = None,
        evidence: Optional[str] = None,
    ) -> None:
        if key not in findings:
            findings[key] = _finding(severity, title, detail, advice, mitre, evidence)

    # 1. Port scan (SYN to many destination ports from one source)
    for src, ports in syn_dports.items():
        if len(ports) >= 15:
            sample = ", ".join(str(p) for p in sorted(ports)[:12])
            add(
                f"scan:{src}",
                "high",
                f"Possible port scan from {src}",
                f"{src} sent TCP SYN packets (without ACK) to {len(ports)} different destination ports. "
                "A single host touching this many ports in one capture usually means a port scan.",
                "If this host is not yours, block it at your firewall and review which of those ports are open. "
                "If you ran a scanner yourself (for example nmap against your own lab), no action is needed.",
                "T1046",
                f"{len(ports)} ports, e.g. {sample}",
            )

    # 2. Blocklist hits: destination IPs
    for ip, entry in ioc_ip_hits.items():
        if entry["direction"] == "dst":
            add(
                f"ioc-ip:{ip}",
                "high",
                f"Traffic to a threat-intel indicator: {ip}",
                f"{entry['packets']} packet(s) in this capture were sent to {ip}, which is on the loaded "
                "threat-intel blocklist. Blocklists can contain false positives, so confirm before you block.",
                "Find the host that contacted this address, check whether it ran the program that opened the "
                "connection, and block the IP at the firewall if it is not expected.",
                "T1071",
                f"dst {ip}, {entry['packets']} packet(s), sample {entry['sample']}",
            )
        else:
            add(
                f"ioc-ip-src:{ip}",
                "high",
                f"Traffic from a threat-intel indicator: {ip}",
                f"{entry['packets']} packet(s) in this capture came from {ip}, which is on the loaded "
                "threat-intel blocklist.",
                "Check what the traffic was (scan, reply to your own request, or attack) and block the IP at "
                "the firewall if you do not expect it.",
                "T1071",
                f"src {ip}, {entry['packets']} packet(s), sample {entry['sample']}",
            )

    # 3. Blocklist hits: DNS queries, TLS SNI, HTTP hosts / URLs
    if ioc_domains or ioc_urls:
        for qname in dns_counter:
            matched = _domain_in(qname, ioc_domains)
            if matched:
                add(
                    f"ioc-domain:{matched}",
                    "high",
                    f"Traffic to a threat-intel indicator: {matched}",
                    f"A DNS query in this capture asked for '{qname}', which matches blocked indicator "
                    f"'{matched}'. A device on the network tried to resolve a known-bad domain.",
                    "Find which device made the query (check your DNS logs), run an endpoint check on it, "
                    "and block the domain on your DNS resolver or firewall.",
                    "T1071",
                    f"DNS query {qname}",
                )
        for sni in sni_counter:
            matched = _domain_in(sni, ioc_domains)
            if matched:
                add(
                    f"ioc-domain:{matched}",
                    "high",
                    f"Traffic to a threat-intel indicator: {matched}",
                    f"A TLS connection in this capture used the server name '{sni}', which matches blocked "
                    f"indicator '{matched}'.",
                    "Find which device opened the TLS connection, run an endpoint check on it, and block "
                    "the domain on your firewall or DNS resolver.",
                    "T1071",
                    f"TLS SNI {sni}",
                )
        for (method, host, path), stat in http_stats.items():
            if not host:
                continue
            matched = _domain_in(host, ioc_domains)
            url_http = f"http://{host}{path}"
            url_https = f"https://{host}{path}"
            if not matched and ioc_urls:
                candidates = {url_http, url_https, url_http.rstrip("/"), url_https.rstrip("/")}
                candidates.update(c.split("?", 1)[0] for c in list(candidates))
                for candidate in candidates:
                    if candidate in ioc_urls:
                        matched = candidate
                        break
            if matched:
                add(
                    f"ioc-domain:{matched}",
                    "high",
                    f"Traffic to a threat-intel indicator: {matched}",
                    f"An HTTP request to '{host}' ({method} {path}) matches blocked indicator '{matched}' "
                    f"({stat['count']} request(s) in this capture).",
                    "Find which device sent the request, run an endpoint check on it, and block the domain "
                    "or URL on your firewall or web proxy.",
                    "T1071",
                    f"{method} http://{host}{path}",
                )

    # 4. Cleartext credentials in HTTP
    for (method, host, path), stat in http_stats.items():
        if stat["has_auth"] or stat["has_password"]:
            what = []
            if stat["has_auth"]:
                what.append("an Authorization header")
            if stat["has_password"]:
                what.append("a password field in the request body")
            add(
                f"http-creds:{host}:{path}",
                "medium",
                "Possible cleartext credentials in HTTP",
                f"{method} http://{host or 'unknown-host'}{path} sent {', '.join(what)} over plain HTTP "
                f"({stat['count']} request(s)). Anyone who can watch this network path can read the credentials.",
                "Switch the service to HTTPS, then change the password that was sent. Check whether the "
                "browser or client can be set to 'HTTPS only'.",
                "T1040",
                f"{method} http://{host or 'unknown-host'}{path}",
            )

    # 5. DNS tunneling / DGA indicators, one finding per base domain
    for base, stats in dns_base.items():
        reasons: list[str] = []
        if stats["long"]:
            reasons.append(f"{stats['long']} query name(s) longer than 52 characters")
        if len(stats["subs"]) >= 20:
            reasons.append(f"{len(stats['subs'])} distinct subdomains")
        if stats["hard"] >= 10:
            reasons.append(f"{stats['hard']} queries with high-entropy labels")
        if not reasons:
            continue
        sample_q = next((q for q in dns_counter if q.endswith(base)), base)
        add(
            f"dns-tunnel:{base}",
            "medium",
            f"Possible DNS tunneling / DGA behaviour under {base}",
            f"DNS queries to '{base}' look unusual: {'; '.join(reasons)}. Data-hiding tools and malware that "
            "generates random domain names (DGA) often produce long or high-entropy subdomains. Busy CDNs "
            "and tracking systems can look similar, so verify the domain owner.",
            "Look up the domain owner and check whether a device on your network should be contacting it. "
            "If not, block the domain on your DNS resolver and run an endpoint check on the device that "
            "made the queries.",
            "T1071.004",
            f"{base}: {'; '.join(reasons)}; sample {sample_q}",
        )

    # 6. Executable download over HTTP
    for (method, host, path), stat in http_stats.items():
        clean_path = path.split("?", 1)[0].split("#", 1)[0].lower()
        if clean_path.endswith(EXECUTABLE_EXTENSIONS):
            add(
                f"http-exec:{host}:{clean_path}",
                "medium",
                "Executable download over HTTP",
                f"'{host or 'unknown-host'}' was asked for {clean_path} over plain HTTP ({stat['count']} "
                "request(s)). Programs downloaded this way are not protected by HTTPS.",
                "Confirm that the download was expected. If it was not, block the host, check the device "
                "that made the request, and scan any file that was saved. Prefer HTTPS downloads.",
                "T1105",
                f"{method} http://{host or 'unknown-host'}{clean_path}",
            )

    # 7. Traffic to suspicious ports
    for (ip, port, proto), hit in backdoor_hits.items():
        add(
            f"backdoor-port:{ip}:{port}:{proto}",
            "high",
            f"Traffic to a common backdoor/IRC port {port}",
            f"{hit[0]} {proto} packet(s) were sent to or from {ip} on port {port}. This port is often used by "
            "backdoors, reverse shells or IRC botnets, but some legitimate software also uses it.",
            "Check which program and device used this port. If you do not recognise it, isolate the device "
            "and check its running processes and startup items.",
            "T1571",
            f"{hit[1]}, {hit[0]} packet(s)",
        )

    # 8. Web scanner activity
    if scanner_agents:
        total = sum(scanner_agents.values())
        agents = ", ".join(f"{name} x{count}" for name, count in scanner_agents.most_common(8))
        add(
            "scanner-ua",
            "low",
            "Web scanner activity in capture",
            f"{total} HTTP request(s) in this capture used User-Agent strings of common web scanners: {agents}. "
            "This can be security testing or an attacker probing a web server.",
            "If you are not running a scan, find the source device and check your web server logs for unusual "
            "requests. Block the source at the firewall if the activity is not authorised.",
            "T1595.002",
            agents,
        )

    # 9. Plaintext protocols
    for (port, service), count in plaintext_hits.items():
        add(
            f"plaintext:{port}",
            "low",
            f"Plaintext protocol in use: {service} (port {port})",
            f"{count} packet(s) in this capture carried {service} traffic on port {port} without encryption. "
            "Usernames, commands and data can be read by anyone on the network path.",
            f"Replace {service} with an encrypted alternative (for example SFTP, SSH, HTTPS or IMAPS), "
            "or use a VPN on networks you do not control.",
            "T1040",
            f"{service} port {port}, {count} packet(s)",
        )

    # ------------------------------------------------------------------
    # Assemble result
    # ------------------------------------------------------------------
    if truncated:
        notes.append(f"Analysis stopped after {max_packets} packets; later packets were not inspected.")
    if skipped:
        notes.append(f"{skipped} packet(s) could not be decoded and were skipped.")
    if packets == 0 and not notes:
        notes.append("No IP packets were found in this capture.")

    talkers_out = [
        {"ip": ip, "packets": vals[0], "bytes": vals[1]}
        for ip, vals in sorted(talkers.items(), key=lambda kv: (-kv[1][1], -kv[1][0], kv[0]))[:10]
    ]
    conversations_out = [
        {
            "src": _fmt_ep(key[0], key[1]),
            "dst": _fmt_ep(key[2], key[3]),
            "proto": key[4],
            "packets": vals[0],
            "bytes": vals[1],
        }
        for key, vals in sorted(conversations.items(), key=lambda kv: (-kv[1][1], -kv[1][0]))[:12]
    ]
    dns_out = [{"name": name, "count": count} for name, count in dns_counter.most_common(25)]
    http_out = [
        {
            "host": key[1],
            "method": key[0],
            "path": key[2],
            "count": stat["count"],
            "user_agent": stat["user_agent"] or None,
        }
        for key, stat in sorted(
            http_stats.items(), key=lambda kv: (-kv[1]["count"], kv[0][1], kv[0][0], kv[0][2])
        )[:25]
    ]
    sni_out = [{"name": name, "count": count} for name, count in sni_counter.most_common(25)]
    findings_out = sorted(findings.values(), key=lambda f: _SEVERITY_RANK.get(f["severity"], 9))

    duration: Optional[float] = None
    if first_ts is not None and last_ts is not None:
        duration = round(max(0.0, last_ts - first_ts), 6)

    return {
        "filename": str(filename or "capture.pcap"),
        "file_size": len(data),
        "format": fmt,
        "truncated": truncated,
        "packets": packets,
        "bytes": bytes_processed,
        "skipped_packets": skipped,
        "duration_seconds": duration,
        "time_start": _iso_ts(first_ts),
        "time_end": _iso_ts(last_ts),
        "protocols": {
            "TCP": int(protocols["TCP"]),
            "UDP": int(protocols["UDP"]),
            "ICMP": int(protocols["ICMP"]),
            "other": int(protocols["other"]),
        },
        "top_talkers": talkers_out,
        "top_conversations": conversations_out,
        "dns_queries": dns_out,
        "http_requests": http_out,
        "tls_sni": sni_out,
        "findings": findings_out,
        "notes": notes,
    }
