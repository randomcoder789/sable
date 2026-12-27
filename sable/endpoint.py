"""Sable endpoint checks - read-only inspection of the device Sable runs on.

Looks at running processes, listening sockets, startup items and local accounts,
with heuristic rules for common attacker behaviour. It never changes the system.
Only run it on your own device or a device you are authorised to check.
"""
from __future__ import annotations

import os
import platform
import re
import getpass
import subprocess
from pathlib import Path

from .util import SEV_RANK, now_iso, truncate

IS_WIN = platform.system() == "Windows"
IS_MAC = platform.system() == "Darwin"

EXEC_EXT = {"exe", "scr", "com", "pif", "bat", "cmd", "ps1", "vbs", "vbe", "js", "jse", "wsf", "hta", "lnk", "jar", "msi", "sh", "py", "elf", "bin"}
TEMP_FRAGMENTS = ("\\appdata\\local\\temp\\", "\\windows\\temp\\", "\\users\\public\\", "\\downloads\\", "/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/downloads/")
MASQUERADE = {
    "svchost.exe": ("\\windows\\system32\\svchost.exe", "\\windows\\syswow64\\svchost.exe"),
    "lsass.exe": ("\\windows\\system32\\lsass.exe",),
    "csrss.exe": ("\\windows\\system32\\csrss.exe",),
    "services.exe": ("\\windows\\system32\\services.exe",),
    "winlogon.exe": ("\\windows\\system32\\winlogon.exe",),
    "smss.exe": ("\\windows\\system32\\smss.exe",),
    "explorer.exe": ("\\windows\\explorer.exe",),
    "spoolsv.exe": ("\\windows\\system32\\spoolsv.exe",),
    "taskhostw.exe": ("\\windows\\system32\\taskhostw.exe",),
}
CMD_RULES = [
    ("proc_encoded_powershell", "high", "T1059.001", "Encoded PowerShell command",
     r"(?i)powershell(?:\.exe)?[^\r\n]{0,200}(?:-(?:enc|encodedcommand|e)\s+[A-Za-z0-9+/=]{20,}|FromBase64String)",
     "PowerShell is running an encoded or Base64-decoded command, a very common malware technique.",
     "Find out who or what started this process and what the command does. Do not run it again. If you did not start it, disconnect from the network and run a full antivirus scan."),
    ("proc_hidden_powershell", "medium", "T1059.001", "Hidden PowerShell window",
     r"(?i)powershell(?:\.exe)?[^\r\n]{0,160}-(?:w|windowstyle)\s+hidden",
     "PowerShell is running with a hidden window, which hides activity from the user.",
     "Check the parent process and the full command line. Hidden PowerShell is normal in a few admin scripts but unusual on a personal PC."),
    ("proc_download_execute", "high", "T1105", "Download-and-execute command",
     r"(?i)(?:curl|wget)(?:\.exe)?\s+[^\r\n|]{0,200}\|\s*(?:ba|z)?sh\b|iwr\s+[^\r\n]{0,120}\|\s*iex|Invoke-WebRequest[^\r\n]{0,120}\|\s*iex|certutil(?:\.exe)?\s+[^\r\n]{0,60}-urlcache|bitsadmin(?:\.exe)?\s+[^\r\n]{0,80}/transfer|mshta(?:\.exe)?\s+https?://|regsvr32(?:\.exe)?\s+[^\r\n]{0,40}/i:https?://",
     "A program is downloading content and executing it directly, which can run malware without saving a normal file.",
     "Stop the process, note the address it contacted, block that address at your firewall, and scan the device."),
    ("proc_reverse_shell", "high", "T1059.004", "Reverse shell command",
     r"/dev/tcp/|\bnc(?:\.exe)?\s+[^\r\n]{0,80}-e\s+|\bncat(?:\.exe)?\s+[^\r\n]{0,80}-e\s+|socat[^\r\n]{0,80}exec:|bash\s+-i\s+>&|python[23]?\s+-c\s+['\"][^\r\n]{0,80}socket",
     "A command is opening a shell to another machine (reverse shell). This is a common way attackers keep remote control.",
     "Disconnect the device from the network, keep the process list as evidence, and investigate the remote address. Rebuild the system if you cannot explain it."),
    ("proc_crypto_miner", "high", "T1496", "Crypto-miner indicators",
     r"stratum\+(?:tcp|ssl)://|\bxmrig\b|\bminerd\b|--donate-level|cryptonight",
     "A process is using crypto-mining pool settings, which slows the device and can be a sign of infection.",
     "End the process, find where it was started from (Task Manager > Startup or cron), remove that file, and scan the device."),
    ("proc_credential_dumping", "high", "T1003", "Credential-dumping tool indicators",
     r"sekurlsa::|lsadump::|\bmimikatz\b|comsvcs\.dll[,\s]+minidump|procdump[^\r\n]{0,60}lsass|reg\s+save\s+hklm\\(?:sam|system|security)|ntdsutil[^\r\n]{0,40}ifm",
     "A process is using commands linked to stealing passwords and password hashes from the system.",
     "Disconnect the device from the network, preserve the process details, and treat all passwords stored on this device as exposed. Change them from another trusted device."),
]
_CMD_RES = [(rid, sev, mitre, title, re.compile(rx), desc, advice) for rid, sev, mitre, title, rx, desc, advice in CMD_RULES]
STARTUP_PATTERNS = [
    (r"(?i)powershell(?:\.exe)?[^\r\n]{0,160}(?:-(?:enc|encodedcommand|e)\s+[A-Za-z0-9+/=]{16,}|-(?:w|windowstyle)\s+hidden|FromBase64String)", "high", "Startup entry runs hidden or encoded PowerShell"),
    (r"(?i)(?:curl|wget)(?:\.exe)?\s+[^\r\n|]{0,160}\|\s*(?:ba|z)?sh\b|certutil(?:\.exe)?[^\r\n]{0,60}-urlcache|mshta(?:\.exe)?\s+https?://|regsvr32(?:\.exe)?[^\r\n]{0,30}/i:https?://", "high", "Startup entry downloads and runs content"),
    (r"(?i)(?:wscript|cscript|mshta|rundll32|regsvr32)(?:\.exe)?[^\r\n]{0,140}(?:\\temp\\|\\downloads\\|/tmp/|https?://)", "high", "Startup entry runs a script from a temporary location or the web"),
    (r"(?i)stratum\+(?:tcp|ssl)://|\bxmrig\b|sekurlsa::|\bmimikatz\b", "high", "Startup entry references a miner or credential-dumping tool"),
    (r"(?i)(?:\\appdata\\local\\temp\\|\\users\\public\\|\\downloads\\|/tmp/|/var/tmp/|/dev/shm/)", "medium", "Startup entry runs from a temporary or download folder"),
]


def _run(args, timeout=15):
    try:
        cp = subprocess.run(args, capture_output=True, text=True, timeout=timeout, errors="replace", shell=False)
        return cp.returncode, cp.stdout or "", cp.stderr or ""
    except Exception as exc:  # noqa: BLE001
        return -1, "", f"{type(exc).__name__}: {exc}"


def system_info() -> dict:
    try:
        user = getpass.getuser()
    except Exception:
        user = os.environ.get("USERNAME") or os.environ.get("USER") or "unknown"
    return {
        "hostname": platform.node() or "unknown", "os": platform.system(), "release": platform.release(),
        "version": platform.version(), "machine": platform.machine(), "user": user,
        "python": platform.python_version(), "checked_at": now_iso(),
    }


def get_processes() -> list:
    procs = []
    if IS_WIN:
        ps = ("Get-CimInstance Win32_Process | Select-Object ProcessId,ParentProcessId,Name,ExecutablePath,CommandLine "
              "| ConvertTo-Json -Compress")
        rc, out, _ = _run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps], timeout=30)
        if rc == 0 and out.strip().startswith(("{", "[")):
            try:
                import json
                data = json.loads(out)
                if isinstance(data, dict):
                    data = [data]
                for p in data:
                    if not isinstance(p, dict):
                        continue
                    name = str(p.get("Name") or "")
                    exe = p.get("ExecutablePath") or ""
                    cmd = p.get("CommandLine") or ""
                    if not exe and cmd:
                        m = re.match(r'\s*("([^"]+)"|(\S+))', cmd)
                        if m:
                            exe = m.group(2) or m.group(3) or ""
                    procs.append({"pid": p.get("ProcessId"), "ppid": p.get("ParentProcessId"), "user": "",
                                  "name": name, "exe": exe, "cmd": cmd or name})
            except Exception:
                procs = []
        if not procs:
            rc, out, _ = _run(["tasklist", "/fo", "csv", "/nh"], timeout=15)
            import csv
            import io
            for row in csv.reader(io.StringIO(out)):
                if len(row) >= 2 and row[1].strip().isdigit():
                    procs.append({"pid": int(row[1]), "ppid": None, "user": "", "name": row[0], "exe": "",
                                  "cmd": row[0]})
    else:
        args = ["ps", "-axo", "pid=,ppid=,user=,etime=,args="] if IS_MAC else ["ps", "-eo", "pid=,ppid=,user=,etimes=,args="]
        rc, out, _ = _run(args, timeout=12)
        if rc == 0:
            for line in out.splitlines():
                parts = line.split(None, 4)
                if len(parts) < 5:
                    continue
                pid, ppid, user, elapsed, args_s = parts
                try:
                    pid_i, ppid_i = int(pid), int(ppid)
                except ValueError:
                    continue
                first = args_s.split()[0] if args_s.split() else ""
                exe = first if ("/" in first or "\\" in first) else ""
                name = os.path.basename((exe or first).replace("\\", "/"))[:60]
                procs.append({"pid": pid_i, "ppid": ppid_i, "user": user, "elapsed": elapsed, "name": name,
                              "exe": exe, "cmd": args_s[:1200]})
    procs.sort(key=lambda p: (p.get("pid") or 0))
    return procs[:600]


def _process_findings(procs: list) -> list:
    findings = []
    mypid = os.getpid()
    seen = set()
    for p in procs:
        pid = p.get("pid")
        if pid == mypid:
            continue
        name = (p.get("name") or "").lower()
        cmd = p.get("cmd") or ""
        exe = (p.get("exe") or "").replace("/", "\\").lower() if IS_WIN else (p.get("exe") or "").lower()
        if IS_WIN and not exe and cmd:
            m = re.match(r'\s*"([^"]+)"', cmd)
            if m:
                exe = m.group(1).replace("/", "\\").lower()
        # 1) Masquerading system process names (Windows only)
        if IS_WIN and name in MASQUERADE and exe and "\\" in exe:
            allowed = MASQUERADE[name]
            if not any(exe.endswith(a) for a in allowed):
                key = ("masq", name, exe)
                if key not in seen:
                    seen.add(key)
                    findings.append({
                        "severity": "high", "title": f"System process name '{p.get('name')}' is running from an unusual path",
                        "detail": f"Process {p.get('name')} (PID {pid}) runs from {truncate(p.get('exe'), 120)} instead of the Windows system folder.",
                        "advice": "This can be a disguised malicious program. Note the file path, end the process, and scan the file with antivirus. If it is not in System32, treat it as suspicious.",
                        "mitre": "T1036.005", "evidence": truncate(p.get("cmd") or p.get("exe"), 200), "rule": "proc_masquerade",
                    })
        # 2) Running from a temporary or download folder
        exe_l = (p.get("exe") or "").lower().replace("/", "\\") if IS_WIN else (p.get("exe") or "").lower()
        is_exec = (name.rsplit(".", 1)[-1] in EXEC_EXT) if "." in name else True
        if exe_l and is_exec and any(frag in exe_l for frag in TEMP_FRAGMENTS) and (IS_WIN or exe_l.startswith("/")):
            key = ("temp", exe_l)
            if key not in seen:
                seen.add(key)
                findings.append({
                    "severity": "medium", "title": "Program is running from a temporary or download folder",
                    "detail": f"{p.get('name')} (PID {pid}) is running from {truncate(p.get('exe'), 120)}. Malware often runs from Temp, Public or Downloads.",
                    "advice": "Check whether you started this program. If not, end it, do not run it again, and scan the file with antivirus.",
                    "mitre": "T1204", "evidence": truncate(cmd or p.get("exe"), 200), "rule": "proc_temp_path",
                })
        # 3) Command-line behaviour rules
        for rid, sev, mitre, title, rx, desc, advice in _CMD_RES:
            m = rx.search(cmd)
            if not m:
                continue
            key = (rid, name, pid)
            if key in seen:
                continue
            seen.add(key)
            findings.append({
                "severity": sev, "title": title, "detail": f"{desc} Process: {p.get('name')} (PID {pid}).",
                "advice": advice, "mitre": mitre, "evidence": truncate(cmd, 220), "rule": rid,
                "pid": pid, "process": p.get("name"),
            })
    findings.sort(key=lambda f: -SEV_RANK.get(f.get("severity", "info"), 0))
    return findings[:25]


def get_startup() -> tuple[list, list]:
    """Returns (entries, notes). Read-only listing of auto-start items."""
    entries, notes = [], []
    if IS_WIN:
        keys = [
            (r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run", "HKLM Run"),
            (r"HKLM\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM Run (32-bit)"),
            (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "HKCU Run"),
            (r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU RunOnce"),
        ]
        for key, label in keys:
            rc, out, _ = _run(["reg", "query", key], timeout=12)
            if rc != 0:
                continue
            for line in out.splitlines():
                m = re.match(r"^\s{2,}(.+?)\s{2,}(REG_\w+)\s{2,}(.*)$", line)
                if m:
                    entries.append({"name": m.group(1).strip(), "command": m.group(3).strip(), "location": label})
        for env, label in (("APPDATA", "User Startup folder"), ("PROGRAMDATA", "All Users Startup folder")):
            base = os.environ.get(env)
            if base:
                folder = Path(base) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
                try:
                    if folder.is_dir():
                        for f in sorted(folder.iterdir())[:40]:
                            if f.is_file():
                                entries.append({"name": f.name, "command": str(f), "location": label})
                except OSError:
                    pass
        rc, out, err = _run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                             "(Get-CimInstance Win32_StartupCommand | Select-Object Name,Command,Location | ConvertTo-Json -Compress)"], timeout=20)
        if rc == 0 and out.strip().startswith(("{", "[")):
            try:
                import json
                data = json.loads(out)
                if isinstance(data, dict):
                    data = [data]
                known = {(e["name"], e["command"]) for e in entries}
                for d in data[:60]:
                    nm, cm, loc = str(d.get("Name") or ""), str(d.get("Command") or ""), str(d.get("Location") or "startup")
                    if (nm, cm) not in known:
                        entries.append({"name": nm, "command": cm, "location": loc[:60]})
            except Exception:
                pass
        if not entries:
            notes.append("No startup entries could be read (permissions or missing tools).")
    elif IS_MAC:
        la = Path.home() / "Library" / "LaunchAgents"
        try:
            if la.is_dir():
                for f in sorted(la.iterdir())[:30]:
                    if f.is_file() and f.suffix == ".plist":
                        entries.append({"name": f.name, "command": str(f), "location": "LaunchAgent"})
        except OSError:
            pass
        notes.append("macOS startup coverage is limited to user LaunchAgents.")
    else:
        auto = Path.home() / ".config" / "autostart"
        try:
            if auto.is_dir():
                for f in sorted(auto.glob("*.desktop"))[:40]:
                    txt = f.read_text(encoding="utf-8", errors="replace")
                    nm = re.search(r"^Name=(.+)$", txt, re.M)
                    ex = re.search(r"^Exec=(.+)$", txt, re.M)
                    entries.append({"name": (nm.group(1).strip() if nm else f.name)[:60],
                                    "command": (ex.group(1).strip() if ex else "")[:500], "location": "XDG autostart"})
        except OSError:
            pass
        rc, out, _ = _run(["crontab", "-l"], timeout=8)
        if rc == 0:
            for line in out.splitlines()[:40]:
                s = line.strip()
                if s and not s.startswith("#") and "=" not in s.split()[0]:
                    entries.append({"name": "user crontab", "command": s[:500], "location": "crontab"})
        rc, out, _ = _run(["systemctl", "list-unit-files", "--state=enabled", "--type=service", "--no-legend", "--no-pager"], timeout=10)
        if rc == 0:
            for line in out.splitlines()[:40]:
                parts = line.split()
                if parts:
                    entries.append({"name": parts[0], "command": "systemd enabled service", "location": "systemd"})
        if not entries:
            notes.append("No autostart entries were found for this user.")
    # de-duplicate
    seen, uniq = set(), []
    for e in entries:
        k = (e.get("name"), e.get("command"))
        if k not in seen:
            seen.add(k)
            uniq.append(e)
    return uniq[:80], notes


def _startup_findings(entries: list) -> list:
    findings, seen = [], set()
    for e in entries:
        cmd = e.get("command") or ""
        loc = e.get("location") or "startup"
        for rx, sev, title in STARTUP_PATTERNS:
            m = re.search(rx, cmd)
            if not m:
                continue
            key = (title, e.get("name"))
            if key in seen:
                continue
            seen.add(key)
            findings.append({
                "severity": sev, "title": title,
                "detail": f"Startup item '{e.get('name')}' ({loc}) runs: {truncate(cmd, 160)}",
                "advice": "Check that you recognise this entry. If not, disable it in Task Manager > Startup apps (or the startup folder / crontab) and remove the file after scanning it.",
                "mitre": "T1547", "evidence": truncate(cmd, 220), "rule": "startup_pattern",
            })
            break
    return findings[:15]


def get_users() -> dict:
    out = {"admins": [], "uid0": [], "human_users": [], "notes": []}
    if IS_WIN:
        rc, txt, _ = _run(["net", "localgroup", "administrators"], timeout=12)
        if rc == 0:
            started = False
            for line in txt.splitlines():
                s = line.strip()
                if s.startswith("---"):
                    started = True
                    continue
                if not started or not s:
                    continue
                if s.startswith("The command completed") or s.startswith("命令成功完成"):
                    break
                if "Alias name" in s or "Comment" in s or "Members" in s or "别名" in s:
                    continue
                out["admins"].append(s)
        else:
            out["notes"].append("Could not read the local Administrators group.")
        names = []
        rc, txt, _ = _run(["net", "user"], timeout=12)
        if rc == 0:
            for line in txt.splitlines():
                if line.strip().startswith("---"):
                    break
                names += [n for n in line.split() if n and not n.startswith("User accounts")]
            started = False
            for line in txt.splitlines():
                if line.strip().startswith("---"):
                    started = True
                    continue
                if started:
                    names += [n for n in line.split() if n]
            out["human_users"] = sorted(set(names))[:60]
    else:
        try:
            with open("/etc/passwd", "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    parts = line.rstrip("\n").split(":")
                    if len(parts) < 7:
                        continue
                    name, uid, shell = parts[0], parts[2], parts[6]
                    if shell.endswith(("nologin", "false", "sync")) or name == "nobody":
                        continue
                    try:
                        uid_i = int(uid)
                    except ValueError:
                        continue
                    if uid_i == 0:
                        out["uid0"].append(name)
                        if name not in out["admins"]:
                            out["admins"].append(name)
                    if uid_i >= 1000:
                        out["human_users"].append(name)
            with open("/etc/group", "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    parts = line.rstrip("\n").split(":")
                    if len(parts) >= 4 and parts[0] in ("sudo", "wheel", "admin") and parts[3]:
                        for member in parts[3].split(","):
                            if member and member not in out["admins"]:
                                out["admins"].append(member)
        except OSError:
            out["notes"].append("Could not read local account files.")
    if len(out["uid0"]) > 1:
        out["notes"].append("More than one account has UID 0 (full root). Usually only root should.")
    return out


def run_endpoint_check() -> dict:
    """Run the full read-only endpoint check and return a JSON-serialisable result."""
    from . import network
    info = system_info()
    notes = []
    findings = []
    try:
        procs = get_processes()
        findings += _process_findings(procs)
    except Exception as exc:  # noqa: BLE001
        procs = []
        notes.append("Process list failed: " + truncate(str(exc), 120))
    ports = []
    try:
        conn = network.get_connections()
        notes += conn.get("notes", [])[:3]
        for f in conn.get("findings", []):
            if f.get("severity") in ("critical", "high", "medium"):
                findings.append(f)
        for s in conn.get("connections", []):
            if s.get("kind") == "listen" or (s.get("proto") == "udp" and not s.get("remote_port")):
                ports.append({"proto": s.get("proto"), "address": s.get("local_addr"), "port": s.get("local_port"),
                              "process": s.get("process"), "pid": s.get("pid")})
        ports.sort(key=lambda x: (x.get("port") or 0))
    except Exception as exc:  # noqa: BLE001
        notes.append("Socket check failed: " + truncate(str(exc), 120))
    try:
        startup, snotes = get_startup()
        notes += snotes
        findings += _startup_findings(startup)
    except Exception as exc:  # noqa: BLE001
        startup = []
        notes.append("Startup check failed: " + truncate(str(exc), 120))
    try:
        users = get_users()
        notes += users.get("notes", [])
    except Exception as exc:  # noqa: BLE001
        users = {"admins": [], "uid0": [], "human_users": [], "notes": []}
        notes.append("Account check failed: " + truncate(str(exc), 120))
    findings.sort(key=lambda f: -SEV_RANK.get(f.get("severity", "info"), 0))
    findings = findings[:60]
    # de-duplicate notes
    notes = list(dict.fromkeys(n for n in notes if n))[:8]
    return {
        "target": info["hostname"], "checked_at": now_iso(), "system": info,
        "process_count": len(procs), "processes": procs[:80], "startup": startup[:60], "ports": ports[:60],
        "users": users, "findings": findings, "notes": notes,
    }
