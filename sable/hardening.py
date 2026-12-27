"""Sable hardening checks - read-only checks of this device, plus a static checklist."""
from __future__ import annotations

import datetime as _dt
import json
import os
import platform
import re
import shutil
import subprocess
from pathlib import Path

from .util import now_iso, truncate

IS_WIN = platform.system() == "Windows"
IS_MAC = platform.system() == "Darwin"
CHECKLIST_PATH = Path(__file__).parent / "rules" / "hardening.json"


def get_checklist() -> dict:
    try:
        with open(CHECKLIST_PATH, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {"groups": []}


def _run(args, timeout=15):
    try:
        cp = subprocess.run(args, capture_output=True, text=True, timeout=timeout, errors="replace", shell=False)
        return cp.returncode, cp.stdout or "", cp.stderr or ""
    except Exception as exc:  # noqa: BLE001
        return -1, "", f"{type(exc).__name__}: {exc}"


def _check(fid, title, status, detail, advice, category):
    return {"id": fid, "title": title, "status": status, "detail": detail, "advice": advice, "category": category}


def _check_firewall():
    adv_win = "Open Windows Security > Firewall & network protection and turn on Domain, Private and Public. Or in an admin PowerShell: Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True"
    if IS_WIN:
        rc, out, _ = _run(["netsh", "advfirewall", "show", "allprofiles", "state"], timeout=12)
        states = re.findall(r"State\s+(ON|OFF)", out)
        if states:
            if all(s == "ON" for s in states):
                return _check("firewall", "Firewall", "ok", "Windows Firewall is ON for all %d profile(s)." % len(states),
                              "Keep it on. Allow only apps you trust.", "Network")
            return _check("firewall", "Firewall", "risk", "Windows Firewall is OFF for at least one profile (%s)." % ", ".join(states),
                          adv_win, "Network")
        return _check("firewall", "Firewall", "unknown", "Could not read the firewall state (localised Windows or no permission).", adv_win, "Network")
    if IS_MAC:
        rc, out, _ = _run(["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"], timeout=8)
        if rc == 0:
            if "enabled" in out.lower():
                return _check("firewall", "Firewall", "ok", "macOS application firewall is enabled.", "Keep it on.", "Network")
            return _check("firewall", "Firewall", "risk", "macOS application firewall appears to be disabled.", "System Settings > Network > Firewall > turn it on.", "Network")
        return _check("firewall", "Firewall", "unknown", "Could not read the macOS firewall state.", "System Settings > Network > Firewall > turn it on.", "Network")
    # Linux
    advice = "Enable a default-deny firewall, e.g. sudo ufw default deny incoming && sudo ufw enable, or apply an nftables ruleset."
    results = {}
    if shutil.which("ufw"):
        rc, out, _ = _run(["ufw", "status"], timeout=8)
        if rc == 0 and "status:" in out.lower():
            active = "status: active" in out.lower()
            results["ufw"] = (active, out.strip().splitlines()[0] if out.strip() else "")
            if active:
                return _check("firewall", "Firewall", "ok", "ufw is active (default-deny incoming is the usual setup).", "Review rules with: sudo ufw status verbose", "Network")
            if "inactive" in out.lower():
                return _check("firewall", "Firewall", "risk", "ufw is installed but inactive.", advice, "Network")
    if shutil.which("nft"):
        rc, out, err = _run(["nft", "list", "ruleset"], timeout=8)
        if rc == 0:
            n = len([l for l in out.splitlines() if l.strip() and not l.strip().startswith("#")])
            if n > 0:
                return _check("firewall", "Firewall", "ok", "nftables has %d rule line(s) loaded." % n, "Review rules with: sudo nft list ruleset", "Network")
            return _check("firewall", "Firewall", "warn", "nftables is present but the ruleset is empty.", advice, "Network")
        results["nft"] = (err or "permission denied").strip()[:120]
    if shutil.which("iptables"):
        rc, out, err = _run(["iptables", "-S"], timeout=8)
        if rc == 0:
            rules = [l for l in out.splitlines() if l.startswith("-A ")]
            if rules:
                return _check("firewall", "Firewall", "ok", "iptables has %d rule(s) loaded." % len(rules), "Review rules with: sudo iptables -S", "Network")
            return _check("firewall", "Firewall", "warn", "iptables has no rules beyond the default policies.", advice, "Network")
        results["iptables"] = (err or "permission denied").strip()[:120]
    if not results:
        return _check("firewall", "Firewall", "unknown", "No supported firewall tool (ufw, nft, iptables) was found on this system.", advice, "Network")
    detail = "Firewall state could not be read without more privileges (" + "; ".join(f"{k}: {v[1] if isinstance(v, tuple) else v}" for k, v in results.items() if not (isinstance(v, tuple) and v[0] is True))[:160] + ")."
    return _check("firewall", "Firewall", "unknown", detail, advice + " On a desktop, check with: sudo ufw status; on a container, host firewall rules are not visible.", "Network")


def _check_encryption():
    if IS_WIN:
        rc, out, _ = _run(["manage-bde", "-status", "C:"], timeout=12)
        if rc == 0 and out.strip():
            if re.search(r"Protection On", out, re.I) or re.search(r"Percentage Encrypted:\s*100", out):
                return _check("encryption", "Disk encryption", "ok", "BitLocker reports protection is on for C:.", "Keep the recovery key safe (Microsoft account or printed).", "Device")
            if re.search(r"Protection Off", out, re.I):
                return _check("encryption", "Disk encryption", "warn", "BitLocker is installed but protection is off for C:.",
                              "Settings > Privacy & security > Device encryption (or Control Panel > BitLocker Drive Encryption) to turn it on. Save the recovery key.", "Device")
        return _check("encryption", "Disk encryption", "unknown", "Could not read BitLocker status (Home edition, localised Windows or no admin rights).",
                      "Check Settings > Privacy & security > Device encryption. If your PC supports it, turn it on and save the recovery key.", "Device")
    if IS_MAC:
        rc, out, _ = _run(["fdesetup", "status"], timeout=10)
        if rc == 0:
            if "FileVault is On" in out:
                return _check("encryption", "Disk encryption", "ok", "FileVault is on.", "Keep your recovery key safe.", "Device")
            if "FileVault is Off" in out:
                return _check("encryption", "Disk encryption", "warn", "FileVault is off.", "System Settings > Privacy & Security > FileVault > Turn On.", "Device")
        return _check("encryption", "Disk encryption", "unknown", "Could not read FileVault status.", "System Settings > Privacy & Security > FileVault.", "Device")
    if Path("/.dockerenv").exists() or Path("/run/.containerenv").exists():
        return _check("encryption", "Disk encryption", "na", "Sable is running in a container, so host disk encryption is not visible from here.",
                      "Run this check on the real machine (Windows PC or Flux OS desktop) to see disk encryption status.", "Device")
    if shutil.which("lsblk"):
        rc, out, _ = _run(["lsblk", "-o", "TYPE"], timeout=8)
        if rc == 0:
            types = [l.strip() for l in out.splitlines()]
            if "crypt" in types:
                return _check("encryption", "Disk encryption", "ok", "At least one LUKS/crypt mapping is active.", "Make sure the root filesystem and swap are on encrypted volumes.", "Device")
            return _check("encryption", "Disk encryption", "warn", "No LUKS/crypt mapping was detected on this system.", "Plan full-disk encryption (LUKS) with your next install or reinstall; back up first.", "Device")
    return _check("encryption", "Disk encryption", "unknown", "Could not check disk encryption on this system.", "Check with: lsblk -o NAME,TYPE,FSTYPE | grep crypt", "Device")


def _check_updates():
    if IS_WIN:
        ps = "(Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 1 HotFixID,InstalledOn | ConvertTo-Json -Compress)"
        rc, out, _ = _run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps], timeout=25)
        if rc == 0 and out.strip():
            try:
                m_id = re.search(r'"HotFixID"\s*:\s*"([^"]+)"', out)
                hotfix = m_id.group(1) if m_id else "latest hotfix"
                ts = re.search(r"/Date\((\d+)\)/", out)
                if ts:
                    when = _dt.datetime.fromtimestamp(int(ts.group(1)) / 1000.0, _dt.timezone.utc)
                    age = (_dt.datetime.now(_dt.timezone.utc) - when).days
                    if age <= 45:
                        return _check("updates", "Operating system updates", "ok", f"Latest hotfix {hotfix} was installed {age} day(s) ago.", "Keep Windows Update on automatic and restart when asked.", "Device")
                    return _check("updates", "Operating system updates", "warn", f"The latest hotfix ({hotfix}) was installed {age} days ago.", "Open Settings > Windows Update, install all updates and restart. Turn on automatic updates.", "Device")
                if m_id:
                    return _check("updates", "Operating system updates", "unknown", f"Latest hotfix found: {hotfix} (install date not available).", "Check Settings > Windows Update to confirm updates are current.", "Device")
            except Exception:
                pass
        return _check("updates", "Operating system updates", "unknown", "Could not read the Windows update history.",
                      "Open Settings > Windows Update, check for updates and turn on automatic updates.", "Device")
    if IS_MAC:
        return _check("updates", "Operating system updates", "unknown", "Sable does not run a network update check on macOS.", "System Settings > General > Software Update: install all updates and turn on automatic updates.", "Device")
    # Linux
    if Path("/var/run/reboot-required").exists():
        return _check("updates", "Operating system updates", "warn", "A reboot is required to finish installing updates.", "Save your work and reboot when convenient so security patches take effect.", "Device")
    newest = None
    for p in ("/var/log/dpkg.log", "/var/log/apt/history.log", "/var/log/dnf.rpm.log", "/var/log/pacman.log"):
        try:
            if Path(p).exists():
                m = Path(p).stat().st_mtime
                newest = m if newest is None else max(newest, m)
        except OSError:
            pass
    if newest is None:
        if Path("/.dockerenv").exists():
            return _check("updates", "Operating system updates", "na", "No package-manager log is visible in this container.",
                          "Run this check on the real machine (Windows PC or Flux OS desktop).", "Device")
        return _check("updates", "Operating system updates", "unknown", "Could not find a package-manager log to date the last update.",
                      "Install pending updates with your package manager, e.g. sudo apt update && sudo apt upgrade. Turn on automatic security updates.", "Device")
    age = int((_dt.datetime.now(_dt.timezone.utc).timestamp() - newest) // 86400)
    if age <= 14:
        return _check("updates", "Operating system updates", "ok", f"Package manager activity {age} day(s) ago (auto-updates may have run).", "Keep automatic security updates on and reboot after kernel updates.", "Device")
    if age <= 45:
        return _check("updates", "Operating system updates", "unknown", f"Last recorded package-manager activity was {age} days ago.", "Confirm with your package manager (e.g. sudo apt update && sudo apt upgrade) that updates are current.", "Device")
    return _check("updates", "Operating system updates", "warn", f"No package-manager activity for {age} days.", "Install pending updates (e.g. sudo apt update && sudo apt upgrade) and turn on automatic security updates.", "Device")


def _check_antivirus():
    if IS_WIN:
        ps = "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureAge | ConvertTo-Json -Compress"
        rc, out, _ = _run(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps], timeout=20)
        if rc == 0 and out.strip():
            av = re.search(r'"AntivirusEnabled"\s*:\s*(true|false)', out, re.I)
            rt = re.search(r'"RealTimeProtectionEnabled"\s*:\s*(true|false)', out, re.I)
            sig = re.search(r'"AntivirusSignatureAge"\s*:\s*(\d+)', out, re.I)
            av_on = bool(av and av.group(1).lower() == "true")
            rt_on = bool(rt and rt.group(1).lower() == "true")
            if not av_on or not rt_on:
                return _check("antivirus", "Antivirus / real-time protection", "risk", "Microsoft Defender real-time protection is OFF or not reporting.",
                              "Open Windows Security > Virus & threat protection and turn real-time protection on. If a third-party antivirus is installed, check it is active.", "Device")
            if sig and int(sig.group(1)) > 7:
                return _check("antivirus", "Antivirus / real-time protection", "warn", f"Defender signatures are {sig.group(1)} days old.",
                              "Open Windows Security > Virus & threat protection > Check for updates.", "Device")
            return _check("antivirus", "Antivirus / real-time protection", "ok", "Microsoft Defender antivirus and real-time protection are on.", "Run a full scan monthly.", "Device")
        return _check("antivirus", "Antivirus / real-time protection", "unknown", "Could not read Microsoft Defender status.",
                      "Open Windows Security > Virus & threat protection and confirm real-time protection is on.", "Device")
    if IS_MAC:
        return _check("antivirus", "Antivirus / real-time protection", "unknown", "macOS has built-in malware protection (XProtect), but Sable cannot read its state.", "Keep macOS updated and avoid installing software from unknown sources.", "Device")
    if shutil.which("clamscan"):
        return _check("antivirus", "Antivirus / real-time protection", "ok", "ClamAV is installed.", "Update signatures with freshclam and schedule regular scans.", "Device")
    return _check("antivirus", "Antivirus / real-time protection", "na", "No antivirus check applies here. Linux desktops and servers usually rely on updates, least privilege and monitoring.",
                  "Keep automatic security updates on, run Sable's checks, and install ClamAV if you exchange files with Windows PCs.", "Device")


def _check_mac():
    if not (platform.system() == "Linux"):
        return _check("mac", "AppArmor / SELinux", "na", "Not applicable to this operating system.", "macOS uses SIP and XProtect, which are on by default.", "Device")
    if shutil.which("getenforce"):
        rc, out, _ = _run(["getenforce"], timeout=6)
        if rc == 0:
            st = out.strip().lower()
            if st == "enforcing":
                return _check("mac", "AppArmor / SELinux", "ok", "SELinux is in enforcing mode.", "Keep it enforcing; do not disable it for convenience.", "Device")
            return _check("mac", "AppArmor / SELinux", "warn", f"SELinux is in '{out.strip() or 'unknown'}' mode.", "Set SELinux to enforcing: sudo setenforce 1 and edit /etc/selinux/config (SELINUX=enforcing).", "Device")
    if shutil.which("aa-status"):
        rc, out, _ = _run(["aa-status"], timeout=6)
        if rc == 0:
            m = re.search(r"(\d+)\s+profiles are in enforce mode", out)
            if m and int(m.group(1)) > 0:
                return _check("mac", "AppArmor / SELinux", "ok", f"AppArmor is enabled with {m.group(1)} profile(s) in enforce mode.", "Keep AppArmor enabled.", "Device")
            return _check("mac", "AppArmor / SELinux", "warn", "AppArmor is installed but has no profiles in enforce mode.", "Enable AppArmor profiles for your services; check: sudo aa-status", "Device")
    if Path("/.dockerenv").exists():
        return _check("mac", "AppArmor / SELinux", "na", "Mandatory access control is not visible from inside this container.", "Run this check on the real machine.", "Device")
    return _check("mac", "AppArmor / SELinux", "unknown", "Neither SELinux nor AppArmor tools were found.", "Install and enable AppArmor (Ubuntu/Debian) or SELinux (Fedora/RHEL).", "Device")


# Auto-fix suggestions for each live check. Sable shows the exact steps and commands but never runs
# system-changing commands itself: the user stays in control and can undo each change.
FIX_PLANS = {
    "firewall": {
        "title": "Turn on the firewall",
        "summary": "Turn on the built-in firewall so other machines on the network or internet cannot open connections to your services.",
        "risk": "low",
        "reversible": True,
        "auto": False,
        "steps": ["Open the firewall settings for your operating system using the commands below.",
                  "Turn it on for all network profiles (Domain, Private and Public on Windows).",
                  "Allow only the apps and ports you actually use. Re-run the hardening check afterwards."],
        "commands": {
            "windows": ["netsh advfirewall set allprofiles state on",
                        "# Or PowerShell (admin): Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True"],
            "linux": ["sudo ufw default deny incoming", "sudo ufw default allow outgoing", "sudo ufw enable",
                      "# Fedora/RHEL: sudo systemctl enable --now firewalld"],
            "mac": ["sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on"],
        },
        "undo": "Windows: turn the profile off in Windows Security. Linux: sudo ufw disable (only on a trusted network).",
    },
    "encryption": {
        "title": "Turn on disk encryption",
        "summary": "Encrypt the disk so a stolen laptop or drive cannot be read. BitLocker (Windows), FileVault (macOS) or LUKS (Linux).",
        "risk": "medium",
        "reversible": False,
        "auto": False,
        "steps": ["Back up your files and save the recovery key somewhere safe BEFORE you start.",
                  "Turn on the built-in disk encryption for your OS.",
                  "Restart and confirm the device asks for the unlock password/PIN at boot."],
        "commands": {
            "windows": ["manage-bde -status C:",
                        "# Enable in Settings > Privacy & security > Device encryption, or (admin): manage-bde -on C: -used -RecoveryPassword"],
            "linux": ["lsblk -o NAME,TYPE,FSTYPE | grep crypt",
                      "# Turn on LUKS during installation (Ubuntu installer: 'Encrypt disk'). Converting an existing system needs care; back up first."],
            "mac": ["fdesetup status", "sudo fdesetup enable"],
        },
        "undo": "Windows: turn off device encryption and delete the recovery key. macOS: sudo fdesetup disable. Keep backups first.",
    },
    "updates": {
        "title": "Install operating system updates",
        "summary": "Install all pending security updates and turn on automatic updates. Most real breaches start with an unpatched program.",
        "risk": "low",
        "reversible": False,
        "auto": False,
        "steps": ["Open the update settings for your OS and check for updates.",
                  "Install everything offered, including firmware and browser updates, then restart.",
                  "Turn on automatic updates and re-run the hardening check."],
        "commands": {
            "windows": ["# Settings > Windows Update > Check for updates (install all and restart)", "powershell: Install-Module PSWindowsUpdate -Force; Get-WindowsUpdate -Install -AcceptAll -AutoReboot"],
            "linux": ["sudo apt update && sudo apt upgrade -y", "# Automatic security updates: sudo dpkg-reconfigure --priority=low unattended-upgrades"],
            "mac": ["softwareupdate --list", "sudo softwareupdate --install --all --restart"],
        },
        "undo": "Updates cannot be undone safely. If a new update breaks an app, restore from your backup rather than uninstalling security fixes.",
    },
    "antivirus": {
        "title": "Turn on antivirus real-time protection",
        "summary": "Turn real-time antivirus protection back on (Microsoft Defender or your chosen antivirus) and update its signatures.",
        "risk": "low",
        "reversible": True,
        "auto": False,
        "steps": ["Open Windows Security > Virus & threat protection.",
                  "Turn real-time protection and cloud-delivered protection on, then click 'Check for updates'.",
                  "Run a quick scan and re-run the hardening check."],
        "commands": {
            "windows": ["powershell: Set-MpPreference -DisableRealtimeMonitoring $false", "powershell: Update-MpSignature", "powershell: Start-MpScan -ScanType QuickScan"],
            "linux": ["sudo freshclam  # if ClamAV is installed", "clamscan -r ~/Downloads"],
            "mac": ["# macOS: keep XProtect and Gatekeeper on; install software only from the App Store or trusted developers."],
        },
        "undo": "Turn real-time protection off again only if it conflicts with a trusted app, and add an exclusion for that app instead.",
    },
    "mac": {
        "title": "Enable AppArmor or SELinux",
        "summary": "Turn on Linux mandatory access control so a compromised service is limited in what it can read or change.",
        "risk": "medium",
        "reversible": True,
        "auto": False,
        "steps": ["Check which MAC system your distribution uses (AppArmor on Ubuntu/Debian, SELinux on Fedora/RHEL).",
                  "Install or enable the profiles and put the system in enforcing mode.",
                  "Re-run the hardening check. If an app breaks, add a targeted profile rather than disabling it globally."],
        "commands": {
            "windows": ["# Not applicable on Windows: Windows uses its own protected security features."],
            "linux": ["sudo aa-status  # AppArmor profile count", "sudo systemctl enable --now apparmor", "# SELinux: sudo setenforce 1 ; set SELINUX=enforcing in /etc/selinux/config"],
            "mac": ["# Not applicable on macOS: SIP and XProtect are on by default."],
        },
        "undo": "SELinux: sudo setenforce 0 temporarily; AppArmor: sudo systemctl stop apparmor. Use only while fixing a broken profile.",
    },
}


def selftest() -> dict:
    checks = []
    ids = ["firewall", "encryption", "updates", "antivirus", "mac"]
    ok = all(i in FIX_PLANS and FIX_PLANS[i].get("summary") and len(FIX_PLANS[i].get("steps", [])) >= 2
             and isinstance(FIX_PLANS[i].get("commands"), dict) and FIX_PLANS[i].get("undo") for i in ids)
    checks.append({"name": "auto-fix plans exist for every live check", "ok": ok, "detail": f"plans={sorted(FIX_PLANS)}"})
    try:
        cl = get_checklist()
        groups = cl.get("groups") or []
        items = [it for g in groups for it in (g.get("items") or [])]
        ok2 = len(groups) >= 5 and len(items) >= 40 and all(it.get("how") for it in items)
        checks.append({"name": "hardening checklist loads with how-to steps", "ok": ok2, "detail": f"{len(groups)} groups, {len(items)} items"})
    except Exception as exc:  # noqa: BLE001
        checks.append({"name": "hardening checklist loads with how-to steps", "ok": False, "detail": str(exc)[:120]})
    try:
        res = run_checks()
        ids_out = {c["id"] for c in res["checks"]}
        ok3 = bool(ids_out & set(ids)) and all(c.get("fix") for c in res["checks"] if c["id"] in FIX_PLANS)
        checks.append({"name": "run_checks attaches a fix plan to each known check", "ok": ok3, "detail": f"checks={sorted(ids_out)}"})
    except Exception as exc:  # noqa: BLE001
        checks.append({"name": "run_checks attaches a fix plan to each known check", "ok": False, "detail": str(exc)[:120]})
    passed = sum(1 for c in checks if c["ok"])
    return {"name": "Hardening Auto-Fix", "ok": passed == len(checks), "passed": passed, "total": len(checks), "checks": checks,
            "summary": f"{passed}/{len(checks)} hardening auto-fix checks passed"}


def run_checks() -> dict:
    """Run read-only hardening checks for this device. Returns checks, findings and checklist."""
    checks = []
    for fn in (_check_firewall, _check_encryption, _check_updates, _check_antivirus, _check_mac):
        try:
            checks.append(fn())
        except Exception as exc:  # noqa: BLE001
            checks.append(_check("error", fn.__name__, "unknown", "Check failed: " + truncate(str(exc), 120), "", "Device"))
    for c in checks:
        c["fix"] = FIX_PLANS.get(c.get("id"))
    findings = []
    for c in checks:
        if c["status"] == "risk":
            findings.append({"severity": "high", "title": "Hardening: " + c["title"], "detail": c["detail"], "advice": c["advice"],
                             "mitre": None, "evidence": c["detail"][:200], "rule": "hardening_" + c["id"]})
        elif c["status"] == "warn":
            findings.append({"severity": "medium", "title": "Hardening: " + c["title"], "detail": c["detail"], "advice": c["advice"],
                             "mitre": None, "evidence": c["detail"][:200], "rule": "hardening_" + c["id"]})
    return {
        "target": platform.node() or "this device", "checked_at": now_iso(), "os": platform.system(),
        "checks": checks, "findings": findings, "summary": {
            "ok": sum(1 for c in checks if c["status"] == "ok"),
            "warn": sum(1 for c in checks if c["status"] == "warn"),
            "risk": sum(1 for c in checks if c["status"] == "risk"),
            "unknown": sum(1 for c in checks if c["status"] == "unknown"),
            "na": sum(1 for c in checks if c["status"] == "na"),
        },
        "checklist": get_checklist(),
    }
