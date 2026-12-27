"""Sable auto-response - per-alert-type actions, IP blocking and quarantine.

Rules are OFF by default (safe by default). For each alert type the user can choose actions
(block_ip, kill_process, quarantine_file, lock_account, raise_alert) and a mode:
  enforce   - Sable carries out the safe actions it can (with guardrails)
  recommend - Sable only lists what it would do
Every action is logged and appended to the hash-chained evidence log. Guardrails: loopback,
link-local, multicast and reserved IPs are refused, system folders are never quarantined, Sable
never kills itself or PID 1, quarantine moves files instead of deleting them, and account locking
is recorded (and applied to the OS only when privileges allow).
"""
from __future__ import annotations

import hashlib
import ipaddress
import os
import platform
import re
import shutil
import signal
import subprocess
import tempfile
import time
from pathlib import Path

from . import detections
from .util import now_iso, truncate, utc_now

ALLOWED_ACTIONS = ["block_ip", "kill_process", "quarantine_file", "lock_account", "raise_alert"]

TYPE_INFO = {
    "data_theft": {"label": "Data theft & leaks", "description": "Database reads, bulk exports, big transfers, new admins, stolen sessions."},
    "ransomware": {"label": "Ransomware behaviour", "description": "Mass encryption or rename, backup or shadow-copy deletion, ransom notes."},
    "credential": {"label": "Credential attacks", "description": "Spraying, stuffing, failures-then-success, impossible travel, MFA abuse."},
    "web_app": {"label": "Web app & API attacks", "description": "Injection, traversal, SSRF, bad auth, scanners and XSS."},
    "insider": {"label": "Insider & lateral movement", "description": "New services, remote tools, SMB/RDP/WinRM, LOLBins, rogue accounts."},
    "supply_chain": {"label": "Supply chain & dependencies", "description": "Remote installs, install hooks, look-alike packages, TLS checks off, CI secrets, vulnerable software."},
}
SEV_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
USER_RE = re.compile(r"^[A-Za-z0-9._@\\-]{1,64}$")


def catalog() -> list:
    cats = detections.categories()
    out = []
    for tid, info in TYPE_INFO.items():
        c = cats.get(tid, {})
        out.append({
            "type": tid, "label": info["label"], "description": info["description"],
            "default_actions": [a for a in (c.get("auto") or ["raise_alert"]) if a in ALLOWED_ACTIONS],
            "allowed_actions": ALLOWED_ACTIONS,
        })
    return out


def get_rules(store) -> dict:
    rules = store.kv_get("auto_rules", {}) or {}
    if not isinstance(rules, dict):
        rules = {}
    out = {}
    for tid in TYPE_INFO:
        r = rules.get(tid) or {}
        out[tid] = {"enabled": bool(r.get("enabled")), "enforce": bool(r.get("enforce")),
                    "actions": [a for a in (r.get("actions") or []) if a in ALLOWED_ACTIONS]}
    return out


def save_rule(store, type_: str, enabled: bool, actions=None, enforce: bool = False) -> dict:
    if type_ not in TYPE_INFO:
        return {"error": "Unknown alert type: " + str(type_)}
    rules = get_rules(store)
    default_actions = next((c["default_actions"] for c in catalog() if c["type"] == type_), ["raise_alert"])
    acts = [str(a) for a in (actions if actions is not None else rules[type_]["actions"] or default_actions) if str(a) in ALLOWED_ACTIONS]
    acts = list(dict.fromkeys(acts))
    if enabled and not acts:
        acts = ["raise_alert"]
    rules[type_] = {"enabled": bool(enabled), "enforce": bool(enforce), "actions": acts}
    store.kv_set("auto_rules", rules)
    return {"rule": {"type": type_, **rules[type_]}, "rules": rules}


def get_log(store) -> list:
    items = store.kv_get("auto_log", []) or []
    return items if isinstance(items, list) else []


def _log(store, entry: dict) -> None:
    items = get_log(store)
    items.append(entry)
    store.kv_set("auto_log", items[-80:])


def alert_type(alert: dict) -> str | None:
    extra = ((alert.get("details") or {}).get("extra") or {})
    t = extra.get("category") or extra.get("type")
    if t in TYPE_INFO:
        return t
    return None


def _indicators(alert: dict) -> dict:
    extra = ((alert.get("details") or {}).get("extra") or {})
    ind = extra.get("indicators") if isinstance(extra.get("indicators"), dict) else {}
    return {
        "ips": [str(x) for x in (ind.get("ips") or []) if isinstance(x, (str, int))][:8],
        "users": [str(x) for x in (ind.get("users") or []) if isinstance(x, (str, int))][:6],
        "paths": [str(x) for x in (ind.get("paths") or []) if isinstance(x, (str, int))][:6],
        "pids": [int(x) for x in (ind.get("pids") or []) if isinstance(x, (int, float)) or str(x).isdigit()][:6],
    }


# =====================================================================
# Blocklist and firewall rules
# =====================================================================
def _blockable(ip: str):
    try:
        addr = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        return False, "That is not a valid IP address."
    if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified or addr.is_reserved:
        return False, "Refusing to block a loopback, link-local, multicast, reserved or unspecified address."
    if not (addr.is_global or addr.is_private):
        return False, "Refusing to block this address range."
    return True, str(addr)


def list_blocks(store) -> list:
    items = store.kv_get("blocklist", []) or []
    return items if isinstance(items, list) else []


def _save_blocks(store, items) -> None:
    store.kv_set("blocklist", items[-300:])


def apply_firewall_block(ip: str, remove: bool = False) -> dict:
    """Try to add or remove a real firewall rule. Never fails hard: returns applied False with a note."""
    if os.environ.get("SABLE_NO_FIREWALL") == "1":
        return {"applied": False, "method": "disabled", "note": "Firewall changes are disabled by SABLE_NO_FIREWALL=1."}
    system = platform.system()
    if system == "Windows":
        rule = f"Sable Block {ip}"
        if remove:
            args = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule}"]
        else:
            args = ["netsh", "advfirewall", "firewall", "add", "rule", f"name={rule}", "dir=in", "action=block", f"remoteip={ip}"]
        method = "Windows Firewall (netsh advfirewall)"
    else:
        if not shutil.which("iptables"):
            return {"applied": False, "method": "none",
                    "note": "No supported firewall command was found (iptables on Linux/macOS, netsh on Windows). The IP is on Sable's blocklist only."}
        args = ["iptables", "-D" if remove else "-I", "INPUT", "-s", ip, "-j", "DROP"]
        method = "iptables"
    try:
        cp = subprocess.run(args, capture_output=True, text=True, timeout=8, errors="replace")
        if cp.returncode == 0:
            return {"applied": True, "method": method, "note": ("Firewall rule removed." if remove else "Firewall rule added.")}
        err = (cp.stderr or cp.stdout or "").strip().splitlines()
        msg = err[0][:160] if err else f"exit code {cp.returncode}"
        return {"applied": False, "method": method,
                "note": ("The firewall rule could not be removed (" + msg + "). The IP is still on Sable's blocklist."
                         if remove else
                         "The firewall rule was not applied (" + msg + "). Run Sable as administrator/root or add the rule in your firewall. The IP is still on Sable's blocklist.")}
    except Exception as exc:  # noqa: BLE001
        return {"applied": False, "method": method, "note": "Firewall command failed: " + truncate(str(exc), 140)}


def add_block(store, ip: str, reason: str = "", source: str = "Sable", rule: str = "", apply_fw: bool = True) -> dict:
    ok, val = _blockable(ip)
    if not ok:
        return {"ok": False, "error": val, "ip": str(ip)}
    blocks = list_blocks(store)
    for b in blocks:
        if b.get("ip") == val:
            return {"ok": True, "existing": True, "entry": b}
    fw = apply_firewall_block(val) if apply_fw else {"applied": False, "method": "skipped", "note": "Firewall change was not requested."}
    entry = {"ip": val, "reason": truncate(reason, 160), "source": str(source)[:80], "rule": str(rule)[:80], "at": now_iso(), "firewall": fw}
    blocks.append(entry)
    _save_blocks(store, blocks)
    return {"ok": True, "existing": False, "entry": entry}


def remove_block(store, ip: str, apply_fw: bool = True) -> dict:
    blocks = list_blocks(store)
    found = next((b for b in blocks if b.get("ip") == str(ip).strip()), None)
    if not found:
        return {"ok": False, "error": "That IP is not on the blocklist."}
    fw = apply_firewall_block(found["ip"], remove=True) if apply_fw else {"applied": False, "method": "skipped", "note": "Firewall change was not requested."}
    blocks = [b for b in blocks if b.get("ip") != found["ip"]]
    _save_blocks(store, blocks)
    return {"ok": True, "removed": found["ip"], "firewall": fw, "blocklist": blocks}


# =====================================================================
# Quarantine (reversible file move, no deletion)
# =====================================================================
def _system_dir(path: Path) -> bool:
    s = str(path)
    if platform.system() == "Windows":
        low = s.lower().replace("/", "\\")
        return low.startswith(("c:\\windows", "c:\\program files", "c:\\program files (x86)", "c:\\programdata"))
    for pre in ("/bin", "/boot", "/dev", "/etc", "/lib", "/lib32", "/lib64", "/proc", "/root", "/sbin", "/sys", "/usr", "/run"):
        if s == pre or s.startswith(pre + "/"):
            return True
    return False


def quarantine_file(data_dir, path: str, alert_id=None, reason: str = "") -> dict:
    """Move one file into <data_dir>/quarantine and record its SHA-256. Never deletes data."""
    data_dir = Path(data_dir)
    try:
        p = Path(str(path)).expanduser()
        rp = p.resolve()
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "status": "failed", "note": "Bad path: " + truncate(str(exc), 100)}
    if not rp.exists() or not rp.is_file():
        return {"ok": False, "status": "skipped", "note": "File not found (already moved or never existed): " + str(rp)[:120]}
    if _system_dir(rp) or _system_dir(rp.parent):
        return {"ok": False, "status": "skipped", "note": "Refusing to quarantine a file in a system folder: " + str(rp)[:120]}
    qdir = (data_dir / "quarantine").resolve()
    evdir = (data_dir / "evidence").resolve()
    if str(rp).startswith(str(qdir) + os.sep) or str(rp).startswith(str(evdir) + os.sep):
        return {"ok": False, "status": "skipped", "note": "Refusing to quarantine a file that is already in Sable's quarantine or evidence folder."}
    try:
        size = rp.stat().st_size
    except OSError as exc:
        return {"ok": False, "status": "failed", "note": "Could not read file details: " + str(exc)[:100]}
    if size > 300 * 1024 * 1024:
        return {"ok": False, "status": "skipped", "note": "File is larger than 300 MB; move it manually after checking it."}
    try:
        digest = hashlib.sha256(rp.read_bytes()).hexdigest()
    except OSError as exc:
        return {"ok": False, "status": "failed", "note": "Could not read file: " + str(exc)[:100]}
    qdir.mkdir(parents=True, exist_ok=True)
    stamp = utc_now().strftime("%Y%m%dT%H%M%SZ")
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", rp.name)[:80] or "file"
    dest = qdir / f"{stamp}-{digest[:8]}-{safe}"
    try:
        shutil.move(str(rp), str(dest))
    except OSError as exc:
        return {"ok": False, "status": "failed", "note": "Could not move the file: " + str(exc)[:100]}
    record = {"at": now_iso(), "original": str(rp), "stored": str(dest), "sha256": digest, "size": size, "alert_id": alert_id,
              "rule": reason[:80]}
    return {"ok": True, "status": "done", "note": f"Moved to quarantine as {dest.name} (SHA-256 {digest[:16]}...).", "record": record}


def list_quarantine(store) -> list:
    items = store.kv_get("quarantine", []) or []
    return items if isinstance(items, list) else []


def _kill_pid(pid: int) -> tuple[bool, str]:
    if pid <= 1:
        return False, "Refused: PID 1 or lower."
    if pid == os.getpid():
        return False, "Refused: that is Sable's own process."
    try:
        if platform.system() == "Windows":
            cp = subprocess.run(["taskkill", "/PID", str(pid), "/F"], capture_output=True, text=True, timeout=8)
            return cp.returncode == 0, ("Process terminated." if cp.returncode == 0 else truncate((cp.stderr or cp.stdout or "taskkill failed").strip(), 120))
        os.kill(pid, signal.SIGTERM)
        return True, "SIGTERM sent. The process may take a moment to stop."
    except ProcessLookupError:
        return False, "No such process (it may have already exited)."
    except PermissionError:
        return False, "Permission denied. Sable can only stop processes owned by the same user."
    except Exception as exc:  # noqa: BLE001
        return False, "Kill failed: " + truncate(str(exc), 120)


def _lock_account(account: str, alert_id, rule_type: str) -> dict:
    account = account.strip()
    if not USER_RE.match(account):
        return {"ok": False, "note": "Account name has characters Sable will not pass to system tools."}
    applied, note = False, ""
    try:
        if platform.system() == "Windows":
            cp = subprocess.run(["net", "user", account, "/active:no"], capture_output=True, text=True, timeout=8)
            applied = cp.returncode == 0
            note = ("Windows account disabled with 'net user /active:no'." if applied else
                    "Could not disable the Windows account (needs an administrator). Run: net user " + account + " /active:no")
        else:
            if hasattr(os, "geteuid") and os.geteuid() == 0:
                cp = subprocess.run(["passwd", "-l", account], capture_output=True, text=True, timeout=8)
                applied = cp.returncode == 0
                note = ("Linux account locked with 'passwd -l'." if applied else "Could not lock the Linux account with passwd -l.")
            else:
                note = "Sable is not running as root, so the operating-system account was not changed. Run: sudo passwd -l " + account
    except Exception as exc:  # noqa: BLE001
        note = "OS lock attempt failed: " + truncate(str(exc), 100)
    return {"ok": True, "os_applied": applied, "note": note}


def process_alert(store, alert: dict, data_dir=None) -> list:
    """Carry out (or recommend) the enabled auto-response rule for one alert. Returns action results."""
    if not isinstance(alert, dict):
        return []
    rules = get_rules(store)
    t = alert_type(alert)
    if not t:
        return []
    rule = rules.get(t) or {}
    if not rule.get("enabled") or not rule.get("actions"):
        return []
    enforce = bool(rule.get("enforce"))
    mode = "enforce" if enforce else "recommend"
    ind = _indicators(alert)
    results = []
    aid = alert.get("id")
    title = str(alert.get("title") or "")[:160]

    def add(action, status, targets, note):
        entry = {"at": now_iso(), "type": t, "alert_id": aid, "alert_title": title, "action": action, "status": status,
                 "mode": mode, "targets": targets if isinstance(targets, list) else ([targets] if targets else []),
                 "note": truncate(note, 240)}
        results.append(entry)
        try:
            _log(store, entry)
        except Exception:  # noqa: BLE001
            pass

    for action in rule["actions"]:
        if action == "raise_alert":
            add("raise_alert", "done" if enforce else "recommended", [aid],
                "Alert is kept open and annotated with the auto-response outcome." if enforce else "Alert is raised for you to review.")
        elif action == "block_ip":
            cands = ind["ips"]
            if not cands:
                add("block_ip", "skipped", [], "No IP address was attached to this alert.")
                continue
            if not enforce:
                add("block_ip", "recommended", cands, "Would add to the blocklist and firewall: " + ", ".join(cands))
                continue
            done, failed = [], []
            for ip in cands:
                r = add_block(store, ip, reason=f"Auto-response ({t}): {title}", source="Auto-response", rule=t, apply_fw=True)
                if r.get("ok"):
                    done.append(ip)
                    fw = (r.get("entry") or {}).get("firewall") or {}
                    if not fw.get("applied"):
                        failed.append(f"{ip} ({fw.get('note', 'firewall rule not applied')[:80]})")
                else:
                    failed.append(f"{ip} ({r.get('error')})")
            if done:
                add("block_ip", "done", done, "On Sable's blocklist: " + ", ".join(done) + (("; firewall notes: " + "; ".join(failed)) if failed else "; firewall rule applied."))
            else:
                add("block_ip", "failed", cands, "; ".join(failed) or "No IP could be blocked.")
        elif action == "kill_process":
            pids = ind["pids"]
            if not pids:
                add("kill_process", "skipped", [], "No process ID was attached to this alert (log-only detection). To stop a process, run Sable on the affected device with process details in the alert.")
                continue
            if not enforce:
                add("kill_process", "recommended", pids, "Would stop process ID(s): " + ", ".join(str(p) for p in pids))
                continue
            notes, done = [], []
            for pid in pids:
                ok, note = _kill_pid(pid)
                (done if ok else notes).append(f"{pid}: {note}")
            if done:
                add("kill_process", "done", pids, "; ".join(done + notes))
            else:
                add("kill_process", "failed", pids, "; ".join(notes))
        elif action == "quarantine_file":
            paths = ind["paths"]
            if not paths:
                add("quarantine_file", "skipped", [], "No file path was attached to this alert.")
                continue
            if data_dir is None:
                add("quarantine_file", "skipped", paths, "No data folder is configured for quarantine.")
                continue
            if not enforce:
                add("quarantine_file", "recommended", paths, "Would move to quarantine: " + ", ".join(paths))
                continue
            done, notes = [], []
            for p in paths:
                r = quarantine_file(data_dir, p, alert_id=aid, reason=t)
                if r.get("ok"):
                    man = store.kv_get("quarantine", []) or []
                    man.append(r["record"])
                    store.kv_set("quarantine", man[-200:])
                    done.append(r["record"]["stored"])
                else:
                    notes.append(f"{p}: {r.get('note')}")
            if done:
                add("quarantine_file", "done", done, f"Moved {len(done)} file(s) to Sable's quarantine folder." + (" Skipped: " + "; ".join(notes[:2]) if notes else ""))
            else:
                add("quarantine_file", "skipped", paths, "; ".join(notes) or "No file could be quarantined.")
        elif action == "lock_account":
            users = ind["users"]
            if not users:
                add("lock_account", "skipped", [], "No account name was attached to this alert.")
                continue
            if not enforce:
                add("lock_account", "recommended", users, "Would lock account(s): " + ", ".join(users))
                continue
            done, notes = [], []
            for u in users:
                r = _lock_account(u, aid, t)
                if r.get("ok"):
                    locked = store.kv_get("locked_accounts", []) or []
                    locked.append({"account": u.strip(), "at": now_iso(), "alert_id": aid, "rule": t, "os_applied": bool(r.get("os_applied")),
                                   "note": r.get("note", ""), "title": title[:120]})
                    store.kv_set("locked_accounts", locked[-200:])
                    done.append(u)
                    notes.append(r.get("note", ""))
                else:
                    notes.append(r.get("note", ""))
            if done:
                add("lock_account", "done", done, "Account(s) on Sable's lock list: " + ", ".join(done) + ". " + " ".join(dict.fromkeys(n for n in notes if n))[:180])
            else:
                add("lock_account", "failed", users, "; ".join(notes))
    # Attach a summary note to the alert (works for both modes).
    if results:
        try:
            lines = [f"- {r['action']}: {r['status']} ({', '.join(str(x) for x in r['targets'][:4]) or 'no target'})" for r in results]
            store.add_note_to_alert(aid, f"Auto-response ({mode}) for '{t}':\n" + "\n".join(lines))
        except Exception:  # noqa: BLE001
            pass
    return results


# =====================================================================
# Self-test
# =====================================================================
def selftest() -> dict:
    from .store import Store

    checks = []

    def chk(name, fn):
        try:
            ok, detail = fn()
            checks.append({"name": name, "ok": bool(ok), "detail": truncate(detail, 220)})
        except Exception as exc:  # noqa: BLE001
            checks.append({"name": name, "ok": False, "detail": f"{type(exc).__name__}: {truncate(str(exc), 160)}"})

    old = os.environ.get("SABLE_NO_FIREWALL")
    os.environ["SABLE_NO_FIREWALL"] = "1"
    try:
        with tempfile.TemporaryDirectory(prefix="sable-ar-") as tmp:
            tmp = Path(tmp)
            store = Store(tmp)

            def t_defaults():
                cat = catalog()
                rules = get_rules(store)
                ok = len(cat) >= 6 and all(not r["enabled"] for r in rules.values())
                return ok, f"{len(cat)} alert types, all rules disabled by default"

            chk("catalog exists and rules are off by default", t_defaults)

            def _make_alert(sev="high", title="Bulk export of customer records", extra=None):
                ex = {"category": "data_theft"}
                if extra:
                    ex.update(extra)
                return store.add_alert(sev, title, "Advanced Detection", summary="test alert", details={"advice": "test", "extra": ex},
                                       evidence="test", dedupe_key="test|" + title)

            def t_disabled():
                aid, _ = _make_alert(extra={"indicators": {"ips": ["45.33.32.210"]}})
                res = process_alert(store, store.get_alert(aid), data_dir=tmp)
                return (res == [] and not list_blocks(store)), "no action when rule disabled"

            chk("disabled rule does nothing", t_disabled)

            def t_recommend():
                save_rule(store, "data_theft", True, ["block_ip", "lock_account"], enforce=False)
                aid, _ = _make_alert(extra={"indicators": {"ips": ["45.33.32.211"], "users": ["eve"]}}, title="Large outbound data transfer")
                res = process_alert(store, store.get_alert(aid), data_dir=tmp)
                statuses = [r["status"] for r in res]
                return statuses == ["recommended", "recommended"] and not list_blocks(store), f"actions={[(r['action'], r['status']) for r in res]}"

            chk("recommend mode lists actions without changing anything", t_recommend)

            def t_enforce():
                (tmp / "quarantine").mkdir(exist_ok=True)
                target = tmp / "suspicious-file.bin"
                target.write_text("sample file for quarantine test", encoding="utf-8")
                save_rule(store, "data_theft", True, ["block_ip", "quarantine_file", "lock_account", "kill_process", "raise_alert"], enforce=True)
                aid, _ = _make_alert(extra={"indicators": {"ips": ["45.33.32.212"], "users": ["eve"], "paths": [str(target)], "pids": [999999]}},
                                     title="New admin or superuser account created")
                res = process_alert(store, store.get_alert(aid), data_dir=tmp)
                by = {r["action"]: r["status"] for r in res}
                blocks = [b["ip"] for b in list_blocks(store)]
                locked = store.kv_get("locked_accounts", []) or []
                man = store.kv_get("quarantine", []) or []
                notes = (store.get_alert(aid).get("details") or {}).get("notes") or []
                ok = (by.get("block_ip") == "done" and "45.33.32.212" in blocks and by.get("quarantine_file") == "done" and not target.exists()
                      and len(man) == 1 and Path(man[0]["stored"]).is_file() and by.get("lock_account") == "done"
                      and any(x.get("account") == "eve" for x in locked) and by.get("kill_process") == "failed"
                      and by.get("raise_alert") == "done" and len(notes) >= 1 and len(get_log(store)) >= 5)
                return ok, f"statuses={by}; blocks={blocks}; locked={[x['account'] for x in locked]}; log={len(get_log(store))}"

            chk("enforce mode blocks, quarantines, locks, logs and annotates", t_enforce)

            def t_guardrails():
                save_rule(store, "credential", True, ["block_ip", "quarantine_file", "kill_process"], enforce=True)
                aid, _ = _make_alert("high", "Failed logins followed by a success",
                                     extra={"category": "credential", "indicators": {"ips": ["127.0.0.1"], "paths": ["/etc/passwd"], "pids": [1]}})
                res = process_alert(store, store.get_alert(aid), data_dir=tmp)
                by = {r["action"]: r["status"] for r in res}
                blocked_loopback = any(b.get("ip") == "127.0.0.1" for b in list_blocks(store))
                return by.get("block_ip") == "failed" and by.get("quarantine_file") == "skipped" and by.get("kill_process") == "failed" and not blocked_loopback, f"statuses={by}"

            chk("guardrails refuse loopback, system files and PID 1", t_guardrails)

            def t_blocklist():
                before = {b["ip"] for b in list_blocks(store)}
                bad = add_block(store, "127.0.0.1", "loopback should be refused")
                good = add_block(store, "45.33.32.202", "test block", source="unit")
                dup = add_block(store, "45.33.32.202", "again")
                listed = {b["ip"] for b in list_blocks(store)}
                fw_applied = (good.get("entry") or {}).get("firewall", {}).get("applied")
                rem = remove_block(store, "45.33.32.202")
                after = {b["ip"] for b in list_blocks(store)}
                ok = ((not bad.get("ok")) and good.get("ok") and dup.get("existing") and "45.33.32.202" in listed
                      and len(listed) == len(before) + 1 and fw_applied is False and rem.get("ok")
                      and "45.33.32.202" not in after and after == before)
                return ok, f"loopback refused={not bad.get('ok')}; added={good.get('ok')}; firewall skipped={fw_applied is False}; removed={rem.get('ok')}"

            chk("block and unblock with guardrails and firewall skipped", t_blocklist)
    finally:
        if old is None:
            os.environ.pop("SABLE_NO_FIREWALL", None)
        else:
            os.environ["SABLE_NO_FIREWALL"] = old
    passed = sum(1 for c in checks if c["ok"])
    return {"name": "Auto-Response", "ok": passed == len(checks), "passed": passed, "total": len(checks),
            "checks": checks, "summary": f"{passed}/{len(checks)} auto-response checks passed"}
