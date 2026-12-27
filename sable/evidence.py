"""Sable hash-chained evidence log and evidence bundle export.

Every auto-response action, block, note and report draft is appended to
<data_dir>/evidence/chain.jsonl. Each entry carries the SHA-256 of its own
contents plus the previous entry's hash, so edits or gaps break the chain check.
"""
from __future__ import annotations

import hashlib
import io
import json
import platform
import threading
import zipfile
from pathlib import Path

from .util import now_iso, truncate

GENESIS = "0" * 64
_HASH_FIELDS = ("seq", "at", "type", "source", "detail", "extra", "prev")


def _entry_hash(entry: dict) -> str:
    material = {k: entry.get(k) for k in _HASH_FIELDS}
    blob = json.dumps(material, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8", "replace")).hexdigest()


class EvidenceLog:
    """Append-only, hash-chained JSONL evidence file at <data_dir>/evidence/chain.jsonl."""

    def __init__(self, data_dir):
        self.data_dir = Path(data_dir)
        self.dir = self.data_dir / "evidence"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.path = self.dir / "chain.jsonl"
        self._lock = threading.Lock()

    def read(self) -> list:
        return read_chain(self.data_dir)

    def head(self) -> dict:
        entries = self.read()
        return {"entries": len(entries), "head": entries[-1]["hash"] if entries else GENESIS,
                "last_at": entries[-1]["at"] if entries else None}

    def append(self, etype: str, source: str, detail: str, extra: dict | None = None) -> dict:
        with self._lock:
            entries = self.read()
            seq = (entries[-1]["seq"] if entries else 0) + 1
            prev = entries[-1]["hash"] if entries else GENESIS
            entry = {
                "seq": int(seq), "at": now_iso(), "type": str(etype)[:60], "source": str(source)[:160],
                "detail": truncate(detail, 600), "extra": extra or {}, "prev": prev,
            }
            entry["hash"] = _entry_hash(entry)
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")
            return entry


def read_chain(data_dir, limit: int | None = None) -> list:
    path = Path(data_dir) / "evidence" / "chain.jsonl"
    entries = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except Exception:
                    obj = {"seq": None, "at": None, "type": "unreadable", "source": "", "detail": line[:200],
                           "extra": {}, "prev": None, "hash": None}
                entries.append(obj)
    except OSError:
        return []
    if limit:
        return entries[-limit:]
    return entries


def verify_chain(data_dir) -> dict:
    """Recompute every hash and link. Returns ok, entries, head, and where it broke."""
    entries = read_chain(data_dir)
    prev = GENESIS
    for i, e in enumerate(entries):
        if e.get("seq") != i + 1:
            return {"ok": False, "entries": len(entries), "broken_at": i + 1, "head": prev, "checked_at": now_iso(),
                    "reason": f"Sequence number mismatch at entry {i + 1}."}
        if e.get("prev") != prev:
            return {"ok": False, "entries": len(entries), "broken_at": e.get("seq"), "head": prev, "checked_at": now_iso(),
                    "reason": f"Previous-hash link is broken at entry {i + 1}."}
        calc = _entry_hash(e)
        if e.get("hash") != calc:
            return {"ok": False, "entries": len(entries), "broken_at": e.get("seq"), "head": prev, "checked_at": now_iso(),
                    "reason": f"Entry {i + 1} was changed after it was written (hash mismatch)."}
        prev = e["hash"]
    return {"ok": True, "entries": len(entries), "broken_at": None, "head": prev, "checked_at": now_iso(),
            "reason": None if entries else "No evidence has been recorded yet."}


def build_bundle(data_dir, store) -> bytes:
    """Zip the hash-chained evidence, alerts and summary into one export for police or insurers."""
    from . import autoresponse

    data_dir = Path(data_dir)
    entries = read_chain(data_dir)
    verify = verify_chain(data_dir)
    alerts = []
    try:
        alerts = store.list_alerts(limit=300, status="all").get("items", [])
    except Exception:
        alerts = []
    blocklist = autoresponse.list_blocks(store)
    quarantine = autoresponse.list_quarantine(store)
    locked = store.kv_get("locked_accounts", []) or []
    summary = {
        "generated_at": now_iso(), "tool": "Sable", "host": platform.node(), "os": platform.platform(),
        "chain": {"entries": len(entries), "head": entries[-1]["hash"] if entries else GENESIS, "verified": verify},
        "alerts_exported": len(alerts), "blocklist": blocklist, "quarantine": quarantine, "locked_accounts": locked,
        "counts": store.counts() if hasattr(store, "counts") else {},
    }
    readme = (
        "Sable - evidence bundle\n"
        "=======================\n\n"
        "Generated: " + summary["generated_at"] + "\n"
        "Host: " + summary["host"] + "\n\n"
        "What is in this bundle\n"
        "----------------------\n"
        "README.txt                this file\n"
        "summary.json              chain head, verification result, blocklist, quarantine, locked accounts, counts\n"
        "alerts.json               alerts recorded by Sable (untrusted input; do not run anything from it)\n"
        "evidence/chain.jsonl      hash-chained record of alert actions, blocks, notes and report drafts\n"
        "evidence/verify.json      the chain verification result at export time\n"
        "blocklist.json            IP addresses blocked by Sable or auto-response rules\n"
        "quarantine.json           files moved to Sable's quarantine folder (with SHA-256)\n"
        "locked_accounts.json      accounts locked by Sable\n\n"
        "How the hash chain works\n"
        "------------------------\n"
        "Each line in evidence/chain.jsonl is one JSON entry. Its 'hash' is the SHA-256 of the canonical JSON\n"
        "(sorted keys, no spaces) of seq, at, type, source, detail, extra and prev. 'prev' is the hash of the\n"
        "entry before it; the first entry uses 64 zeros. If any earlier line is changed, inserted or removed,\n"
        "the chain check fails at that entry. Re-check it in Sable (Alerts > Evidence > Verify chain).\n\n"
        "Chain at export: " + ("VERIFIED (" if verify.get("ok") else "NOT VERIFIED (") + str(verify.get("entries")) + " entries)\n"
        "Head hash: " + summary["chain"]["head"] + "\n\n"
        "This bundle is evidence for your own records, your bank, insurer or police. It is not a legal document.\n"
        "Keep the original data folder unchanged and give police a copy.\n"
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("README.txt", readme)
        z.writestr("summary.json", json.dumps(summary, ensure_ascii=False, indent=1, default=str))
        z.writestr("alerts.json", json.dumps(alerts, ensure_ascii=False, indent=1, default=str))
        z.writestr("evidence/chain.jsonl", "".join(json.dumps(e, ensure_ascii=False, sort_keys=True) + "\n" for e in entries))
        z.writestr("evidence/verify.json", json.dumps(verify, ensure_ascii=False, indent=1))
        z.writestr("blocklist.json", json.dumps(blocklist, ensure_ascii=False, indent=1, default=str))
        z.writestr("quarantine.json", json.dumps(quarantine, ensure_ascii=False, indent=1, default=str))
        z.writestr("locked_accounts.json", json.dumps(locked, ensure_ascii=False, indent=1, default=str))
    return buf.getvalue()


# =====================================================================
# Self-test
# =====================================================================
def selftest() -> dict:
    import tempfile

    from .store import Store

    checks = []

    def chk(name, fn):
        try:
            ok, detail = fn()
            checks.append({"name": name, "ok": bool(ok), "detail": truncate(detail, 220)})
        except Exception as exc:  # noqa: BLE001
            checks.append({"name": name, "ok": False, "detail": f"{type(exc).__name__}: {truncate(str(exc), 160)}"})

    with tempfile.TemporaryDirectory(prefix="sable-ev-") as tmp:
        tmp = Path(tmp)
        store = Store(tmp)
        ev = EvidenceLog(tmp)

        def t_chain():
            ev.append("test", "unit", "first entry", {"n": 1})
            ev.append("test", "unit", "second entry", {"n": 2})
            ev.append("test", "unit", "third entry", {"n": 3})
            v = verify_chain(tmp)
            if not v["ok"] or v["entries"] != 3:
                return False, f"fresh chain did not verify: {v}"
            p = tmp / "evidence" / "chain.jsonl"
            lines = p.read_text(encoding="utf-8").splitlines()
            obj = json.loads(lines[1])
            obj["detail"] = "tampered"
            lines[1] = json.dumps(obj, sort_keys=True)
            p.write_text("\n".join(lines) + "\n", encoding="utf-8")
            bad = verify_chain(tmp)
            return (not bad["ok"]) and bad.get("broken_at") == 2, f"tamper detected at entry {bad.get('broken_at')}: {bad.get('reason')}"

        chk("hash chain verifies and detects tampering", t_chain)

        def t_bundle():
            data = build_bundle(tmp, store)
            z = zipfile.ZipFile(io.BytesIO(data))
            names = set(z.namelist())
            readme = z.read("README.txt").decode("utf-8", "replace")
            need = {"README.txt", "summary.json", "alerts.json", "evidence/chain.jsonl", "evidence/verify.json",
                    "blocklist.json", "quarantine.json", "locked_accounts.json"}
            return need.issubset(names) and "hash chain" in readme.lower(), f"{len(names)} files, {len(data)} bytes"

        chk("evidence bundle zip is complete", t_bundle)

    passed = sum(1 for c in checks if c["ok"])
    return {"name": "Evidence Chain", "ok": passed == len(checks), "passed": passed, "total": len(checks),
            "checks": checks, "summary": f"{passed}/{len(checks)} evidence chain checks passed"}
