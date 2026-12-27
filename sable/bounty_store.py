"""SQLite storage for bug bounty programs, runs and findings (shares data/sable.db with the main Store)."""
from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path

from .util import now_iso

SCHEMA = """
CREATE TABLE IF NOT EXISTS bounty_programs (
    platform TEXT NOT NULL,
    handle TEXT NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    offers_bounties INTEGER NOT NULL DEFAULT 0,
    url TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    data TEXT NOT NULL DEFAULT '{}',
    confirmed_at TEXT,
    confirmed_by TEXT,
    auto_minutes INTEGER NOT NULL DEFAULT 0,
    last_scan_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (platform, handle)
);
CREATE TABLE IF NOT EXISTS bounty_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    platform TEXT NOT NULL,
    handle TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'manual',
    targets INTEGER NOT NULL DEFAULT 0,
    requests INTEGER NOT NULL DEFAULT 0,
    findings INTEGER NOT NULL DEFAULT 0,
    new_findings INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'done',
    note TEXT NOT NULL DEFAULT '',
    elapsed REAL NOT NULL DEFAULT 0,
    summary TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS bounty_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    fingerprint TEXT NOT NULL UNIQUE,
    platform TEXT NOT NULL,
    handle TEXT NOT NULL,
    check_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'info',
    category TEXT NOT NULL DEFAULT '',
    target TEXT NOT NULL DEFAULT '',
    host TEXT NOT NULL DEFAULT '',
    evidence TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    advice TEXT NOT NULL DEFAULT '',
    confidence TEXT NOT NULL DEFAULT 'high',
    meta TEXT NOT NULL DEFAULT '{}',
    draft_h1 TEXT NOT NULL DEFAULT '',
    draft_bc TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'open',
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    verified_at TEXT,
    verify_note TEXT NOT NULL DEFAULT '',
    run_id INTEGER
);
CREATE INDEX IF NOT EXISTS idx_bounty_findings_prog ON bounty_findings(platform, handle);
CREATE INDEX IF NOT EXISTS idx_bounty_findings_status ON bounty_findings(status);
"""

FINDING_STATUSES = ("open", "verified", "reported", "dismissed")


class BountyStore:
    def __init__(self, data_dir):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data_dir / "sable.db"
        self._lock = threading.RLock()
        conn = self._connect()
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.executescript(SCHEMA)
            conn.commit()
        finally:
            conn.close()

    def _connect(self):
        conn = sqlite3.connect(str(self.db_path), timeout=25)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=20000")
        return conn

    @contextmanager
    def _write(self):
        with self._lock:
            conn = self._connect()
            try:
                yield conn
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    @contextmanager
    def _read(self):
        conn = self._connect()
        try:
            yield conn
        finally:
            conn.close()

    # ---------------- programs ----------------
    @staticmethod
    def _program_row(row, with_data=True) -> dict:
        d = {
            "platform": row["platform"], "handle": row["handle"], "name": row["name"],
            "offers_bounties": bool(row["offers_bounties"]), "url": row["url"], "source": row["source"],
            "confirmed_at": row["confirmed_at"], "confirmed_by": row["confirmed_by"],
            "auto_minutes": int(row["auto_minutes"] or 0), "last_scan_at": row["last_scan_at"],
            "created_at": row["created_at"], "updated_at": row["updated_at"], "loaded": False,
        }
        try:
            data = json.loads(row["data"] or "{}")
        except Exception:
            data = {}
        if isinstance(data, dict) and data:
            d["loaded"] = bool(data.get("in_scope") is not None and data.get("fetched_at"))
            if with_data:
                d["program"] = data
            else:
                d["in_scope_count"] = len(data.get("in_scope") or [])
                d["out_of_scope_count"] = len(data.get("out_of_scope") or [])
                d["automated_allowed"] = data.get("automated_allowed", True)
                d["rules_known"] = bool(data.get("rules_known"))
                d["reward_range"] = data.get("reward_range")
        return d

    def save_program(self, program: dict, stub: bool = False) -> dict:
        platform, handle = program["platform"], program["handle"]
        now = now_iso()
        with self._write() as c:
            old = c.execute("SELECT data, confirmed_at, confirmed_by, auto_minutes, last_scan_at FROM bounty_programs WHERE platform=? AND handle=?",
                            (platform, handle)).fetchone()
            confirmed_at = old["confirmed_at"] if old else None
            confirmed_by = old["confirmed_by"] if old else None
            auto_minutes = int(old["auto_minutes"] or 0) if old else 0
            last_scan_at = old["last_scan_at"] if old else None
            data_json = "{}"
            if old and stub:
                data_json = old["data"] or "{}"
            elif not stub:
                data_json = json.dumps(program, ensure_ascii=False, separators=(",", ":"))
            c.execute(
                """INSERT INTO bounty_programs(platform, handle, name, offers_bounties, url, source, data, confirmed_at, confirmed_by,
                                               auto_minutes, last_scan_at, created_at, updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(platform, handle) DO UPDATE SET
                     name=excluded.name, offers_bounties=excluded.offers_bounties, url=excluded.url, source=excluded.source,
                     data=excluded.data, updated_at=excluded.updated_at""",
                (platform, handle, str(program.get("name") or handle)[:200], 1 if program.get("offers_bounties") else 0,
                 str(program.get("url") or "")[:400], str(program.get("source") or "")[:60], data_json,
                 confirmed_at, confirmed_by, auto_minutes, last_scan_at, now, now))
        return self.get_program(platform, handle)

    def get_program(self, platform: str, handle: str) -> dict | None:
        with self._read() as c:
            row = c.execute("SELECT * FROM bounty_programs WHERE platform=? AND handle=?", (platform, handle)).fetchone()
        return self._program_row(row) if row else None

    def list_programs(self, platform: str | None = None, q: str | None = None, limit: int = 400) -> list:
        sql = "SELECT * FROM bounty_programs WHERE 1=1"
        args = []
        if platform:
            sql += " AND platform=?"
            args.append(platform)
        if q:
            sql += " AND (name LIKE ? OR handle LIKE ?)"
            args += ["%" + q + "%", "%" + q + "%"]
        sql += " ORDER BY (confirmed_at IS NULL), offers_bounties DESC, name COLLATE NOCASE LIMIT ?"
        args.append(max(1, min(2000, int(limit))))
        with self._read() as c:
            rows = c.execute(sql, args).fetchall()
        out = [self._program_row(r, with_data=False) for r in rows]
        return out

    def set_confirm(self, platform: str, handle: str, by: str = "user") -> dict | None:
        now = now_iso()
        with self._write() as c:
            c.execute("UPDATE bounty_programs SET confirmed_at=COALESCE(confirmed_at, ?), confirmed_by=COALESCE(confirmed_by, ?), updated_at=? "
                      "WHERE platform=? AND handle=?", (now, by, now, platform, handle))
        return self.get_program(platform, handle)

    def set_schedule(self, platform: str, handle: str, minutes: int) -> dict | None:
        minutes = max(0, min(1440, int(minutes)))
        with self._write() as c:
            c.execute("UPDATE bounty_programs SET auto_minutes=?, updated_at=? WHERE platform=? AND handle=?",
                      (minutes, now_iso(), platform, handle))
        return self.get_program(platform, handle)

    def touch_scan(self, platform: str, handle: str) -> None:
        with self._write() as c:
            c.execute("UPDATE bounty_programs SET last_scan_at=?, updated_at=? WHERE platform=? AND handle=?",
                      (now_iso(), now_iso(), platform, handle))

    def due_programs(self, now_iso_value: str | None = None) -> list:
        """Programs with a schedule that are confirmed and past their interval."""
        from .util import age_seconds
        out = []
        for p in self.list_programs(limit=2000):
            if p["auto_minutes"] > 0 and p["confirmed_at"]:
                age = age_seconds(p["last_scan_at"]) if p["last_scan_at"] else None
                if age is None or age >= p["auto_minutes"] * 60:
                    full = self.get_program(p["platform"], p["handle"])
                    if full and full.get("loaded"):
                        out.append(full)
        return out

    # ---------------- runs ----------------
    def add_run(self, run: dict) -> int:
        with self._write() as c:
            cur = c.execute(
                "INSERT INTO bounty_runs(created_at, platform, handle, mode, targets, requests, findings, new_findings, status, note, elapsed, summary) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (now_iso(), run.get("platform", ""), run.get("handle", ""), run.get("mode", "manual"), int(run.get("targets") or 0),
                 int(run.get("requests") or 0), int(run.get("findings") or 0), int(run.get("new_findings") or 0),
                 run.get("status", "done"), str(run.get("note") or "")[:600], float(run.get("elapsed") or 0), str(run.get("summary") or "")[:400]))
            return int(cur.lastrowid)

    def recent_runs(self, limit: int = 20, platform: str | None = None, handle: str | None = None) -> list:
        sql = "SELECT * FROM bounty_runs WHERE 1=1"
        args = []
        if platform:
            sql += " AND platform=?"
            args.append(platform)
        if handle:
            sql += " AND handle=?"
            args.append(handle)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(max(1, min(100, int(limit))))
        with self._read() as c:
            return [dict(r) for r in c.execute(sql, args).fetchall()]

    # ---------------- findings ----------------
    @staticmethod
    def _finding_row(row, with_drafts=False) -> dict:
        try:
            meta = json.loads(row["meta"] or "{}")
        except Exception:
            meta = {}
        out = {
            "id": row["id"], "fingerprint": row["fingerprint"], "platform": row["platform"], "handle": row["handle"],
            "check_id": row["check_id"], "title": row["title"], "severity": row["severity"], "category": row["category"],
            "target": row["target"], "host": row["host"], "evidence": row["evidence"], "detail": row["detail"],
            "advice": row["advice"], "confidence": row["confidence"], "meta": meta, "status": row["status"],
            "first_seen": row["first_seen"], "last_seen": row["last_seen"], "verified_at": row["verified_at"],
            "verify_note": row["verify_note"], "run_id": row["run_id"],
        }
        if with_drafts:
            out["draft_hackerone"] = row["draft_h1"]
            out["draft_bugcrowd"] = row["draft_bc"]
        return out

    def upsert_finding(self, f: dict, run_id: int | None = None) -> tuple[int, bool]:
        """Insert or refresh a finding by fingerprint. Returns (id, is_new)."""
        now = now_iso()
        fp = f["fingerprint"]
        with self._write() as c:
            row = c.execute("SELECT id, status, first_seen FROM bounty_findings WHERE fingerprint=?", (fp,)).fetchone()
            meta_json = json.dumps(f.get("meta") or {}, ensure_ascii=False, separators=(",", ":"))
            if row:
                # Keep a user-set status (reported / dismissed), but an open finding that now verifies becomes verified.
                status = row["status"]
                if status == "open" and f.get("status") == "verified":
                    status = "verified"
                c.execute(
                    "UPDATE bounty_findings SET title=?, severity=?, category=?, target=?, host=?, evidence=?, detail=?, advice=?, "
                    "confidence=?, meta=?, draft_h1=?, draft_bc=?, status=?, last_seen=?, verify_note=CASE WHEN ?<>'' THEN ? ELSE verify_note END, "
                    "verified_at=CASE WHEN ?<>'' THEN ? ELSE verified_at END WHERE id=?",
                    (f["title"], f["severity"], f.get("category", ""), f["target"], f.get("host", ""), f.get("evidence", ""),
                     f.get("detail", ""), f.get("advice", ""), f.get("confidence", "high"), meta_json, f.get("draft_hackerone", ""),
                     f.get("draft_bugcrowd", ""), status, now, f.get("verify_note", ""), f.get("verify_note", ""),
                     f.get("verified_at", ""), f.get("verified_at", ""), row["id"]))
                return int(row["id"]), False
            cur = c.execute(
                "INSERT INTO bounty_findings(fingerprint, platform, handle, check_id, title, severity, category, target, host, evidence, detail, "
                "advice, confidence, meta, draft_h1, draft_bc, status, first_seen, last_seen, verified_at, verify_note, run_id) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (fp, f["platform"], f["handle"], f["check_id"], f["title"], f["severity"], f.get("category", ""), f["target"],
                 f.get("host", ""), f.get("evidence", ""), f.get("detail", ""), f.get("advice", ""), f.get("confidence", "high"),
                 meta_json, f.get("draft_hackerone", ""), f.get("draft_bugcrowd", ""), f.get("status", "open"), now, now,
                 f.get("verified_at"), f.get("verify_note", ""), run_id))
            return int(cur.lastrowid), True

    def list_findings(self, status: str | None = None, platform: str | None = None, handle: str | None = None,
                      severity: str | None = None, limit: int = 300) -> list:
        sql = "SELECT * FROM bounty_findings WHERE 1=1"
        args = []
        if status and status != "all":
            if status == "active":
                sql += " AND status IN ('open','verified')"
            else:
                sql += " AND status=?"
                args.append(status)
        if platform:
            sql += " AND platform=?"
            args.append(platform)
        if handle:
            sql += " AND handle=?"
            args.append(handle)
        if severity:
            sql += " AND severity=?"
            args.append(severity)
        sql += " ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, id DESC LIMIT ?"
        args.append(max(1, min(1000, int(limit))))
        with self._read() as c:
            return [self._finding_row(r) for r in c.execute(sql, args).fetchall()]

    def get_finding(self, finding_id: int) -> dict | None:
        with self._read() as c:
            row = c.execute("SELECT * FROM bounty_findings WHERE id=?", (int(finding_id),)).fetchone()
        return self._finding_row(row, with_drafts=True) if row else None

    def set_finding_status(self, finding_id: int, status: str) -> dict | None:
        if status not in FINDING_STATUSES:
            return None
        with self._write() as c:
            c.execute("UPDATE bounty_findings SET status=?, last_seen=last_seen WHERE id=?", (status, int(finding_id)))
        return self.get_finding(finding_id)

    def set_drafts(self, finding_id: int, draft_h1: str, draft_bc: str) -> None:
        with self._write() as c:
            c.execute("UPDATE bounty_findings SET draft_h1=?, draft_bc=? WHERE id=?", (draft_h1, draft_bc, int(finding_id)))

    def set_verified(self, finding_id: int, ok: bool, note: str, evidence: str | None = None) -> dict | None:
        now = now_iso()
        with self._write() as c:
            if ok:
                c.execute("UPDATE bounty_findings SET verified_at=?, verify_note=?, last_seen=?, evidence=COALESCE(?, evidence), "
                          "status=CASE WHEN status='open' THEN 'verified' ELSE status END WHERE id=?",
                          (now, note[:300], now, evidence, int(finding_id)))
            else:
                c.execute("UPDATE bounty_findings SET verify_note=? WHERE id=?", (note[:300], int(finding_id)))
        return self.get_finding(finding_id)

    def finding_counts(self) -> dict:
        out = {"total": 0, "by_status": {}, "by_severity": {}, "active": 0}
        with self._read() as c:
            for r in c.execute("SELECT status, COUNT(*) AS n FROM bounty_findings GROUP BY status").fetchall():
                out["by_status"][r["status"]] = r["n"]
                out["total"] += r["n"]
                if r["status"] in ("open", "verified"):
                    out["active"] += r["n"]
            for r in c.execute("SELECT severity, COUNT(*) AS n FROM bounty_findings WHERE status IN ('open','verified') GROUP BY severity").fetchall():
                out["by_severity"][r["severity"]] = r["n"]
        return out

    def delete_finding(self, finding_id: int) -> bool:
        with self._write() as c:
            cur = c.execute("DELETE FROM bounty_findings WHERE id=?", (int(finding_id),))
            return cur.rowcount > 0
