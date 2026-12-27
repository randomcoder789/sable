"""SQLite storage for alerts, scans, settings, watchlist and FIM baselines."""
from __future__ import annotations

import json
import shutil
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path

from . import keystore
from .util import DEFAULT_SETTINGS, SEV_ORDER, SEV_RANK, now_iso, sha1_short, truncate

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    module TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'Sable',
    summary TEXT NOT NULL DEFAULT '',
    evidence TEXT,
    mitre TEXT,
    details TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'open',
    dedupe_key TEXT,
    hits INTEGER NOT NULL DEFAULT 1,
    explain TEXT,
    explain_model TEXT,
    explain_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_alerts_dedupe ON alerts(dedupe_key) WHERE dedupe_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    module TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    findings_count INTEGER NOT NULL DEFAULT 0,
    findings TEXT NOT NULL DEFAULT '[]',
    result TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_scans_module ON scans(module, id);
CREATE TABLE IF NOT EXISTS kv (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS watchlist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    added_at TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'auto',
    value TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    UNIQUE(kind, value)
);
"""

STATUSES = ("open", "ack", "resolved")


class Store:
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

    # ---------------- key/value ----------------
    def kv_get(self, key, default=None):
        with self._read() as c:
            row = c.execute("SELECT value FROM kv WHERE key=?", (key,)).fetchone()
        if not row:
            return default
        try:
            return json.loads(row["value"])
        except Exception:
            return default

    def kv_set(self, key, value) -> None:
        payload = json.dumps(value, ensure_ascii=False)
        with self._write() as c:
            c.execute(
                "INSERT INTO kv(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (key, payload),
            )

    # ---------------- settings ----------------
    def get_settings(self) -> dict:
        saved = self.kv_get("settings", {}) or {}
        if not isinstance(saved, dict):
            saved = {}
        merged = dict(DEFAULT_SETTINGS)
        for k, v in saved.items():
            if k in DEFAULT_SETTINGS and v is not None:
                merged[k] = v
        # API keys live in the OS key store, never in the database. Move any plain-text key out of an old settings row.
        moved = False
        for k in keystore.KEYS:
            plain = str(saved.get(k) or "").strip()
            if plain and keystore.set_secret(self.data_dir, k, plain):
                saved.pop(k, None)
                moved = True
            merged[k] = keystore.get_secret(self.data_dir, k) or plain
        if moved:
            self.kv_set("settings", saved)
        try:
            merged["refresh_minutes"] = int(merged.get("refresh_minutes", 30))
        except Exception:
            merged["refresh_minutes"] = 30
        return merged

    def save_settings(self, updates: dict) -> dict:
        cur = self.get_settings()
        for k, v in (updates or {}).items():
            if k not in DEFAULT_SETTINGS:
                continue
            if k in keystore.KEYS:
                val = str(v or "").strip()
                if val:
                    keystore.set_secret(self.data_dir, k, val)
                else:
                    keystore.delete_secret(self.data_dir, k)
                cur[k] = val
                continue
            if k == "refresh_minutes":
                try:
                    v = max(0, min(720, int(v)))
                except Exception:
                    continue
            cur[k] = v if v is not None else ""
        self.kv_set("settings", {k: v for k, v in cur.items() if k not in keystore.KEYS})
        return cur

    # ---------------- alerts ----------------
    def add_alert(self, severity, title, module, summary="", details=None, source="Sable",
                  dedupe_key=None, mitre=None, evidence=None):
        severity = severity if severity in SEV_RANK else "info"
        now = now_iso()
        details_json = json.dumps(details or {}, ensure_ascii=False)
        with self._write() as c:
            row = None
            if dedupe_key:
                row = c.execute("SELECT id, status, hits FROM alerts WHERE dedupe_key=?", (dedupe_key,)).fetchone()
            if row:
                c.execute(
                    "UPDATE alerts SET updated_at=?, summary=?, details=?, evidence=?, severity=?, mitre=?, "
                    "hits=hits+1, status=CASE WHEN status='resolved' THEN 'open' ELSE status END WHERE id=?",
                    (now, summary or "", details_json, evidence, severity, mitre, row["id"]),
                )
                return int(row["id"]), False
            cur = c.execute(
                "INSERT INTO alerts(created_at, updated_at, severity, title, module, source, summary, evidence, mitre, "
                "details, status, dedupe_key, hits) VALUES(?,?,?,?,?,?,?,?,?,?, 'open', ?, 1)",
                (now, now, severity, str(title)[:240], module, source or "Sable", summary or "", evidence, mitre,
                 details_json, dedupe_key),
            )
            return int(cur.lastrowid), True

    def record_findings(self, module, target, findings, min_severity="medium", source="Sable"):
        """Turn module findings at or above min_severity into deduplicated alerts."""
        floor = SEV_RANK.get(min_severity, 3)
        std = {"severity", "title", "detail", "advice", "mitre", "evidence"}
        created = updated = 0
        ids = []
        created_ids = []
        for f in findings or []:
            if not isinstance(f, dict):
                continue
            sev = f.get("severity", "info")
            if SEV_RANK.get(sev, 0) < floor:
                continue
            title = str(f.get("title") or "Finding")[:240]
            detail = str(f.get("detail") or "")
            evidence = f.get("evidence")
            key = sha1_short(module, target, title, evidence or "")
            extra = {k: v for k, v in f.items() if k not in std and isinstance(v, (str, int, float, bool, type(None), list, dict))}
            details = {"advice": f.get("advice") or "", "target": target, "extra": extra}
            aid, was_created = self.add_alert(sev, title, module, summary=detail, details=details, source=source,
                                              dedupe_key=f"{module}|{key}", mitre=f.get("mitre"), evidence=evidence)
            ids.append(aid)
            if was_created:
                created += 1
                created_ids.append(aid)
            else:
                updated += 1
        return {"created": created, "updated": updated, "alert_ids": ids, "created_ids": created_ids}

    def _row_to_alert(self, row) -> dict:
        d = dict(row)
        try:
            d["details"] = json.loads(d.get("details") or "{}")
        except Exception:
            d["details"] = {}
        return d

    def list_alerts(self, severity=None, status=None, q=None, module=None, limit=200, offset=0):
        where, params = [], []
        if severity and severity != "all":
            sevs = [s for s in str(severity).split(",") if s in SEV_RANK]
            if sevs:
                where.append("severity IN (%s)" % ",".join("?" * len(sevs)))
                params += sevs
        if status and status != "all":
            if status == "active":
                where.append("status != 'resolved'")
            elif status in STATUSES:
                where.append("status = ?")
                params.append(status)
        if module and module != "all":
            where.append("module = ?")
            params.append(module)
        if q:
            like = f"%{q}%"
            where.append("(title LIKE ? OR summary LIKE ? OR module LIKE ? OR evidence LIKE ?)")
            params += [like, like, like, like]
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        order = (" ORDER BY CASE status WHEN 'open' THEN 0 WHEN 'ack' THEN 1 ELSE 2 END, "
                 "CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 "
                 "WHEN 'low' THEN 3 ELSE 4 END, updated_at DESC, id DESC")
        with self._read() as c:
            total = c.execute("SELECT COUNT(*) n FROM alerts" + clause, params).fetchone()["n"]
            rows = c.execute("SELECT * FROM alerts" + clause + order + " LIMIT ? OFFSET ?",
                             params + [int(limit), int(offset)]).fetchall()
        return {"items": [self._row_to_alert(r) for r in rows], "total": int(total)}

    def get_alert(self, alert_id):
        with self._read() as c:
            row = c.execute("SELECT * FROM alerts WHERE id=?", (int(alert_id),)).fetchone()
        return self._row_to_alert(row) if row else None

    def set_alert_status(self, alert_id, status) -> bool:
        if status not in STATUSES:
            return False
        with self._write() as c:
            cur = c.execute("UPDATE alerts SET status=?, updated_at=? WHERE id=?", (status, now_iso(), int(alert_id)))
            return cur.rowcount > 0

    def set_alert_explain(self, alert_id, text, model) -> bool:
        with self._write() as c:
            cur = c.execute("UPDATE alerts SET explain=?, explain_model=?, explain_at=?, updated_at=? WHERE id=?",
                            (text, model, now_iso(), now_iso(), int(alert_id)))
            return cur.rowcount > 0

    def add_note_to_alert(self, alert_id, note: str) -> bool:
        a = self.get_alert(alert_id)
        if not a:
            return False
        details = a.get("details") or {}
        notes = details.get("notes") or []
        notes.append({"at": now_iso(), "text": truncate(note, 600)})
        details["notes"] = notes[-20:]
        with self._write() as c:
            c.execute("UPDATE alerts SET details=?, updated_at=? WHERE id=?",
                      (json.dumps(details, ensure_ascii=False), now_iso(), int(alert_id)))
        return True

    def counts(self) -> dict:
        active_by = {s: 0 for s in SEV_ORDER}
        by_status = {}
        with self._read() as c:
            for r in c.execute("SELECT status, severity, COUNT(*) n FROM alerts GROUP BY status, severity"):
                by_status[r["status"]] = by_status.get(r["status"], 0) + r["n"]
                if r["status"] != "resolved":
                    active_by[r["severity"]] = active_by.get(r["severity"], 0) + r["n"]
        active = sum(active_by.values())
        return {
            "active_by_severity": active_by,
            "active_total": active,
            "resolved_total": by_status.get("resolved", 0),
            "total": sum(by_status.values()),
            "by_status": by_status,
        }

    def alerts_for_report(self, days=7, include_resolved=True):
        cutoff = None
        if days:
            import datetime as _dt
            cutoff = (_dt.datetime.now(_dt.timezone.utc) - _dt.timedelta(days=int(days))).strftime("%Y-%m-%dT%H:%M:%SZ")
        where, params = [], []
        if cutoff:
            where.append("updated_at >= ?")
            params.append(cutoff)
        if not include_resolved:
            where.append("status != 'resolved'")
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        with self._read() as c:
            rows = c.execute(
                "SELECT * FROM alerts" + clause +
                " ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 "
                "WHEN 'low' THEN 3 ELSE 4 END, updated_at DESC LIMIT 300", params).fetchall()
        return [self._row_to_alert(r) for r in rows]

    # ---------------- guard stats ----------------
    def bump_guard(self, verdict, category_ids):
        stats = self.kv_get("guard_stats", None) or {}
        stats.setdefault("checks", 0)
        stats.setdefault("allowed", 0)
        stats.setdefault("flagged", 0)
        stats.setdefault("blocked", 0)
        stats.setdefault("categories", {})
        stats["checks"] += 1
        key = {"allow": "allowed", "flag": "flagged", "block": "blocked"}.get(verdict, "allowed")
        stats[key] += 1
        for cid in category_ids or []:
            stats["categories"][cid] = stats["categories"].get(cid, 0) + 1
        self.kv_set("guard_stats", stats)
        return stats

    def guard_stats(self) -> dict:
        stats = self.kv_get("guard_stats", None) or {}
        return {
            "checks": stats.get("checks", 0),
            "allowed": stats.get("allowed", 0),
            "flagged": stats.get("flagged", 0),
            "blocked": stats.get("blocked", 0),
            "categories": [{"name": k, "count": v} for k, v in
                           sorted((stats.get("categories") or {}).items(), key=lambda kv: -kv[1])],
        }

    # ---------------- scans ----------------
    def record_scan(self, module, target, summary, findings, result_meta=None, max_keep=40) -> int:
        trimmed = []
        for f in (findings or [])[:80]:
            if not isinstance(f, dict):
                continue
            g = dict(f)
            for k in ("detail", "advice"):
                if k in g and isinstance(g[k], str):
                    g[k] = truncate(g[k], 800)
            if isinstance(g.get("evidence"), str):
                g["evidence"] = truncate(g["evidence"], 300)
            trimmed.append(g)
        now = now_iso()
        with self._write() as c:
            cur = c.execute(
                "INSERT INTO scans(created_at, module, target, summary, findings_count, findings, result) VALUES(?,?,?,?,?,?,?)",
                (now, module, str(target or ""), summary or "", len(trimmed),
                 json.dumps(trimmed, ensure_ascii=False, default=str),
                 json.dumps(result_meta or {}, ensure_ascii=False, default=str)),
            )
            scan_id = int(cur.lastrowid)
            c.execute(
                "DELETE FROM scans WHERE module=? AND id NOT IN (SELECT id FROM scans WHERE module=? ORDER BY id DESC LIMIT ?)",
                (module, module, int(max_keep)),
            )
        return scan_id

    def latest_scan(self, module, with_result=True):
        with self._read() as c:
            row = c.execute("SELECT * FROM scans WHERE module=? ORDER BY id DESC LIMIT 1", (module,)).fetchone()
        if not row:
            return None
        d = dict(row)
        try:
            d["findings"] = json.loads(d.get("findings") or "[]")
        except Exception:
            d["findings"] = []
        if with_result:
            try:
                d["result"] = json.loads(d.get("result") or "{}")
            except Exception:
                d["result"] = {}
        else:
            d.pop("result", None)
        return d

    def recent_scans(self, limit=30, with_result=False):
        with self._read() as c:
            rows = c.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (int(limit),)).fetchall()
        out = []
        for row in rows:
            d = dict(row)
            try:
                d["findings"] = json.loads(d.get("findings") or "[]")
            except Exception:
                d["findings"] = []
            if with_result:
                try:
                    d["result"] = json.loads(d.get("result") or "{}")
                except Exception:
                    d["result"] = {}
            else:
                d.pop("result", None)
            out.append(d)
        return out

    def latest_scans_by_module(self):
        out = {}
        with self._read() as c:
            rows = c.execute(
                "SELECT s.id, s.created_at, s.module, s.target, s.summary, s.findings_count FROM scans s "
                "JOIN (SELECT module, MAX(id) mid FROM scans GROUP BY module) m ON s.id = m.mid"
            ).fetchall()
        for r in rows:
            out[r["module"]] = dict(r)
        return out

    # ---------------- watchlist ----------------
    def add_watch(self, kind, value, note=""):
        kind = (kind or "auto").lower()[:20]
        value = (value or "").strip()[:2000]
        if not value:
            return None
        with self._write() as c:
            c.execute(
                "INSERT INTO watchlist(added_at, kind, value, note) VALUES(?,?,?,?) "
                "ON CONFLICT(kind, value) DO UPDATE SET note=excluded.note",
                (now_iso(), kind, value, str(note or "")[:300]),
            )
            row = c.execute("SELECT id FROM watchlist WHERE kind=? AND value=?", (kind, value)).fetchone()
        return int(row["id"]) if row else None

    def list_watch(self):
        with self._read() as c:
            rows = c.execute("SELECT * FROM watchlist ORDER BY id DESC LIMIT 500").fetchall()
        return [dict(r) for r in rows]

    def remove_watch(self, watch_id) -> bool:
        with self._write() as c:
            cur = c.execute("DELETE FROM watchlist WHERE id=?", (int(watch_id),))
            return cur.rowcount > 0

    # ---------------- data info ----------------
    def data_size_bytes(self) -> int:
        total = 0
        for suffix in ("", "-wal", "-shm"):
            p = Path(str(self.db_path) + suffix)
            if p.exists():
                total += p.stat().st_size
        return total
