"""Sable local HTTP server: JSON API + static web UI (stdlib only)."""
from __future__ import annotations

import base64
import binascii
import json
import os
import platform
import re
import socket
import sys
import threading
import time
import traceback
import urllib.parse
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import (APP_NAME, __version__, ai_agent, ai_guard, ai_media, ai_tools, australia, autoresponse,
               bounty, bounty_service, codescan, detections, endpoint, evidence, filecheck, hardening, keystore, local_ai, logscan, network, openrouter, phishing,
               reportdata, scamcheck, swarm, vulnmatch)
from . import selftest as selftest_mod
from .intel import IntelService
from .store import Store
from .util import (DEFAULT_SETTINGS, SEV_ORDER, age_seconds, env_locked, env_or_setting, is_local_url, mask_secret,
                   now_iso, sha1_short, sha256_text, summarize_findings, truncate)

ROOT_DIR = Path(__file__).resolve().parent.parent
WEB_DIR = ROOT_DIR / "web"
RULES_DIR = Path(__file__).resolve().parent / "rules"
DEFAULT_PORT = 8765
MAX_BODY = 70 * 1024 * 1024

MODULES = {
    "endpoint": {"label": "Endpoint Check", "min_alert": "medium"},
    "logs": {"label": "Log Analyzer", "min_alert": "medium"},
    "code": {"label": "Code Scan", "min_alert": "medium"},
    "pcap": {"label": "Network Capture", "min_alert": "medium"},
    "connections": {"label": "Live Connections", "min_alert": "medium"},
    "file_scan": {"label": "File Signature Scan", "min_alert": "medium"},
    "triage": {"label": "File Triage", "min_alert": "medium"},
    "fim": {"label": "File Integrity", "min_alert": "medium"},
    "hardening": {"label": "Hardening Check", "min_alert": "medium"},
    "image": {"label": "Image Check", "min_alert": "medium"},
    "detect": {"label": "Advanced Detection", "min_alert": "medium"},
    "software": {"label": "Installed Software", "min_alert": "medium"},
}
SAFETY_TEXT = ("White-hat only. Use Sable on your own devices, your own lab, or targets with written permission. "
               "It is passive: no exploitation, no spyware, no credential theft, and links are never opened. "
               "Blocking, auto-response and the evidence log act only on this device.")


class ApiError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


def _trim_meta(result, limit_list=60, max_findings=60):
    meta = {}
    for k, v in (result or {}).items():
        if k in ("findings", "recorded", "checklist"):
            continue
        if isinstance(v, list):
            if k in ("processes", "startup", "ports", "connections"):
                meta[k] = v[:40]
            elif len(v) > limit_list:
                meta[k] = v[:limit_list]
            else:
                meta[k] = v
        else:
            meta[k] = v
    meta["findings"] = (result or {}).get("findings", [])[:max_findings]
    return meta


class Ctx:
    def __init__(self, data_dir, host="127.0.0.1", port=DEFAULT_PORT, mode="server"):
        self.data_dir = Path(data_dir).expanduser()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.store = Store(self.data_dir)
        self.intel = IntelService(self.data_dir, self.store.get_settings)
        self.host = host
        self.port = port
        self.mode = mode
        self._stop = threading.Event()
        self._lai = None
        self._lai_at = 0.0
        self._bg = None
        self.evidence = evidence.EvidenceLog(self.data_dir)
        self.bounty = bounty_service.BountyService(self.data_dir, self.store, self.store.get_settings, intel=self.intel, evidence=self.evidence)
        self.swarm = swarm.SwarmService(self.data_dir, self.store, self.store.get_settings, self.bounty)

    # ---------- background ----------
    def start_background(self):
        self._bg = threading.Thread(target=self._bg_loop, name="sable-intel", daemon=True)
        self._bg.start()

    def _bg_loop(self):
        try:
            mins = int(self.store.get_settings().get("refresh_minutes", 30) or 0)
            if self.intel.updated_at() is None or mins > 0:
                self.intel.refresh(force=False)
        except Exception:  # noqa: BLE001
            traceback.print_exc()
        try:
            self.bounty.tick()
        except Exception:  # noqa: BLE001
            traceback.print_exc()
        try:
            self.swarm.tick()
        except Exception:  # noqa: BLE001
            traceback.print_exc()
        while not self._stop.wait(45):
            try:
                mins = int(self.store.get_settings().get("refresh_minutes", 30) or 0)
                if mins <= 0:
                    continue
                updated = self.intel.updated_at()
                if updated is None or (age_seconds(updated) or 0) >= mins * 60:
                    self.intel.refresh(force=False)
            except Exception:  # noqa: BLE001
                traceback.print_exc()
            try:
                self._agent_tick()
            except Exception:  # noqa: BLE001
                traceback.print_exc()
            try:
                self.bounty.tick()
            except Exception:  # noqa: BLE001
                traceback.print_exc()
            try:
                self.swarm.tick()
            except Exception:  # noqa: BLE001
                traceback.print_exc()

    def stop(self):
        self._stop.set()

    # ---------- auto-response / agent ----------
    def _auto_respond(self, alert):
        try:
            return autoresponse.process_alert(self.store, alert, data_dir=self.data_dir)
        except Exception:  # noqa: BLE001
            traceback.print_exc()
            return []

    def _agent_fingerprint(self, raw_path):
        p = Path(str(raw_path)).expanduser()
        if not p.exists() or not p.is_file():
            return None, None, "file not found"
        try:
            if p.stat().st_size > 2 * 1024 * 1024:
                return None, None, "larger than 2 MB (trim it first)"
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return None, None, "unreadable: " + truncate(str(exc), 80)
        return sha256_text(text), text, None

    def agent_cycle(self, use_llm=False, auto=False):
        """Watch configured log files, analyse new content, then brief on open alerts."""
        st = ai_agent.get_state(self.store)
        watch, last_files, changed = [], dict(st.get("last_files") or {}), False
        for raw in (st.get("paths") or [])[:8]:
            fp, text, err = self._agent_fingerprint(raw)
            if err:
                watch.append({"path": raw, "new_findings": 0, "note": err})
                continue
            if last_files.get(raw) == fp:
                watch.append({"path": raw, "new_findings": 0, "note": "unchanged"})
                continue
            changed = True
            res = detections.analyze(text, Path(raw).name)
            note = "no findings"
            if res["findings"]:
                rec = self.record("detect", str(raw), res)
                found = sorted({f["rule"] for f in res["findings"]})
                note = f"{len(res['findings'])} new finding(s): " + ", ".join(found[:5]) + f" ({rec['recorded']['alerts_created']} new alert(s))"
            last_files[raw] = fp
            watch.append({"path": raw, "new_findings": len(res["findings"]), "note": note})
        all_recent = self.store.list_alerts(limit=1, status="all")["items"]
        latest_id = int((all_recent[0].get("id") if all_recent else 0) or 0)
        if auto and not changed and latest_id <= int(st.get("last_alert_id") or 0):
            return {"skipped": True, "changed": False, "state": st}
        active = self.store.list_alerts(status="active", limit=30)["items"]
        top_intel = self.intel.events(hours=72, severity="critical,high", limit=5)["items"]
        brief = ai_agent.build_briefing(active, intel_summary=self.intel.summary(), intel_top=top_intel, watch=watch,
                                        settings=self.store.get_settings(), use_llm=use_llm)
        briefings = ai_agent.save_brief(self.store, brief)
        self.store.kv_set("agent_latest", brief)
        st.update({"last_run": now_iso(), "last_alert_id": max(latest_id, int(st.get("last_alert_id") or 0)),
                   "last_files": last_files, "last_mode": brief["mode"]})
        st = ai_agent.save_state(self.store, st)
        return {"skipped": False, "changed": bool(changed or auto), "briefing": brief, "briefings": briefings, "state": st}

    def _agent_tick(self):
        st = ai_agent.get_state(self.store)
        if not st.get("enabled"):
            return
        self.agent_cycle(use_llm=False, auto=True)

    # ---------- helpers ----------
    def local_ai_status(self, force=False):
        now = time.time()
        if force or self._lai is None or now - self._lai_at > 12:
            self._lai = local_ai.check_local_ai(self.store.get_settings())
            self._lai_at = now
        return self._lai

    def settings_public(self):
        s = self.store.get_settings()
        keys = {}
        for k in ("abusech_key", "otx_key", "nvd_key"):
            val = env_or_setting(s, k)
            keys[k] = {"configured": bool(val), "masked": mask_secret(val) if val else "", "from_env": env_locked(k),
                       "saved": bool(str(s.get(k) or "").strip())}
        out = {
            "ollama_url": env_or_setting(s, "ollama_url") or DEFAULT_SETTINGS["ollama_url"],
            "ollama_model": env_or_setting(s, "ollama_model"),
            "refresh_minutes": s.get("refresh_minutes", 30),
            "ollama_url_locked": bool(os.environ.get("SABLE_OLLAMA_URL")),
            "ollama_model_locked": bool(os.environ.get("SABLE_OLLAMA_MODEL")),
            "keys": keys,
        }
        out["local_ai_allowed"] = is_local_url(out["ollama_url"])
        out["key_store"] = keystore.public_status()
        out["bounty"] = bounty.settings_public(s)
        or_key = env_or_setting(s, "openrouter_key")
        out["openrouter"] = {"key": {"configured": bool(or_key), "masked": mask_secret(or_key) if or_key else "", "from_env": bool(env_locked("openrouter_key")),
                                         "saved": bool(str(s.get("openrouter_key") or "").strip())},
                             "model": str(env_or_setting(s, "openrouter_model") or ""), "model_locked": bool(env_locked("openrouter_model")),
                             "base": "custom" if openrouter.custom_base() else "https://openrouter.ai/api/v1",
                             "keys_url": "https://openrouter.ai/keys", "free_models_url": "https://openrouter.ai/models?max_price=0"}
        return out

    @staticmethod
    def _bounty(fn):
        """Run a BountyService call and turn BountyError into an API error with the same status code."""
        try:
            return fn()
        except bounty.BountyError as exc:
            raise ApiError(exc.status, exc.message) from None

    def _bounty_post(self, path, body):
        b = self.bounty
        if path == "/api/bounty/sync":
            platform = str(body.get("platform") or "").lower()
            if platform not in ("hackerone", "bugcrowd"):
                raise ApiError(400, "platform must be hackerone or bugcrowd.")
            return self._bounty(lambda: b.sync_programs(platform, force=bool(body.get("force"))))
        if path == "/api/bounty/load":
            platform, handle = str(body.get("platform") or "").lower(), str(body.get("handle") or "")
            if not platform or not handle:
                raise ApiError(400, "platform and handle are required.")
            return self._bounty(lambda: b.load_program(platform, handle))
        if path == "/api/bounty/import":
            payload = body.get("program") if isinstance(body.get("program"), dict) else body
            return self._bounty(lambda: b.import_program(payload))
        if path == "/api/bounty/confirm":
            platform, handle = str(body.get("platform") or "").lower(), str(body.get("handle") or "")
            if not platform or not handle:
                raise ApiError(400, "platform and handle are required.")
            return self._bounty(lambda: b.confirm_program(platform, handle, confirm=body.get("confirm") is True))
        if path == "/api/bounty/schedule":
            platform, handle = str(body.get("platform") or "").lower(), str(body.get("handle") or "")
            if not platform or not handle:
                raise ApiError(400, "platform and handle are required.")
            out = self._bounty(lambda: b.set_schedule(platform, handle, body.get("minutes")))
            b.kick()
            return out
        if path == "/api/bounty/scope-check":
            platform, handle = str(body.get("platform") or "").lower(), str(body.get("handle") or "")
            if not platform or not handle:
                raise ApiError(400, "platform and handle are required.")
            return self._bounty(lambda: b.scope_check(platform, handle, str(body.get("target") or "")))
        if path == "/api/bounty/deep-scan":
            return self._bounty(lambda: b.deep_scan(str(body.get("platform") or "").lower(), str(body.get("handle") or ""), targets=body.get("targets"), classes=body.get("classes"), opts=body.get("opts"), mode="manual"))
        if path == "/api/bounty/plan":
            return self._bounty(lambda: b.plan(str(body.get("platform") or "").lower(), str(body.get("handle") or ""), targets=body.get("targets"), opts=body.get("opts")))
        if path == "/api/bounty/scan":
            platform, handle = str(body.get("platform") or "").lower(), str(body.get("handle") or "")
            if not platform or not handle:
                raise ApiError(400, "platform and handle are required.")
            opts = body.get("opts") if isinstance(body.get("opts"), dict) else {}
            if not opts:
                opts = {k: body.get(k) for k in ("rps", "concurrency", "max_requests", "timeout", "max_targets") if k in body}
            targets = body.get("targets")
            checks = body.get("checks")
            return self._bounty(lambda: b.scan(platform, handle, targets=targets, checks=checks, opts=opts, mode="manual"))
        parts = path.strip("/").split("/")
        if len(parts) == 5 and parts[2] == "finding" and parts[3].isdigit():
            fid, action = int(parts[3]), parts[4]
            if action == "verify":
                return self._bounty(lambda: b.verify_finding(fid))
            if action == "status":
                return self._bounty(lambda: b.set_finding_status(fid, str(body.get("status") or "")))
            if action == "draft":
                fmt = "bugcrowd" if str(body.get("format") or "").lower().startswith("bug") else "hackerone"
                f = self._bounty(lambda: b.finding(fid))
                return {"finding_id": fid, "format": fmt, "draft": f["draft_bugcrowd"] if fmt == "bugcrowd" else f["draft_hackerone"],
                        "filename": f"sable-{fmt}-finding-{fid}.md", "note": bounty_service.DRAFT_NOTE, "submitted": False}
        raise ApiError(404, "Unknown API endpoint: " + path)

    def record(self, key, target, result, summary=None):
        spec = MODULES[key]
        label = spec["label"]
        findings = result.get("findings") or []
        summary = summary or summarize_findings(findings, 4)
        meta = _trim_meta(result)
        scan_id = self.store.record_scan(label, target, summary, findings, meta)
        rec = self.store.record_findings(label, target, findings, min_severity=spec["min_alert"])
        auto = []
        for aid in rec.get("created_ids") or []:
            a = self.store.get_alert(aid)
            if a:
                auto.extend(self._auto_respond(a))
        result["recorded"] = {"scan_id": scan_id, "alerts_created": rec["created"], "alerts_updated": rec["updated"], "summary": summary,
                              "auto_response": [{"alert_id": x.get("alert_id"), "type": x.get("type"), "action": x.get("action"),
                                                 "status": x.get("status"), "targets": x.get("targets"), "note": x.get("note")} for x in auto][:16]}
        return result

    def _find_fim_baseline(self, path):
        index = self.store.kv_get("fim_index", []) or []
        try:
            target = os.path.normcase(os.path.abspath(os.path.expanduser(path)))
        except Exception:
            target = str(path).lower()
        for bp in index:
            try:
                if os.path.normcase(os.path.abspath(bp)) == target:
                    b = self.store.kv_get("fim:" + bp)
                    if b:
                        return b
            except Exception:
                continue
        return None

    def _set_fim_baseline(self, baseline):
        bp = baseline["path"]
        self.store.kv_set("fim:" + bp, baseline)
        index = self.store.kv_get("fim_index", []) or []
        if bp not in index:
            index.append(bp)
        while len(index) > 30:
            old = index.pop(0)
            self.store.kv_set("fim:" + old, None)
        self.store.kv_set("fim_index", index)

    def _trim_osv_cache(self, cache):
        if not isinstance(cache, dict):
            return {}
        if len(cache) > 650:
            keys = list(cache.keys())
            for k in keys[: len(keys) - 500]:
                cache.pop(k, None)
        return cache

    def _swarm_post(self, path, body):
        sw = self.swarm
        if path == "/api/swarm/start":
            return self._bounty(lambda: sw.start(body.get("platform"), body.get("handle"), targets=body.get("targets"), classes=body.get("classes"), opts=body.get("opts"), mode="manual"))
        if path == "/api/swarm/pause":
            return self._bounty(lambda: sw.pause())
        if path == "/api/swarm/resume":
            return self._bounty(lambda: sw.resume())
        if path == "/api/swarm/stop":
            return self._bounty(lambda: sw.stop())
        if path == "/api/swarm/schedule":
            return self._bounty(lambda: sw.set_schedule(body.get("platform"), body.get("handle"), body.get("minutes")))
        raise ApiError(404, "Unknown API endpoint: " + path)

    # ---------- GET routes ----------
    def api_get(self, path, qs):
        if path == "/api/status":
            counts = self.store.counts()
            isum = self.intel.summary()
            return {
                "app": APP_NAME, "version": __version__, "mode": self.mode, "safety": SAFETY_TEXT,
                "host": {"hostname": socket.gethostname(), "os": platform.system(), "release": platform.release()},
                "data_dir": str(self.data_dir.resolve()),
                "server": {"host": self.host, "port": self.port,
                           "exposed": self.host not in ("127.0.0.1", "localhost", "::1")},
                "local_ai": self.local_ai_status(),
                "counts": counts, "guard": self.store.guard_stats(),
                "intel": {"updated_at": isum["updated_at"], "refreshing": isum["refreshing"], "events_total": isum["events_total"],
                          "feeds_ok": isum["feeds_ok"], "feeds_total": isum["feeds_total"], "feeds_needing_key": isum["feeds_needing_key"],
                          "feeds_error": isum["feeds_error"]},
                "settings": self.settings_public(),
            }
        if path == "/api/dashboard":
            counts = self.store.counts()
            sev = counts["active_by_severity"]
            active = self.store.list_alerts(status="active", limit=6)
            recent = active["items"] if active["items"] else self.store.list_alerts(limit=5)["items"]
            latest = self.store.latest_scans_by_module()
            isum = self.intel.summary()
            risk = "elevated" if (sev.get("critical") or sev.get("high")) else ("guarded" if counts["active_total"] else "quiet")
            top_events = self.intel.events(hours=168, severity="critical,high", limit=5)["items"]
            return {
                "counts": counts, "risk": risk, "recent_alerts": recent, "scans": latest, "intel": isum,
                "guard": self.store.guard_stats(), "local_ai": self.local_ai_status(), "top_events": top_events,
                "onboarding": counts["total"] == 0 and isum["events_total"] == 0 and not latest,
            }
        if path == "/api/alerts":
            g = lambda k, d=None: qs.get(k, [d])[0] if k in qs else d
            try:
                limit = max(1, min(500, int(g("limit", 200))))
                offset = max(0, int(g("offset", 0)))
            except ValueError:
                limit, offset = 200, 0
            res = self.store.list_alerts(severity=g("severity"), status=g("status"), q=g("q"), module=g("module"), limit=limit, offset=offset)
            mods = {}
            for a in self.store.list_alerts(limit=500, status="all")["items"]:
                mods[a["module"]] = mods.get(a["module"], 0) + 1
            res["modules"] = sorted([{"name": k, "count": v} for k, v in mods.items()], key=lambda x: x["name"])
            return res
        if path.startswith("/api/alerts/"):
            parts = path.strip("/").split("/")
            if len(parts) == 3 and parts[2].isdigit():
                a = self.store.get_alert(int(parts[2]))
                if not a:
                    raise ApiError(404, "Alert not found.")
                return a
        if path == "/api/scans/latest":
            module = (qs.get("module") or [""])[0]
            if not module:
                raise ApiError(400, "module is required")
            row = self.store.latest_scan(module)
            if not row:
                return {"scan": None, "result": None}
            result = row.pop("result", {})
            return {"scan": row, "result": result}
        if path == "/api/scans":
            return {"items": self.store.recent_scans(limit=30)}
        if path == "/api/intel/summary":
            return self.intel.summary()
        if path == "/api/intel/events":
            g = lambda k, d=None: qs.get(k, [d])[0] if k in qs else d
            try:
                limit = max(1, min(500, int(g("limit", 100))))
                offset = max(0, int(g("offset", 0)))
                hours = float(g("hours")) if g("hours") else None
            except ValueError:
                limit, offset, hours = 100, 0, None
            res = self.intel.events(severity=g("severity"), sources=g("sources"), type_=g("type"), q=g("q"), hours=hours, limit=limit, offset=offset)
            res["feed_names"] = {f["id"]: f["name"] for f in self.intel.feed_list() if f["kind"] == "events"}
            return res
        if path.startswith("/api/intel/event/"):
            eid = path.rsplit("/", 1)[-1]
            ev = next((e for e in self.intel._index.get("events", []) if str(e.get("id")) == eid), None)
            if not ev:
                raise ApiError(404, "Event not found. Refresh intel and try again.")
            return ev
        if path == "/api/intel/map":
            g = lambda k, d=None: qs.get(k, [d])[0] if k in qs else d
            try:
                hours = float(g("hours", 168))
            except ValueError:
                hours = 168.0
            return self.intel.map_data(hours=hours, severity=g("severity", "all"), sources=g("sources", "all"))
        if path == "/api/intel/feeds":
            return {"items": self.intel.feed_list(), "updated_at": self.intel.updated_at(), "refreshing": self.intel.refreshing,
                    "ioc_counts": self.intel.summary()["ioc_counts"]}
        if path == "/api/ai/checklist":
            return ai_media.DEEPFAKE_CHECKLIST
        if path == "/api/hardening/checklist":
            return hardening.get_checklist()
        if path == "/api/watchlist":
            return {"items": self.store.list_watch()}
        if path == "/api/research":
            return _load_json(RULES_DIR / "research.json", {})
        if path == "/api/detect/rules":
            data = detections.load_rules()
            samples = [{k: s.get(k) for k in ("id", "name", "description", "attack", "category", "expected_rules")} for s in detections.load_samples()]
            return {"version": data.get("version"), "categories": data.get("categories", {}), "rules": detections.rules_public(), "samples": samples,
                    "sample_counts": {"attack": sum(1 for s in samples if s.get("attack")), "benign": sum(1 for s in samples if not s.get("attack"))},
                    "note": "Detection rules run on the logs or JSON events you provide. Attack and benign samples are bundled for testing."}
        if path == "/api/response/overview":
            chain = evidence.verify_chain(self.data_dir)
            return {
                "chain": chain, "chain_head": self.evidence.head(),
                "chain_recent": list(reversed(evidence.read_chain(self.data_dir, limit=25))),
                "blocklist": autoresponse.list_blocks(self.store),
                "quarantine": autoresponse.list_quarantine(self.store)[-20:],
                "locked_accounts": (self.store.kv_get("locked_accounts", []) or [])[-20:],
                "auto_rules": autoresponse.get_rules(self.store), "auto_catalog": autoresponse.catalog(),
                "auto_log": list(reversed(autoresponse.get_log(self.store)[-20:])), "auto_actions": autoresponse.ALLOWED_ACTIONS,
            }
        if path == "/api/response/evidence/verify":
            return {"verify": evidence.verify_chain(self.data_dir), "head": self.evidence.head()}
        if path == "/api/agent/status":
            return {"state": ai_agent.get_state(self.store), "briefings": ai_agent.list_briefs(self.store),
                    "latest": self.store.kv_get("agent_latest", None), "local_ai": self.local_ai_status(),
                    "note": "The agent watches the log files you list and explains alerts. It works offline; a local model (Ollama or LM Studio) is optional."}
        if path == "/api/software/inventory":
            inv = vulnmatch.inventory()
            return {**inv, "os": vulnmatch.os_release(), "safe": "Inventory is read-only. Nothing is installed or changed."}
        if path == "/api/australia/overview":
            return australia.overview(self.store, self.intel)
        if path == "/api/settings":
            return {"settings": self.settings_public(), "defaults": {"refresh_minutes": 30, "ollama_url": DEFAULT_SETTINGS["ollama_url"]}}
        if path == "/api/bounty/overview":
            return self.bounty.overview()
        if path == "/api/bounty/programs":
            g = lambda k, d=None: qs.get(k, [d])[0] if k in qs else d
            try:
                limit = max(1, min(2000, int(g("limit", 400))))
            except ValueError:
                limit = 400
            return self.bounty.programs(platform=g("platform"), q=g("q"), limit=limit)
        if path == "/api/bounty/program":
            g = lambda k, d=None: qs.get(k, [d])[0] if k in qs else d
            if not g("platform") or not g("handle"):
                raise ApiError(400, "platform and handle are required.")
            return self._bounty(lambda: self.bounty.get_program(g("platform"), g("handle")))
        if path == "/api/bounty/findings":
            g = lambda k, d=None: qs.get(k, [d])[0] if k in qs else d
            return self.bounty.findings(status=g("status"), platform=g("platform"), handle=g("handle"), severity=g("severity"))
        if path == "/api/bounty/crowdstream":
            g = lambda k, d=None: qs.get(k, [d])[0] if k in qs else d
            return self._bounty(lambda: self.bounty.crowdstream(force=g("force") == "1"))
        if path.startswith("/api/bounty/finding/"):
            parts = path.strip("/").split("/")
            if len(parts) == 4 and parts[3].isdigit():
                return self._bounty(lambda: self.bounty.finding(int(parts[3])))
        if path == "/api/swarm/overview":
            return self.swarm.overview()
        if path == "/api/swarm/status":
            return self.swarm.status()
        if path == "/api/swarm/models":
            g = lambda k, d=None: qs.get(k, [d])[0] if k in qs else d
            return self._bounty(lambda: self.swarm.models(force=g("force") == "1", cached_only=g("cached") == "1"))
        raise ApiError(404, "Unknown API endpoint: " + path)

    # ---------- POST routes ----------
    def api_post(self, path, body, qs):
        if not isinstance(body, dict):
            raise ApiError(400, "Request body must be a JSON object.")
        if path.startswith("/api/alerts/"):
            parts = path.strip("/").split("/")
            if len(parts) == 4 and parts[2].isdigit():
                aid = int(parts[2])
                a = self.store.get_alert(aid)
                if not a:
                    raise ApiError(404, "Alert not found.")
                if parts[3] == "status":
                    status = str(body.get("status") or "")
                    if status not in ("open", "ack", "resolved"):
                        raise ApiError(400, "status must be open, ack or resolved")
                    self.store.set_alert_status(aid, status)
                    return {"alert": self.store.get_alert(aid)}
                if parts[3] == "explain":
                    res = local_ai.explain_alert(a, self.store.get_settings(), offline=bool(body.get("offline")))
                    self.store.set_alert_explain(aid, res["text"], res["model"])
                    return {"explanation": res, "alert": self.store.get_alert(aid)}
                if parts[3] == "note":
                    text = str(body.get("text") or "").strip()
                    if not text:
                        raise ApiError(400, "Note text is empty.")
                    self.store.add_note_to_alert(aid, text)
                    return {"alert": self.store.get_alert(aid)}
        if path == "/api/ai/guard":
            text = body.get("text")
            if text is None or str(text).strip() == "":
                raise ApiError(400, "text is required")
            mode = body.get("mode") or "input"
            res = ai_guard.guard(str(text), mode=mode)
            cat_ids = [c["id"] for c in res["categories"] if c["score"] >= ai_guard.FLAG_AT]
            self.store.bump_guard(res["verdict"], cat_ids)
            rec = {"alert_id": None, "created": False}
            if not body.get("silent") and res["verdict"] in ("block", "flag"):
                top = res["categories"][0] if res["categories"] else {"id": "unknown", "label": "Suspicious text"}
                where = "AI reply" if res["mode"] == "output" else "AI input"
                if res["verdict"] == "block":
                    title = f"Blocked: {top['label'].lower()} in {where}"
                    sev = "high"
                else:
                    title = f"AI Guard flagged {top['label'].lower()} in {where}"
                    sev = "medium"
                advice = ("Block this text or send only the clean copy to the AI. Do not paste it into an AI tool that can read your data or act for you. "
                          "If it came from a web page, email or document, treat that source as hostile.")
                details = {"advice": advice, "extra": {"verdict": res["verdict"], "score": res["score"], "mode": res["mode"], "categories": cat_ids}}
                ev_text = res["findings"][0]["evidence"] if res.get("findings") else truncate(text, 160)
                dedupe = "AI Shield|guard|" + top["id"] + "|" + sha1_short(str(text))[:18]
                aid, created = self.store.add_alert(sev, title, "AI Shield", summary=res["summary"], details=details, evidence=ev_text,
                                                    dedupe_key=dedupe, mitre=None)
                rec = {"alert_id": aid, "created": created}
                label = "AI Shield"
                self.store.record_scan(label, where, res["summary"], [], {"verdict": res["verdict"], "score": res["score"],
                                                                         "categories": cat_ids, "mode": res["mode"]})
            res["recorded"] = rec
            return res
        if path == "/api/ai/guard/selftest":
            res = ai_guard.selftest()
            summary = f"Caught {res['caught']}/{res['attacks']} attack samples ({res['detection_rate']}%); benign items flagged: {len(res['false_flags'])}/{res['benign']}"
            meta = {k: v for k, v in res.items() if k not in ("results",)}
            self.store.record_scan("Guard Self-Test", "bundled corpus", summary, [], meta)
            return res
        if path == "/api/phishing/check":
            text = str(body.get("text") or "").strip()
            url = str(body.get("url") or "").strip()
            if not text and not url:
                raise ApiError(400, "Paste a message or a link to check.")
            bl = self.intel.blocklist()
            if not text and url:
                res = phishing.check_url(url, bl)
                if res.get("error"):
                    raise ApiError(400, res["error"])
                res["kind"] = "url"
                inp = url
            else:
                res = phishing.check_message(text, bl)
                if res.get("error"):
                    raise ApiError(400, res["error"])
                res["kind"] = "message"
                inp = text
            rec = {"alert_id": None, "created": False}
            verdict = res.get("verdict")
            if verdict in ("likely_phishing", "suspicious"):
                if res.get("kind") == "url":
                    host = res.get("host") or "link"
                    title = ("Likely phishing link: " if verdict == "likely_phishing" else "Suspicious link: ") + host
                else:
                    title = "Likely phishing or scam message" if verdict == "likely_phishing" else "Suspicious message (possible scam)"
                sev = "high" if verdict == "likely_phishing" else "medium"
                advice = " ".join((res.get("advice") or [])[:3])
                sev_score = res.get("score")
                details = {"advice": advice, "extra": {"verdict": verdict, "score": sev_score}}
                dedupe = "Phishing Check|" + sha1_short(inp)[:20]
                aid, created = self.store.add_alert(sev, title, "Phishing Check", summary=res.get("summary", ""), details=details,
                                                    evidence=truncate(inp, 180), dedupe_key=dedupe)
                rec = {"alert_id": aid, "created": created}
                self.store.record_scan("Phishing Check", truncate(inp, 80), res.get("summary", ""), [],
                                       {"kind": res.get("kind"), "verdict": verdict, "score": sev_score})
            res["recorded"] = rec
            return res
        if path == "/api/aitext/check":
            text = str(body.get("text") or "").strip()
            if len(text) < 20:
                raise ApiError(400, "Paste at least 20 characters of text to check.")
            res = ai_media.analyze_ai_text(text)
            self.store.record_scan("AI Text Check", truncate(text, 60), res["summary"], [],
                                   {k: v for k, v in res.items() if k != "indicators"} | {"indicators": res["indicators"][:10]})
            return res
        if path == "/api/ai/image":
            filename = str(body.get("filename") or "image")
            raw = body.get("data_base64") or ""
            if not raw:
                raise ApiError(400, "No image data received.")
            if isinstance(raw, str) and raw.startswith("data:") and "," in raw:
                raw = raw.split(",", 1)[1]
            try:
                data = base64.b64decode(raw, validate=False)
            except (binascii.Error, ValueError):
                raise ApiError(400, "Could not decode the image data.") from None
            res = ai_media.check_image(data, filename)
            if res.get("error"):
                raise ApiError(400, res["error"])
            if res.get("verdict") == "unsupported":
                self.store.record_scan("Image Check", filename, res["summary"], [], {"verdict": res["verdict"]})
                return res
            res = self.record("image", filename, res, summary=res.get("summary"))
            return res
        if path == "/api/endpoint/check":
            res = endpoint.run_endpoint_check()
            res = self.record("endpoint", res["target"], res)
            return res
        if path == "/api/logs/analyze":
            filename, text = "pasted.log", ""
            if body.get("sample"):
                text, filename = logscan.SAMPLE_LOG, "synthetic-sample.log"
            elif str(body.get("path") or "").strip():
                p = Path(str(body.get("path")).strip()).expanduser()
                if not p.exists() or not p.is_file():
                    raise ApiError(400, "Log file not found or it is a folder: " + str(p))
                try:
                    if p.stat().st_size > 20 * 1024 * 1024:
                        raise ApiError(400, "Log file is larger than 20 MB. Split it or paste the part you need.")
                    text = p.read_text(encoding="utf-8", errors="replace")
                except OSError as exc:
                    raise ApiError(400, "Could not read the log file: " + str(exc)) from None
                filename = p.name
            else:
                text = str(body.get("text") or "")
                filename = str(body.get("filename") or "pasted.log")[:80]
            if not text.strip():
                raise ApiError(400, "Paste log text, choose a local log file, or load the synthetic sample.")
            res = logscan.analyze_logs(text, filename)
            res = self.record("logs", filename, res)
            return res
        if path == "/api/code/scan":
            text = body.get("text")
            check_deps = body.get("check_deps", True) is not False
            if isinstance(text, str) and text.strip():
                filename = str(body.get("filename") or "snippet.txt").strip()[:120] or "snippet.txt"
                res = codescan.scan_text(text, filename)
                res = self.record("code", filename, res, summary=summarize_findings(res.get("findings", []), 4))
                return res
            p = str(body.get("path") or "").strip()
            if not p:
                raise ApiError(400, "Enter a folder or file path, or paste some code.")
            cache = self._trim_osv_cache(self.store.kv_get("osv_cache", {}) or {})
            res = codescan.scan_path(p, check_deps=check_deps, osv_cache=cache)
            self.store.kv_set("osv_cache", cache)
            if res.get("error"):
                raise ApiError(400, res["error"])
            res = self.record("code", res.get("target") or p, res, summary=summarize_findings(res.get("findings", []), 4))
            return res
        if path == "/api/network/connections":
            res = network.get_connections(ioc=self.intel.network_ioc())
            if isinstance(res.get("connections"), list) and len(res["connections"]) > 250:
                res["connections"] = res["connections"][:250]
                res.setdefault("notes", []).append("Only the first 250 connections are shown.")
            res = self.record("connections", "this device", res)
            return res
        if path == "/api/network/pcap":
            filename = str(body.get("filename") or "capture.pcap")[:120]
            data = None
            if body.get("data_base64"):
                raw = body["data_base64"]
                if isinstance(raw, str) and raw.startswith("data:") and "," in raw:
                    raw = raw.split(",", 1)[1]
                try:
                    data = base64.b64decode(raw, validate=False)
                except (binascii.Error, ValueError):
                    raise ApiError(400, "Could not decode the capture data.") from None
            elif str(body.get("path") or "").strip():
                p = Path(str(body["path"]).strip()).expanduser()
                if not p.exists() or not p.is_file():
                    raise ApiError(400, "Capture file not found: " + str(p))
                try:
                    if p.stat().st_size > 80 * 1024 * 1024:
                        raise ApiError(400, "Capture file is larger than 80 MB. Trim it first (e.g. editcap -c 200000 in.pcap out.pcap).")
                    data = p.read_bytes()
                except OSError as exc:
                    raise ApiError(400, "Could not read the capture file: " + str(exc)) from None
                filename = p.name
            if not data:
                raise ApiError(400, "Choose a .pcap/.pcapng file (or enter a local path).")
            try:
                res = network.analyze_pcap(data, filename, ioc=self.intel.network_ioc())
            except ValueError as exc:
                raise ApiError(400, str(exc)) from None
            res = self.record("pcap", filename, res)
            return res
        if path == "/api/files/scan":
            p = str(body.get("path") or "").strip()
            if not p:
                raise ApiError(400, "Enter a file or folder path.")
            res = filecheck.scan_path(p)
            if res.get("error"):
                raise ApiError(400, res["error"])
            res = self.record("file_scan", res.get("target") or p, res)
            return res
        if path == "/api/files/selftest":
            return filecheck.selftest_eicar()
        if path == "/api/files/triage":
            p = str(body.get("path") or "").strip()
            if not p:
                raise ApiError(400, "Enter the path of one file to triage.")
            key = env_or_setting(self.store.get_settings(), "abusech_key") or None
            res = filecheck.triage_file(p, abusech_key=key)
            if res.get("error"):
                raise ApiError(400, res["error"])
            res = self.record("triage", res.get("file_name") or p, res, summary=f"Risk: {res.get('risk', 'unknown')}. " + summarize_findings(res.get("findings", []), 3))
            return res
        if path == "/api/files/fim/baseline":
            p = str(body.get("path") or "").strip()
            if not p:
                raise ApiError(400, "Enter a folder (or file) path to watch.")
            res = filecheck.fim_baseline(p)
            if res.get("error"):
                raise ApiError(400, res["error"])
            self._set_fim_baseline(res)
            return {"path": res["path"], "created_at": res["created_at"], "file_count": len(res.get("files", {})),
                    "truncated": res.get("truncated", False), "notes": res.get("notes", [])}
        if path == "/api/files/fim/check":
            p = str(body.get("path") or "").strip()
            if not p:
                raise ApiError(400, "Enter the folder path you saved a baseline for.")
            baseline = self._find_fim_baseline(p)
            if not baseline:
                raise ApiError(400, "No baseline is saved for this path yet. Save a baseline first.")
            res = filecheck.fim_check(baseline)
            if res.get("error"):
                raise ApiError(400, res["error"])
            res = self.record("fim", res.get("path") or p, res)
            return res
        if path == "/api/hardening/check":
            res = hardening.run_checks()
            res.pop("checklist", None)
            res = self.record("hardening", res["target"], res)
            return res
        if path == "/api/intel/refresh":
            source = str(body.get("source") or "").strip() or None
            res = self.intel.refresh(force=True, feed_ids=[source] if source else None)
            return res
        if path == "/api/watchlist":
            value = str(body.get("value") or "").strip()
            if not value:
                raise ApiError(400, "Enter an indicator (IP, domain, URL or hash) to watch.")
            wid = self.store.add_watch(str(body.get("kind") or "auto"), value, str(body.get("note") or ""))
            return {"id": wid, "matches": self.intel.check_watch(value), "items": self.store.list_watch()}
        if path == "/api/watchlist/remove":
            try:
                wid = int(body.get("id"))
            except (TypeError, ValueError):
                raise ApiError(400, "id is required") from None
            return {"removed": self.store.remove_watch(wid), "items": self.store.list_watch()}
        if path == "/api/watchlist/check":
            return {"matches": self.intel.check_watch(str(body.get("value") or ""))}
        if path == "/api/detect/analyze":
            text = str(body.get("text") or "")
            filename = str(body.get("filename") or "pasted-events")[:100] or "pasted-events"
            sample_meta = None
            if body.get("sample"):
                s = detections.get_sample(str(body.get("sample")))
                if not s:
                    raise ApiError(400, "Sample not found.")
                text, filename = s["content"], "sample: " + s["id"]
                sample_meta = s
            elif str(body.get("path") or "").strip():
                p = Path(str(body["path"]).strip()).expanduser()
                if not p.exists() or not p.is_file():
                    raise ApiError(400, "Log file not found or it is a folder: " + str(p))
                try:
                    if p.stat().st_size > 20 * 1024 * 1024:
                        raise ApiError(400, "Log file is larger than 20 MB. Split it or paste the part you need.")
                    text = p.read_text(encoding="utf-8", errors="replace")
                except OSError as exc:
                    raise ApiError(400, "Could not read the log file: " + str(exc)) from None
                filename = p.name
            if not text.strip():
                raise ApiError(400, "Paste log lines or JSON events, choose a local file, or load a sample.")
            res = detections.analyze(text, filename)
            if sample_meta is not None:
                got = {f["rule"] for f in res["findings"]}
                exp = set(sample_meta.get("expected_rules") or [])
                passed = exp.issubset(got) and bool(res["findings"]) if sample_meta.get("attack") else len(got) == 0
                res["sample"] = {"id": sample_meta["id"], "name": sample_meta.get("name"), "description": sample_meta.get("description"),
                                 "attack": bool(sample_meta.get("attack")), "expected_rules": sample_meta.get("expected_rules") or [], "passed": passed}
            res = self.record("detect", filename, res)
            return res
        if path == "/api/detect/selftest":
            res = detections.selftest()
            meta = {k: v for k, v in res.items() if k not in ("results",)}
            meta["failed"] = [r for r in res.get("results", []) if not r.get("ok")][:10]
            self.store.record_scan("Detection Self-Test", "bundled samples", res["summary"], [], meta)
            return res
        if path == "/api/response/evidence/note":
            text = str(body.get("text") or "").strip()
            if not text:
                raise ApiError(400, "Enter a note to add to the evidence chain.")
            entry = self.evidence.append("note", "user", text[:600], {"by": "user"})
            return {"entry": entry, "verify": evidence.verify_chain(self.data_dir), "head": self.evidence.head()}
        if path == "/api/response/block":
            ip = str(body.get("ip") or "").strip()
            res = autoresponse.add_block(self.store, ip, reason=str(body.get("reason") or "Blocked by user"), source="user",
                                         rule="manual", apply_fw=body.get("apply_firewall", True) is not False)
            if not res.get("ok"):
                raise ApiError(400, res.get("error") or "Could not block that IP.")
            if not res.get("existing"):
                self.evidence.append("block", "user", f"Blocked {res['entry']['ip']} ({res['entry']['reason']})", {"firewall": res["entry"].get("firewall")})
            return {**res, "blocklist": autoresponse.list_blocks(self.store)}
        if path == "/api/response/unblock":
            res = autoresponse.remove_block(self.store, str(body.get("ip") or "").strip(), apply_fw=body.get("apply_firewall", True) is not False)
            if not res.get("ok"):
                raise ApiError(400, res.get("error") or "That IP is not on the blocklist.")
            self.evidence.append("unblock", "user", f"Removed {res['removed']} from the blocklist", {"firewall": res.get("firewall")})
            return {**res, "blocklist": autoresponse.list_blocks(self.store)}
        if path == "/api/autoresponse/save":
            type_ = str(body.get("type") or "")
            actions = body.get("actions")
            if actions is not None and not isinstance(actions, list):
                raise ApiError(400, "actions must be a list.")
            res = autoresponse.save_rule(self.store, type_, bool(body.get("enabled")), actions, bool(body.get("enforce")))
            if res.get("error"):
                raise ApiError(400, res["error"])
            rule = res["rule"]
            self.evidence.append("auto_rule", "user", f"Auto-response rule '{type_}' now {'ON' if rule['enabled'] else 'OFF'} "
                                                     f"({'enforce' if rule['enforce'] else 'recommend'}): {', '.join(rule['actions']) or 'no actions'}")
            return res
        if path == "/api/ai/scam":
            text = str(body.get("text") or "").strip()
            if not text:
                raise ApiError(400, "Paste a message, email, SMS or call script to check.")
            res = scamcheck.analyze(text)
            if res.get("error"):
                raise ApiError(400, res["error"])
            rec = {"alert_id": None, "created": False}
            verdict = res.get("verdict")
            if verdict in ("likely_scam", "suspicious"):
                title = "Likely scam or fake message" if verdict == "likely_scam" else "Suspicious scam-style message"
                sev = "high" if verdict == "likely_scam" else "medium"
                groups = [g["id"] for g in res.get("groups", [])]
                details = {"advice": " ".join((res.get("advice") or [])[:3]), "extra": {"verdict": verdict, "score": res.get("score"), "groups": groups}}
                aid, created = self.store.add_alert(sev, title, "AI Shield", summary=res.get("summary", ""), details=details,
                                                    evidence=truncate(text, 180), dedupe_key="AI Shield|scam|" + sha1_short(text)[:20])
                rec = {"alert_id": aid, "created": created}
                self.store.record_scan("Scam & Voice Check", truncate(text, 70), res.get("summary", ""), [],
                                       {"verdict": verdict, "score": res.get("score"), "groups": groups})
            res["recorded"] = rec
            return res
        if path == "/api/ai/tools":
            calls = body.get("calls")
            text = body.get("text")
            if calls is not None:
                if not isinstance(calls, list):
                    raise ApiError(400, "calls must be a JSON list of tool calls.")
                res = ai_tools.check(calls=calls)
            else:
                if text is None or not str(text).strip():
                    raise ApiError(400, "Paste a tool call, tool output or tool description.")
                res = ai_tools.check(text=str(text))
            if res.get("error"):
                raise ApiError(400, res["error"])
            rec = {"alert_id": None, "created": False}
            verdict = res.get("verdict")
            if verdict in ("flag", "block"):
                title = "Blocked: unsafe AI tool use" if verdict == "block" else "AI tool call flagged for review"
                sev = "high" if verdict == "block" else "medium"
                ids = [f["id"] for f in res.get("findings", [])]
                details = {"advice": " ".join(res.get("advice") or []), "extra": {"category": "ai_guard", "verdict": verdict, "score": res.get("score"), "checks": ids}}
                ev_text = (res.get("findings") or [{}])[0].get("evidence") or truncate(str(text or "tool call"), 160)
                key_src = json.dumps(calls if calls is not None else text, ensure_ascii=False, default=str)
                aid, created = self.store.add_alert(sev, title, "AI Shield", summary=res.get("summary", ""), details=details,
                                                    evidence=truncate(str(ev_text), 180), dedupe_key="AI Shield|tools|" + sha1_short(key_src)[:20])
                rec = {"alert_id": aid, "created": created}
            self.store.record_scan("AI Tool Guard", "tool call(s)" if calls is not None else "tool text", res.get("summary", ""), [],
                                   {"verdict": verdict, "score": res.get("score"), "checks": [f["id"] for f in res.get("findings", [])]})
            res["recorded"] = rec
            return res
        if path == "/api/ai/tools/selftest":
            res = ai_tools.selftest()
            meta = {k: v for k, v in res.items() if k not in ("results",)}
            meta["failed"] = [r for r in res.get("results", []) if not r.get("ok")][:10]
            self.store.record_scan("AI Tool Guard Self-Test", "bundled samples", res["summary"], [], meta)
            return res
        if path == "/api/agent/run":
            out = self.agent_cycle(use_llm=bool(body.get("use_llm")), auto=False)
            return out
        if path == "/api/agent/watch":
            st = ai_agent.get_state(self.store)
            raw_paths = body.get("paths")
            if isinstance(raw_paths, str):
                raw_paths = [x.strip() for x in raw_paths.replace(";", "\n").splitlines() if x.strip()]
            if raw_paths is None:
                raw_paths = st.get("paths") or []
            if not isinstance(raw_paths, list):
                raise ApiError(400, "paths must be a list of log file paths.")
            clean = []
            for p in raw_paths[:8]:
                p = str(p).strip()
                if p and p not in clean:
                    clean.append(p[:400])
            enabled = bool(body.get("enabled"))
            if enabled and not clean:
                raise ApiError(400, "Add at least one log file path before turning the watch on.")
            old_files = st.get("last_files") or {}
            st["enabled"] = enabled
            st["paths"] = clean
            st["last_files"] = {k: v for k, v in old_files.items() if k in clean}
            st = ai_agent.save_state(self.store, st)
            self.evidence.append("agent_watch", "user", f"Log watch {'ON' if enabled else 'OFF'}" + (": " + ", ".join(clean) if clean else ""))
            return {"state": st, "note": "The agent checks the listed files in the background (about every 45 seconds) and writes a briefing when something changes."
                    if enabled else "Watch is off."}
        if path == "/api/software/scan":
            res = vulnmatch.scan(self.store, self.intel, self.store.get_settings())
            res = self.record("software", res["target"], res, summary=res.get("summary"))
            return res
        if path == "/api/selftest/run":
            res = selftest_mod.run_all()
            self.store.record_scan("Self-Test", "bundled samples", res["summary"], [], {
                "ok": res["ok"], "passed": res["passed"], "total": res["total"],
                "modules": [{k: m.get(k) for k in ("name", "ok", "summary")} for m in res["modules"]]})
            return res
        if path == "/api/australia/report-draft":
            res = australia.report_draft(self.store, data_dir=self.data_dir, state=str(body.get("state") or ""),
                                         incident_type=str(body.get("incident_type") or ""), victim_name=str(body.get("victim_name") or ""),
                                         notes=str(body.get("notes") or ""))
            self.evidence.append("report_draft", "user", "One-click report draft created (not sent)", {"counts": res.get("counts") or {}})
            return res
        if path == "/api/settings":
            cur = self.store.get_settings()
            updates = {}
            if "ollama_url" in body and not os.environ.get("SABLE_OLLAMA_URL"):
                url = str(body.get("ollama_url") or "").strip() or DEFAULT_SETTINGS["ollama_url"]
                if not is_local_url(url):
                    raise ApiError(400, "For safety, the local AI helper only connects to localhost or LAN addresses (for example http://127.0.0.1:11434).")
                updates["ollama_url"] = url.rstrip("/")
            if "ollama_model" in body and not os.environ.get("SABLE_OLLAMA_MODEL"):
                updates["ollama_model"] = str(body.get("ollama_model") or "").strip()[:120]
            if "refresh_minutes" in body:
                try:
                    updates["refresh_minutes"] = max(0, min(720, int(body.get("refresh_minutes"))))
                except (TypeError, ValueError):
                    raise ApiError(400, "refresh_minutes must be a number.") from None
            for k in ("abusech_key", "otx_key", "nvd_key"):
                envn = env_locked(k)
                if envn:
                    continue
                if body.get("clear_" + k):
                    updates[k] = ""
                elif str(body.get(k) or "").strip():
                    updates[k] = str(body.get(k)).strip()[:300]
            # Bug bounty accounts (stored locally, masked in every response).
            if not env_locked("hackerone_user"):
                if body.get("clear_hackerone_user"):
                    updates["hackerone_user"] = ""
                elif "hackerone_user" in body:
                    user = str(body.get("hackerone_user") or "").strip()[:60]
                    if user and not re.match(r"^[A-Za-z0-9_.\-]+$", user):
                        raise ApiError(400, "HackerOne username can only contain letters, numbers, dots, dashes and underscores.")
                    updates["hackerone_user"] = user
            for k in ("hackerone_token", "bugcrowd_token"):
                if env_locked(k):
                    continue
                if body.get("clear_" + k):
                    updates[k] = ""
                elif str(body.get(k) or "").strip():
                    val = str(body.get(k)).strip().replace("\n", "").replace("\r", "")
                    if k == "bugcrowd_token" and not val.lower().startswith("token "):
                        val = "Token " + val
                    updates[k] = val[:400]
            if "bugcrowd_region" in body and not env_locked("bugcrowd_region"):
                reg = str(body.get("bugcrowd_region") or "us").strip().lower()
                updates["bugcrowd_region"] = reg if reg in ("us", "eu") else "us"
            # OpenRouter (agent swarm): the key is stored locally, masked in every response, and sent only to OpenRouter.
            if not env_locked("openrouter_key"):
                if body.get("clear_openrouter_key"):
                    updates["openrouter_key"] = ""
                elif str(body.get("openrouter_key") or "").strip():
                    val = str(body.get("openrouter_key")).strip().replace("\n", "").replace("\r", "")
                    if not val.startswith("sk-or-"):
                        raise ApiError(400, "OpenRouter keys start with sk-or-. Paste the full key from openrouter.ai/keys.")
                    updates["openrouter_key"] = val[:300]
            if "openrouter_model" in body and not env_locked("openrouter_model"):
                mod = str(body.get("openrouter_model") or "").strip()[:120]
                if mod and not re.match(r"^[A-Za-z0-9._:/@+\-]+$", mod):
                    raise ApiError(400, "Model id can only contain letters, numbers, dots, dashes, underscores, slashes, colons and @.")
                updates["openrouter_model"] = mod
            if updates:
                self.store.save_settings(updates)
            self._lai = None
            changed_keys = [k for k in ("abusech_key", "otx_key", "nvd_key") if k in updates]
            bounty_changed = [k for k in ("hackerone_user", "hackerone_token", "bugcrowd_token", "bugcrowd_region") if k in updates]
            or_changed = [k for k in ("openrouter_key", "openrouter_model") if k in updates]
            notes = []
            if changed_keys:
                notes.append("Key-based feeds will be fetched on the next refresh.")
            if bounty_changed:
                notes.append("Bug bounty accounts saved locally.")
            if or_changed:
                notes.append("OpenRouter settings saved locally. The key is only sent to OpenRouter.")
            return {"settings": self.settings_public(), "keys_changed": changed_keys, "bounty_changed": bounty_changed, "openrouter_changed": or_changed,
                    "note": " ".join(notes) if notes else None}
        if path == "/api/localai/test":
            res = local_ai.test_explanation(self.store.get_settings(), offline=bool(body.get("offline")))
            self._lai = None
            return res
        if path == "/api/localai/check":
            return self.local_ai_status(force=True)
        if path.startswith("/api/bounty/"):
            return self._bounty_post(path, body)
        if path.startswith("/api/swarm/"):
            return self._swarm_post(path, body)
        raise ApiError(404, "Unknown API endpoint: " + path)

    # ---------- report ----------
    def build_report_bytes(self, qs):
        def g(k, d=None):
            return qs.get(k, [d])[0] if k in qs else d
        fmt = (g("format", "md") or "md").lower()
        try:
            days = int(g("days", 7))
        except ValueError:
            days = 7
        days = max(0, min(3650, days))
        include_resolved = str(g("resolved", "1")).lower() not in ("0", "false", "no")
        if fmt == "pdf":
            data = reportdata.build_pdf(self.store, self.intel, days=days, include_resolved=include_resolved)
            ctype = "application/pdf"
            name = f"sable-report-{now_iso()[:10]}.pdf"
        else:
            md = reportdata.build_markdown(self.store, self.intel, days=days, include_resolved=include_resolved)
            data = md.encode("utf-8")
            ctype = "text/markdown; charset=utf-8"
            name = f"sable-report-{now_iso()[:10]}.md"
        return fmt, data, ctype, name


def _load_json(path, default):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


STATIC_TYPES = {
    ".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon",
    ".txt": "text/plain; charset=utf-8",
}


class SableHandler(BaseHTTPRequestHandler):
    server_version = "Sable/" + __version__
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # keep the console quiet
        return

    @property
    def ctx(self) -> Ctx:
        return self.server.ctx  # type: ignore[attr-defined]

    def _common_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")

    def _send_bytes(self, status, data: bytes, ctype, extra=None):
        try:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self._common_headers()
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass

    def _send_json(self, status, obj):
        data = json.dumps(obj, ensure_ascii=False, default=str).encode("utf-8")
        self._send_bytes(status, data, "application/json; charset=utf-8")

    def _ok(self, data):
        self._send_json(200, {"ok": True, "data": data})

    def _err(self, status, message):
        self._send_json(status, {"ok": False, "error": message})

    def _serve_static(self, path):
        rel = "index.html" if path in ("", "/") else path.lstrip("/")
        # Versioned asset prefix (for example /a2/core.js) lets index.html bust browser and proxy caches after an upgrade.
        rel = re.sub(r"^a\d+/", "", rel)
        if ".." in rel or rel.startswith(".") or "\\" in rel:
            self._err(404, "Not found")
            return
        try:
            base = WEB_DIR.resolve()
            target = (base / rel).resolve()
            if not str(target).startswith(str(base) + os.sep) or not target.is_file():
                self._err(404, "Not found")
                return
            data = target.read_bytes()
        except OSError:
            self._err(404, "Not found")
            return
        ctype = STATIC_TYPES.get(target.suffix.lower(), "application/octet-stream")
        extra = {"Cache-Control": "no-cache"}
        if target.suffix.lower() == ".html":
            extra["Content-Security-Policy"] = ("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                                                "script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        try:
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self._common_headers()
            for k, v in extra.items():
                self.send_header(k, v)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = urllib.parse.unquote(parsed.path)
        qs = urllib.parse.parse_qs(parsed.query)
        if not path.startswith("/api/"):
            self._serve_static(path)
            return
        try:
            if path == "/api/response/evidence/bundle":
                data = evidence.build_bundle(self.ctx.data_dir, self.ctx.store)
                name = f"sable-evidence-{now_iso()[:10]}.zip"
                self._send_bytes(200, data, "application/zip", {"Content-Disposition": f'attachment; filename="{name}"'})
                return
            if path == "/api/report":
                fmt, data, ctype, name = self.ctx.build_report_bytes(qs)
                inline = (qs.get("inline") or ["0"])[0] in ("1", "true", "yes")
                if fmt != "pdf" and inline:
                    self._ok({"markdown": data.decode("utf-8"), "filename": name})
                    return
                extra = {"Content-Disposition": f'attachment; filename="{name}"'}
                self._send_bytes(200, data, ctype, extra)
                return
            data = self.ctx.api_get(path, qs)
            self._ok(data)
        except ApiError as exc:
            self._err(exc.status, exc.message)
        except Exception as exc:  # noqa: BLE001
            traceback.print_exc()
            self._err(500, "Internal error: " + truncate(str(exc), 200))

    def do_POST(self):
        parsed = urllib.parse.urlsplit(self.path)
        path = urllib.parse.unquote(parsed.path)
        qs = urllib.parse.parse_qs(parsed.query)
        if not path.startswith("/api/"):
            self._err(404, "Not found")
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length > MAX_BODY:
            self._err(413, "Request is too large. Limit is 70 MB.")
            self.close_connection = True
            return
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            body = json.loads(raw.decode("utf-8", "replace") or "{}")
        except (json.JSONDecodeError, ValueError):
            self._err(400, "Invalid JSON body.")
            return
        try:
            data = self.ctx.api_post(path, body, qs)
            self._ok(data)
        except ApiError as exc:
            self._err(exc.status, exc.message)
        except Exception as exc:  # noqa: BLE001
            traceback.print_exc()
            self._err(500, "Internal error: " + truncate(str(exc), 200))


class SableHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (BrokenPipeError, ConnectionResetError, ConnectionAbortedError, TimeoutError)):
            return
        traceback.print_exc()


def _should_open_browser() -> bool:
    if platform.system() == "Linux" and not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return False
    return True


def _open_in_browser(url: str) -> None:
    try:
        if not webbrowser.open(url):
            print("Could not open a browser automatically. Open this address: %s" % url)
    except Exception:  # noqa: BLE001
        print("Could not open a browser automatically. Open this address: %s" % url)


def _existing_sable_url(host: str, port: int) -> str:
    """URL of a Sable server already running on this computer for this port, or ''."""
    if host not in ("127.0.0.1", "localhost", "::1", ""):
        return ""
    probe_host = "127.0.0.1" if host in ("localhost", "::1", "") else host
    url = "http://%s:%d/" % (probe_host, port)
    try:
        req = urllib.request.Request(url + "api/status", headers={"Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=0.6) as resp:
            data = json.loads(resp.read(8192).decode("utf-8", "replace"))
        body = data.get("data") if isinstance(data, dict) and isinstance(data.get("data"), dict) else data
        if isinstance(body, dict) and body.get("version") and body.get("mode") in ("server", "desktop"):
            return url
    except Exception:  # noqa: BLE001
        pass
    return ""


def start_server(host="127.0.0.1", port=DEFAULT_PORT, data_dir=None, mode="server", open_browser=True):
    """Bind, print the banner, start the background threads and serve in a daemon thread.

    Returns (httpd, ctx, url, thread). run_server uses it for plain server mode; the desktop window calls it too.
    """
    data_dir = data_dir or (ROOT_DIR / "data")
    ctx = Ctx(data_dir, host=host, port=port, mode=mode)
    httpd = None
    last_err = None
    for candidate in [port] + ([port + i for i in range(1, 8)] if port == DEFAULT_PORT else []):
        try:
            httpd = SableHTTPServer((host, candidate), SableHandler)
            ctx.port = candidate
            port = candidate
            break
        except OSError as exc:
            last_err = exc
            continue
    if httpd is None:
        print("Sable could not start on %s:%s (%s)." % (host, port, last_err))
        print("Is Sable already running, or is the port busy? Try:  python app.py --port %d" % (port + 1))
        raise SystemExit(1)
    httpd.ctx = ctx  # type: ignore[attr-defined]
    display_host = "127.0.0.1" if host in ("0.0.0.0", "::", "") else host
    url = "http://%s:%d/" % (display_host, port)
    print("")
    print("  Sable %s - local security desk%s" % (__version__, " (desktop app)" if mode == "desktop" else ""))
    print("  Open:        %s" % url)
    print("  Listening:   %s:%d%s" % (host, port, "  (reachable from your network - no login!)" if host not in ("127.0.0.1", "localhost", "::1") else "  (this computer only)"))
    print("  Data:        %s" % ctx.data_dir.resolve())
    print("  White-hat:   own devices, own lab, or targets with written permission only.")
    print("  Stop:        press Ctrl+C" + (" or close the window" if mode == "desktop" else ""))
    print("")
    try:
        sys.stdout.flush()
    except Exception:  # noqa: BLE001
        pass
    ctx.start_background()
    if open_browser and _should_open_browser() and os.environ.get("SABLE_NO_BROWSER") != "1":
        timer = threading.Timer(1.0, _open_in_browser, args=(url,))
        timer.daemon = True
        timer.start()
    thread = threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.4}, daemon=True, name="sable-http")
    thread.start()
    return httpd, ctx, url, thread


def run_server(host="127.0.0.1", port=DEFAULT_PORT, data_dir=None, open_browser=True):
    """Plain server mode: serve until Ctrl+C (the smoke test and --web mode use this)."""
    if open_browser:
        # The Windows app opens in the browser: a second double-click just reopens the page of the running server.
        existing = _existing_sable_url(host, port)
        if existing:
            print("Sable is already running: %s" % existing)
            if _should_open_browser() and os.environ.get("SABLE_NO_BROWSER") != "1":
                _open_in_browser(existing)
            return
    httpd, ctx, _url, thread = start_server(host=host, port=port, data_dir=data_dir, mode="server", open_browser=open_browser)
    try:
        while thread.is_alive():
            thread.join(timeout=0.5)
    except KeyboardInterrupt:
        print("\nStopping Sable...")
    finally:
        ctx.stop()
        try:
            httpd.shutdown()
        except Exception:  # noqa: BLE001
            pass
        try:
            httpd.server_close()
        except Exception:  # noqa: BLE001
            pass
    print("Stopped.")
