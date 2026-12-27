"""Bug bounty service: program sync/load, scope guard, scan orchestration, verification, schedule and self-test."""
from __future__ import annotations

import asyncio
import json
import threading
import time
import traceback
from pathlib import Path

from . import __version__, bounty, bounty_hunter, deep_hunt, vulnmatch
from .bounty import (DEFAULT_LIMITS, HARD_LIMITS, PLATFORMS, BountyError, gather_targets, scan_blockers, scope_check,
                     settings_public)
from .bounty_store import FINDING_STATUSES, BountyStore
from .util import env_or_setting, now_iso, truncate

SCHEDULE_OPTIONS = [[0, "Off"], [15, "Every 15 minutes"], [60, "Every hour"], [360, "Every 6 hours"], [1440, "Every day"]]
SCHEDULE_MINUTES = {o[0] for o in SCHEDULE_OPTIONS}
DRAFT_NOTE = "Draft only. Sable never submits reports. Copy it to the platform yourself after review."


class BountyService:
    def __init__(self, data_dir, store, get_settings, intel=None, evidence=None):
        self.data_dir = Path(data_dir)
        self.store = store
        self.get_settings = get_settings
        self.intel = intel
        self.evidence = evidence
        self.bstore = BountyStore(self.data_dir)
        self._running: set = set()
        self._last_tick = 0.0
        self._kev_cache = (0.0, set())

    # ---------------- helpers ----------------
    def _settings(self) -> dict:
        try:
            return self.get_settings() or {}
        except Exception:  # noqa: BLE001
            return {}

    def _log(self, kind: str, text: str, extra: dict | None = None):
        try:
            if self.evidence is not None:
                self.evidence.append(kind, "user", truncate(text, 300), extra or {})
        except Exception:  # noqa: BLE001
            pass

    def _stored(self, platform: str, handle: str) -> dict:
        platform, handle = str(platform or "").lower(), bounty._slug(handle)
        row = self.bstore.get_program(platform, handle)
        if not row:
            raise BountyError("Program not found. Load or import it first.", 404)
        merged = self._merge(row)
        if not row.get("loaded"):
            raise BountyError("Scope not loaded yet. Press 'Load scope' first.", 400)
        return merged

    @staticmethod
    def _merge(row: dict) -> dict:
        data = dict(row.get("program") or {})
        data.update({"platform": row["platform"], "handle": row["handle"], "name": row.get("name") or data.get("name") or row["handle"],
                     "url": row.get("url") or data.get("url") or "", "offers_bounties": bool(row.get("offers_bounties")),
                     "confirmed_at": row.get("confirmed_at"), "confirmed_by": row.get("confirmed_by"),
                     "auto_minutes": int(row.get("auto_minutes") or 0), "last_scan_at": row.get("last_scan_at")})
        data.setdefault("in_scope", [])
        data.setdefault("out_of_scope", [])
        return data

    def _public_program(self, row: dict) -> dict:
        merged = self._merge(row)
        blockers = scan_blockers(merged) if row.get("loaded") else [{"code": "not_loaded", "message": "Scope not loaded yet."}]
        g = gather_targets(merged, limit=DEFAULT_LIMITS["max_targets"]) if row.get("loaded") else {"targets": [], "notes": [], "refused": []}
        out = {
            "platform": merged["platform"], "handle": merged["handle"], "name": merged["name"], "url": merged.get("url") or "",
            "offers_bounties": merged.get("offers_bounties"), "source": merged.get("source") or row.get("source") or "",
            "state": merged.get("state") or "", "loaded": bool(row.get("loaded")), "rules_known": bool(merged.get("rules_known")),
            "automated_allowed": merged.get("automated_allowed", True) is not False, "automated_note": merged.get("automated_note") or "",
            "policy": truncate(str(merged.get("policy") or ""), 8000) if merged.get("policy") else "",
            "rules": merged.get("rules") or [], "reward_range": merged.get("reward_range"), "policy_max_rps": merged.get("policy_max_rps"),
            "in_scope": merged.get("in_scope") or [], "out_of_scope": merged.get("out_of_scope") or [], "exclusions": merged.get("exclusions") or [],
            "confirmed_at": merged.get("confirmed_at"), "confirmed_by": merged.get("confirmed_by"), "auto_minutes": merged.get("auto_minutes") or 0,
            "last_scan_at": merged.get("last_scan_at"), "fetched_at": merged.get("fetched_at"), "open_scope": merged.get("open_scope"),
            "blockers": blockers, "targets": g["targets"], "notes": g["notes"], "refused": [],
            "counts": {"in_scope": len(merged.get("in_scope") or []), "out_of_scope": len(merged.get("out_of_scope") or []),
                       "targets": len(g["targets"])},
        }
        return out

    # ---------------- overview + platforms ----------------
    def platform_status(self) -> list:
        s = self._settings()
        h_user, h_tok = env_or_setting(s, "hackerone_user"), env_or_setting(s, "hackerone_token")
        b_tok = env_or_setting(s, "bugcrowd_token")
        region = env_or_setting(s, "bugcrowd_region") or "us"
        region = region.lower() if region.lower() in ("us", "eu") else "us"
        return [
            {"id": "hackerone", "label": "HackerOne", "configured": bool(h_user and h_tok), "mode": "api" if (h_user and h_tok) else "public",
             "note": "API token saved. Programs, scopes and rules come from your HackerOne account." if (h_user and h_tok)
             else ("Username saved but the API token is missing." if h_user else "No token set. Sync uses the public program list.")},
            {"id": "bugcrowd", "label": "Bugcrowd", "configured": bool(b_tok), "mode": "api" if b_tok else "public", "region": region,
             "note": ("Hacker API token saved (" + region.upper() + "). Briefs, scope and rules come from Bugcrowd." if b_tok
                      else "No token set. Sync uses the public program list and Crowdstream.")},
        ]

    def overview(self) -> dict:
        s = self._settings()
        programs = self.bstore.list_programs(limit=2000)
        fc = self.bstore.finding_counts()
        sync = {}
        for plat in ("hackerone", "bugcrowd"):
            info = self.store.kv_get("bounty_sync_" + plat)
            if isinstance(info, dict):
                sync[plat] = info
        return {
            "version": __version__, "platforms": self.platform_status(), "settings": settings_public(s), "sync": sync,
            "counts": {"programs": len(programs), "confirmed": sum(1 for p in programs if p.get("confirmed_at")),
                       "scheduled": sum(1 for p in programs if (p.get("auto_minutes") or 0) > 0), "loaded": sum(1 for p in programs if p.get("loaded"))},
            "findings": fc, "recent_runs": self.bstore.recent_runs(8), "checks": bounty_hunter.check_catalog(),
            "limits": DEFAULT_LIMITS, "hard_limits": HARD_LIMITS, "schedules": SCHEDULE_OPTIONS,
            "rules_overlay": bounty_hunter.rules_overlay(), "draft_note": DRAFT_NOTE,
            "tasks_running": sorted(f"{p}/{h}" for p, h in self._running),
        }

    def programs(self, platform: str | None = None, q: str | None = None, limit: int = 400) -> dict:
        items = self.bstore.list_programs(platform=platform or None, q=q or None, limit=limit)
        return {"items": items, "total": len(items)}

    def get_program(self, platform: str, handle: str) -> dict:
        row = self.bstore.get_program(str(platform or "").lower(), bounty._slug(handle))
        if not row:
            raise BountyError("Program not found. Sync or import it first.", 404)
        return self._public_program(row)

    # ---------------- sync ----------------
    def sync_programs(self, platform: str, force: bool = False) -> dict:
        platform = str(platform or "").lower()
        if platform not in ("hackerone", "bugcrowd"):
            raise BountyError("Sync works for hackerone and bugcrowd. Use Import for a custom program.", 400)
        s = self._settings()
        if platform == "hackerone":
            user, token = env_or_setting(s, "hackerone_user"), env_or_setting(s, "hackerone_token")
            if user and token:
                stubs, source, label = bounty.h1_api_list(user, token), "hackerone-api", "HackerOne API"
            else:
                stubs, source, label = bounty.h1_public_stubs(self.data_dir, force=force), "hackerone-public", "public HackerOne list"
        else:
            token = env_or_setting(s, "bugcrowd_token")
            region = (env_or_setting(s, "bugcrowd_region") or "us").lower()
            if token:
                stubs, source, label = bounty.bc_api_list(token, region), "bugcrowd-api", "Bugcrowd Hacker API"
            else:
                stubs, source, label = bounty.bc_public_stubs(self.data_dir, force=force), "bugcrowd-public", "public Bugcrowd list"
        saved = 0
        for stub in stubs:
            if not stub.get("handle"):
                continue
            existing = self.bstore.get_program(platform, stub["handle"])
            payload = {k: v for k, v in stub.items() if k != "id"}
            if platform == "bugcrowd" and source == "bugcrowd-api" and stub.get("id"):
                if existing and existing.get("loaded"):
                    self.bstore.save_program(payload, stub=True)
                else:
                    self.bstore.save_program({**payload, "engagement_id": stub["id"], "fetched_at": None}, stub=False)
            else:
                self.bstore.save_program(payload, stub=True)
            saved += 1
        info = {"at": now_iso(), "count": saved, "source": source, "label": label}
        self.store.kv_set("bounty_sync_" + platform, info)
        self._log("bounty_sync", f"Synced {saved} {bounty.PLATFORM_LABEL[platform]} programs from the {label}")
        return {"platform": platform, "source": source, "count": saved, "synced_at": info["at"],
                "message": f"{saved} {bounty.PLATFORM_LABEL[platform]} programs loaded from the {label}."}

    # ---------------- load + import ----------------
    def load_program(self, platform: str, handle: str) -> dict:
        platform, handle = str(platform or "").lower(), bounty._slug(handle)
        if platform not in PLATFORMS:
            raise BountyError("Unknown platform.", 400)
        if platform == "custom":
            raise BountyError("Custom programs keep the scope you imported. Use Import to change it.", 400)
        s = self._settings()
        existing = self.bstore.get_program(platform, handle)
        if platform == "hackerone":
            user, token = env_or_setting(s, "hackerone_user"), env_or_setting(s, "hackerone_token")
            prog = bounty.h1_api_program(user, token, handle) if (user and token) else bounty.h1_public_program(self.data_dir, handle)
        else:
            token = env_or_setting(s, "bugcrowd_token")
            region = (env_or_setting(s, "bugcrowd_region") or "us").lower()
            ident = (existing.get("program") or {}).get("engagement_id") if existing else None
            prog = bounty.bc_api_program(token, region, handle, ident=ident) if token else bounty.bc_public_program(self.data_dir, handle)
        row = self.bstore.save_program(prog, stub=False)
        self._log("bounty_program", f"Loaded scope for {prog.get('name')} ({bounty.PLATFORM_LABEL[platform]})",
                  {"in_scope": len(prog.get("in_scope") or []), "out_of_scope": len(prog.get("out_of_scope") or [])})
        return self._public_program(row)

    def import_program(self, payload: dict) -> dict:
        prog = bounty.normalize_import(payload)
        row = self.bstore.save_program(prog, stub=False)
        self._log("bounty_program", f"Imported scope for {prog.get('name')} ({prog.get('handle')})", {"in_scope": len(prog.get("in_scope") or [])})
        return self._public_program(row)

    def confirm_program(self, platform: str, handle: str, confirm: bool = True) -> dict:
        if not confirm:
            raise BountyError("Set confirm to true to confirm you are allowed to test this program.", 400)
        row = self.bstore.get_program(str(platform or "").lower(), bounty._slug(handle))
        if not row:
            raise BountyError("Program not found. Load its scope first.", 404)
        if not row.get("loaded"):
            raise BountyError("Load the scope first, then confirm.", 400)
        already = bool(row.get("confirmed_at"))
        row = self.bstore.set_confirm(row["platform"], row["handle"], by="user")
        if not already:
            self._log("bounty_confirm", f"Confirmed permission to test {row['name']} ({row['platform']}/{row['handle']})")
        return self._public_program(row)

    def set_schedule(self, platform: str, handle: str, minutes) -> dict:
        try:
            minutes = int(minutes)
        except (TypeError, ValueError):
            raise BountyError("minutes must be a number (0 = off).", 400) from None
        if minutes not in SCHEDULE_MINUTES:
            raise BountyError("Schedule must be one of: " + ", ".join(str(x) for x in sorted(SCHEDULE_MINUTES)) + " minutes.", 400)
        row = self.bstore.set_schedule(str(platform or "").lower(), bounty._slug(handle), minutes)
        if not row:
            raise BountyError("Program not found.", 404)
        self._log("bounty_schedule", f"Schedule for {row['name']} set to " + ("off" if minutes == 0 else f"every {minutes} minutes"))
        return self._public_program(row)

    # ---------------- scope guard ----------------
    def scope_check(self, platform: str, handle: str, target: str) -> dict:
        row = self.bstore.get_program(str(platform or "").lower(), bounty._slug(handle))
        if not row or not row.get("loaded"):
            raise BountyError("Program not found or scope not loaded.", 404)
        merged = self._merge(row)
        res = scope_check(merged, target)
        res["program"] = merged.get("name") or merged.get("handle")
        res["platform"] = merged.get("platform")
        res["handle"] = merged.get("handle")
        return res

    # ---------------- scan ----------------
    def _kev_cves(self) -> set:
        now = time.time()
        if now - self._kev_cache[0] > 600:
            try:
                items, _label = vulnmatch.load_kev(self.store, self.intel, allow_network=False)
                self._kev_cache = (now, {str(i.get("cve") or "").upper() for i in items if i.get("cve")})
            except Exception:  # noqa: BLE001
                self._kev_cache = (now, set())
        return self._kev_cache[1]

    def scan(self, platform: str, handle: str, targets=None, checks=None, opts: dict | None = None, mode: str = "manual") -> dict:
        platform, handle = str(platform or "").lower(), bounty._slug(handle)
        row = self.bstore.get_program(platform, handle)
        if not row:
            raise BountyError("Program not found. Load its scope first.", 404)
        merged = self._merge(row)
        if not row.get("loaded"):
            raise BountyError("No scope loaded yet. Load the program scope first.", 400)
        blockers = scan_blockers(merged)
        if blockers:
            err = BountyError(blockers[0]["message"], 409)
            err.blockers = blockers  # type: ignore[attr-defined]
            raise err
        o = bounty_hunter.normalize_opts(opts)
        o["kev_cves"] = self._kev_cves()
        if checks is not None:
            if not isinstance(checks, list) or not checks:
                raise BountyError("checks must be a non-empty list of check ids.", 400)
            checks = [c for c in checks if c in bounty_hunter.CHECKS]
            if not checks:
                raise BountyError("No known check ids in the request. Valid ids: " + ", ".join(bounty_hunter.CHECK_IDS), 400)
        if targets is not None and not isinstance(targets, list):
            raise BountyError("targets must be a list of URLs.", 400)
        if targets:
            g = {"targets": [], "notes": [], "refused": []}
            for t in targets[: HARD_LIMITS["max_targets"] * 2]:
                chk = scope_check(merged, t)
                if not chk["allowed"]:
                    g["refused"].append({"target": str(t)[:300], "reason": chk["reason"]})
                    continue
                if chk["target"] not in g["targets"]:
                    g["targets"].append(chk["target"])
            g["targets"] = g["targets"][: o["max_targets"]]
        else:
            g = gather_targets(merged, limit=o["max_targets"])
        if not g["targets"]:
            if g["refused"]:
                reasons = "; ".join(dict.fromkeys(r["reason"] for r in g["refused"]))
                raise BountyError("Refused by the scope guard: " + reasons, 403)
            reason = g["notes"][0] if g["notes"] else "No web targets found in scope."
            raise BountyError("No target to check. " + reason, 400)
        t0 = time.time()
        try:
            res = asyncio.run(bounty_hunter.run_hunter(merged, g["targets"], o, checks))
        except Exception as exc:  # noqa: BLE001
            self.bstore.add_run({"platform": platform, "handle": handle, "mode": mode, "targets": len(g["targets"]), "status": "error",
                                 "note": truncate(str(exc), 300), "elapsed": round(time.time() - t0, 2), "summary": "Scan failed"})
            raise BountyError("Scan failed: " + truncate(str(exc), 160), 500) from None
        saved, new_count, seen = [], 0, set()
        for f in res["findings"]:
            fid, is_new = self.bstore.upsert_finding(f)
            if is_new:
                new_count += 1
            if fid in seen:
                continue
            seen.add(fid)
            saved.append({"id": fid, "title": f["title"], "severity": f["severity"], "check_id": f["check_id"], "target": f["target"],
                          "status": "open" if is_new else (self.bstore.get_finding(fid) or {}).get("status", "open"),
                          "confidence": f.get("confidence", "high"), "is_new": is_new})
        refused = g["refused"] + res["refused"]
        note = res["errors"][0]["error"] if res["errors"] and not res["findings"] else ""
        summary = (f"{len(saved)} finding(s) from {len(res['checks'])} checks on {len(res['targets'])} target(s), "
                   f"{res['requests']} request(s) in {res['elapsed']}s" + (" (request budget reached)" if res["budget_exhausted"] else ""))
        run_id = self.bstore.add_run({"platform": platform, "handle": handle, "mode": mode, "targets": len(res["targets"]), "requests": res["requests"],
                                      "findings": len(saved), "new_findings": new_count, "status": "done", "note": note, "elapsed": res["elapsed"],
                                      "summary": summary})
        if mode == "manual" or saved:
            self.bstore.touch_scan(platform, handle)
        self._log("bounty_scan", f"Bug bounty scan {merged.get('name')} ({mode}): {summary}", {"findings": len(saved), "requests": res["requests"]})
        msg = (f"{len(saved)} finding(s) ({new_count} new) from {len(res['targets'])} target(s) and {res['requests']} request(s)."
               if saved else f"No findings from {len(res['checks'])} checks on {len(res['targets'])} target(s) ({res['requests']} request(s)).")
        if res["budget_exhausted"]:
            msg += " Request budget reached; some checks did not finish."
        if refused:
            msg += f" {len(refused)} target(s) refused by the scope guard."
        return {"platform": platform, "handle": handle, "mode": mode, "run_id": run_id, "targets": res["targets"], "checks": res["checks"],
                "requests": res["requests"], "external_requests": res["external_requests"], "elapsed": res["elapsed"], "rps": res["rps"],
                "budget_exhausted": res["budget_exhausted"], "refused": refused, "notes": g["notes"], "errors": res["errors"],
                "findings": saved, "total_findings": len(saved), "new_findings": new_count, "summary": summary, "message": msg,
                "finished_at": res["finished_at"]}

    # ---------------- deep hunt (planner + flaw-class hunts + chains) ----------------
    def _hunt_gate(self, platform, handle):
        """Same gates as scan(): program exists, scope loaded, confirmation given, automated scanning not banned."""
        platform, handle = str(platform or "").lower(), bounty._slug(handle)
        row = self.bstore.get_program(platform, handle)
        if not row:
            raise BountyError("Program not found. Load its scope first.", 404)
        merged = self._merge(row)
        if not row.get("loaded"):
            raise BountyError("No scope loaded yet. Load the program scope first.", 400)
        blockers = scan_blockers(merged)
        if blockers:
            err = BountyError(blockers[0]["message"], 409)
            err.blockers = blockers  # type: ignore[attr-defined]
            raise err
        return platform, handle, merged

    def _deep_targets(self, merged: dict, targets, limit: int = 3):
        if targets is not None and not isinstance(targets, list):
            raise BountyError("targets must be a list of URLs.", 400)
        extra = [str(t) for t in (targets or []) if isinstance(t, str) and t.strip()]
        g = gather_targets(merged, extra=extra, limit=min(3, max(1, int(limit or 3))))
        clean, notes, refused = [], list(g.get("notes") or []), list(g.get("refused") or [])
        for t in g.get("targets") or []:
            chk = scope_check(merged, t)
            if chk["allowed"]:
                if chk["target"] not in clean:
                    clean.append(chk["target"])
            else:
                refused.append({"target": str(t)[:300], "reason": chk["reason"]})
        if not clean:
            raise BountyError("No in-scope targets to hunt. The scope guard refused every target.", 403)
        return clean, notes, refused

    def plan(self, platform, handle, targets=None, opts: dict | None = None) -> dict:
        """Build the target model and the coverage map (planner only, read-only). Passes the same gates as scan()."""
        platform, handle, merged = self._hunt_gate(platform, handle)
        clean, notes, refused = self._deep_targets(merged, targets, limit=(opts or {}).get("max_targets") or 3)
        o = bounty_hunter.normalize_opts(opts)
        o["rps"] = bounty_hunter._effective_rps(merged, o)
        o["max_requests"] = max(12, min(80, int((opts or {}).get("max_requests") or 60)))

        async def _go():
            fx = bounty_hunter.Fetcher(o, allowed=lambda u: scope_check(merged, u)["allowed"])
            return await deep_hunt.build_model(merged, clean[:2], fx), fx

        try:
            model, fx = asyncio.run(_go())
        except Exception as exc:  # noqa: BLE001
            raise BountyError("Planner failed: " + truncate(str(exc), 160), 500) from None
        plan = deep_hunt.plan_hunts(model, clean, None)
        self._log("bounty_plan", f"Target model built for {merged.get('name')}: {len(model.get('endpoints') or [])} endpoints, {plan['total']} planned areas ({fx.requests} request(s)).")
        return {"platform": platform, "handle": handle, "model": deep_hunt.model_summary(model),
                "plan": {"tasks": [{"class": t["class"], "endpoint": t["endpoint"], "kind": t["kind"], "hypothesis": t.get("hypothesis") or ""} for t in plan["tasks"]],
                         "by_class": plan["by_class"], "total": plan["total"]},
                "requests": fx.requests, "notes": notes, "refused": refused, "classes": deep_hunt.CLASSES,
                "message": f"Target model built: {len(model.get('endpoints') or [])} endpoints, {plan['total']} planned areas across {len(plan['by_class'])} flaw classes.",
                "finished_at": now_iso()}

    def deep_scan(self, platform, handle, targets=None, classes=None, opts: dict | None = None, mode: str = "manual") -> dict:
        """Deep hunt: target model, one hunt per flaw class, chains, verification, impact ranking. Same gates as scan()."""
        platform, handle, merged = self._hunt_gate(platform, handle)
        clean_t, notes, refused_t = self._deep_targets(merged, targets, limit=(opts or {}).get("max_targets") or 3)
        sel = None
        if classes is not None:
            if not isinstance(classes, list) or not classes:
                raise BountyError("classes must be a non-empty list of flaw classes.", 400)
            wanted = [deep_hunt.norm_class(c) for c in classes]
            sel = [c for c in deep_hunt.CLASS_IDS if c in wanted]
            if not sel:
                raise BountyError("No known flaw classes. Valid ids: " + ", ".join(deep_hunt.CLASS_IDS), 400)
        o = bounty_hunter.normalize_opts(opts)
        o["rps"] = bounty_hunter._effective_rps(merged, o)
        o["max_requests"] = max(30, min(400, int((opts or {}).get("max_requests") or 180)))
        t0 = time.time()
        try:
            res = asyncio.run(deep_hunt.run_deep(merged, clean_t, o, sel))
        except Exception as exc:  # noqa: BLE001
            self.bstore.add_run({"platform": platform, "handle": handle, "mode": "deep-" + mode, "targets": len(clean_t), "status": "error",
                                 "note": truncate(str(exc), 300), "elapsed": round(time.time() - t0, 2), "summary": "Deep hunt failed"})
            raise BountyError("Deep hunt failed: " + truncate(str(exc), 160), 500) from None
        saved, new_count, seen = [], 0, set()
        for f in res["findings"]:
            fid, is_new = self.bstore.upsert_finding(f)
            if is_new:
                new_count += 1
            if fid in seen:
                continue
            seen.add(fid)
            row = self.bstore.get_finding(fid) or {}
            meta = f.get("meta") or {}
            saved.append({"id": fid, "title": f["title"], "severity": f["severity"], "check_id": f["check_id"], "flaw_class": meta.get("flaw_class"), "class_label": meta.get("class_label"),
                          "target": f["target"], "status": row.get("status") or "open", "confidence": f.get("confidence", "high"), "is_new": is_new,
                          "impact_score": meta.get("score"), "why": meta.get("why"), "chain_steps": len(meta.get("chain") or []), "chain": meta.get("chain") or [],
                          "tester_holds": meta.get("tester_holds"), "expected": meta.get("expected"), "actual": meta.get("actual"), "impact": meta.get("impact"),
                          "verified": True, "hunt": meta.get("hunt")})
        reqs = int(res.get("requests") or 0) + int(res.get("verify_requests") or 0)
        cov = res.get("coverage") or {}
        chains_n = sum(1 for x in saved if x["flaw_class"] == "chain")
        summary = (f"Deep hunt: {len(saved)} reproducible finding(s) ({chains_n} chain(s)) from {cov.get('covered', 0)}/{cov.get('total', 0)} planned areas, "
                   f"{reqs} request(s) in {res.get('elapsed', 0)}s" + (" (request budget reached)" if res.get("budget_exhausted") else ""))
        run_id = self.bstore.add_run({"platform": platform, "handle": handle, "mode": "deep-" + str(mode), "targets": len(res.get("targets") or []), "requests": reqs,
                                      "findings": len(saved), "new_findings": new_count, "status": "done", "note": "", "elapsed": res.get("elapsed", 0), "summary": summary})
        if saved or mode == "manual":
            self.bstore.touch_scan(platform, handle)
        self._log("bounty_deep", f"Deep hunt {merged.get('name')} ({mode}): {summary}", {"findings": len(saved), "chains": chains_n, "requests": reqs})
        plan_info = res.get("plan") or {}
        cov_public = {"total": cov.get("total", 0), "covered": cov.get("covered", 0), "complete": bool(cov.get("complete")),
                      "tried": [{"class": t.get("class"), "endpoint": t.get("endpoint"), "kind": t.get("kind"), "outcome": t.get("outcome"), "note": t.get("note")} for t in (cov.get("tried") or [])]}
        refused = refused_t + list(res.get("refused") or [])
        message = res.get("message") or summary
        if refused:
            message += f" {len(refused)} target(s) refused by the scope guard."
        return {"platform": platform, "handle": handle, "mode": "deep", "run_id": run_id, "targets": res.get("targets") or [],
                "plan": {"by_class": plan_info.get("by_class") or {}, "total": plan_info.get("total", 0), "selected": plan_info.get("selected") or []},
                "coverage": cov_public, "model": deep_hunt.model_summary(res.get("model") or {}), "findings": saved, "total_findings": len(saved), "new_findings": new_count,
                "rejected": res.get("rejected") or [], "requests": reqs, "hunt_requests": res.get("requests", 0), "verify_requests": res.get("verify_requests", 0),
                "elapsed": res.get("elapsed", 0), "rps": res.get("rps"), "budget_exhausted": bool(res.get("budget_exhausted")), "refused": refused, "notes": notes,
                "errors": res.get("errors") or [], "classes": deep_hunt.CLASSES, "summary": summary, "message": message,
                "finished_at": res.get("finished_at") or now_iso(), "draft_note": DRAFT_NOTE}

    # ---------------- findings ----------------
    def findings(self, status: str | None = None, platform: str | None = None, handle: str | None = None, severity: str | None = None) -> dict:
        items = self.bstore.list_findings(status=status or None, platform=platform or None, handle=handle or None, severity=severity or None)
        progs = {(p["platform"], p["handle"]): p["name"] for p in self.bstore.list_programs(limit=2000)}
        for it in items:
            it["program_name"] = progs.get((it["platform"], it["handle"]), it["handle"])
        return {"items": items, "total": len(items), "counts": self.bstore.finding_counts()}

    def finding(self, finding_id: int) -> dict:
        f = self.bstore.get_finding(int(finding_id))
        if not f:
            raise BountyError("Finding not found.", 404)
        row = self.bstore.get_program(f["platform"], f["handle"])
        merged = self._merge(row) if row else {"platform": f["platform"], "handle": f["handle"], "name": f["handle"], "in_scope": []}
        f["program_name"] = merged.get("name") or f["handle"]
        f["draft_hackerone"] = bounty.build_draft(f, merged, "hackerone")
        f["draft_bugcrowd"] = bounty.build_draft(f, merged, "bugcrowd")
        f["draft_note"] = DRAFT_NOTE
        if str(f.get("check_id") or "").startswith("deep:"):
            f["check_label"] = deep_hunt.class_label(f["check_id"].split(":", 1)[1]) + " (deep hunt)"
        else:
            f["check_label"] = bounty_hunter.CHECK_LABEL.get(f["check_id"], f["check_id"])
        return f

    def verify_finding(self, finding_id: int) -> dict:
        f = self.bstore.get_finding(int(finding_id))
        if not f:
            raise BountyError("Finding not found.", 404)
        row = self.bstore.get_program(f["platform"], f["handle"])
        if not row or not row.get("loaded"):
            raise BountyError("Program scope not loaded. Load the program again before you verify.", 400)
        merged = self._merge(row)
        if merged.get("automated_allowed") is False:
            raise BountyError(merged.get("automated_note") or "This program forbids automated scanning.", 409)
        chk = scope_check(merged, f["target"])
        if not chk["allowed"]:
            raise BountyError(chk["reason"], 403)
        opts = {"kev_cves": self._kev_cves(), "timeout": 10, "max_requests": 80}
        if str(f.get("check_id") or "").startswith("deep:"):
            # Deep findings: re-run the saved reproduction chain with fresh requests.
            try:
                res = deep_hunt.reproduce(merged, f, opts)
            except Exception as exc:  # noqa: BLE001
                raise BountyError("Verify failed: " + truncate(str(exc), 160), 500) from None
            ok = bool(res.get("ok"))
            when = now_iso()
            note = (f"Deep chain reproduced on {when} (fresh requests, {res.get('requests', 0)} request(s))." if ok
                    else f"Not reproduced on {when}: {res.get('note') or 'the chain no longer reproduces'}")
            self.bstore.upsert_finding({**f, "status": "verified" if ok else f.get("status", "open"), "verified_at": when if ok else f.get("verified_at"),
                                        "verify_note": note, "draft_hackerone": "", "draft_bugcrowd": ""})
            self._log("bounty_verify", f"Verified deep finding #{f['id']} ({f['title']}): {'reproduced' if ok else 'not reproduced'}", {"ok": ok})
            return {"finding": self.finding(f["id"]), "ok": ok, "requests": res.get("requests", 0), "note": note, "checked_at": when}
        try:
            res = asyncio.run(bounty_hunter.run_single_check(merged, chk["target"], f["check_id"], opts))
        except Exception as exc:  # noqa: BLE001
            raise BountyError("Verify failed: " + truncate(str(exc), 160), 500) from None
        matched = next((x for x in res["findings"] if x["fingerprint"] == f["fingerprint"]), None)
        if matched is None and res["findings"] and len(res["findings"]) == 1 and res["findings"][0]["check_id"] == f["check_id"]:
            matched = res["findings"][0]
        ok = matched is not None
        when = now_iso()
        if ok:
            note = f"Still reproducible on {when} (1 {bounty_hunter.CHECK_LABEL.get(f['check_id'], f['check_id']).lower()} check, {res['requests']} request(s))."
            evidence = (matched or {}).get("evidence") or f.get("evidence")
        else:
            note = f"Not reproduced on {when} (checked once, {res['requests']} request(s)). It may be fixed, intermittent, or need the original steps."
            evidence = None
        self.bstore.upsert_finding({**f, "status": "verified" if ok else f.get("status", "open"), "verified_at": when if ok else f.get("verified_at"),
                                    "verify_note": note, "evidence": evidence or f.get("evidence"), "draft_hackerone": "", "draft_bugcrowd": ""})
        self._log("bounty_verify", f"Verified finding #{f['id']} ({f['title']}): {'reproduced' if ok else 'not reproduced'}", {"ok": ok})
        return {"finding": self.finding(f["id"]), "ok": ok, "requests": res["requests"], "note": note, "checked_at": when}

    def set_finding_status(self, finding_id: int, status: str) -> dict:
        if status not in FINDING_STATUSES:
            raise BountyError("status must be one of: " + ", ".join(FINDING_STATUSES), 400)
        f = self.bstore.set_finding_status(int(finding_id), status)
        if not f:
            raise BountyError("Finding not found.", 404)
        if status == "reported":
            self._log("bounty_reported", f"Marked finding #{f['id']} ({f['title']}) as reported by the user (outside Sable)", {"id": f["id"]})
        return self.finding(f["id"])

    # ---------------- crowdstream + schedule ----------------
    def crowdstream(self, force: bool = False) -> dict:
        cached = self.store.kv_get("bounty_crowdstream")
        if isinstance(cached, dict) and cached.get("items") and not force:
            from .util import age_seconds
            if (age_seconds(cached.get("fetched_at")) or 1e15) < 3600:
                return cached
        data = bounty.bc_crowdstream(15)
        self.store.kv_set("bounty_crowdstream", data)
        return data

    def tick(self) -> None:
        """Called from the background loop. Starts due scheduled scans in worker threads (no overlap)."""
        now = time.time()
        if now - self._last_tick < 30:
            return
        self._last_tick = now
        try:
            due = self.bstore.due_programs()
        except Exception:  # noqa: BLE001
            return
        for p in due:
            key = (p["platform"], p["handle"])
            if key in self._running or not p.get("loaded"):
                continue
            merged = self._merge(p)
            if scan_blockers(merged):
                continue
            self._running.add(key)
            threading.Thread(target=self._auto_scan, args=(p["platform"], p["handle"]), daemon=True, name="sable-bounty-auto").start()

    def _auto_scan(self, platform: str, handle: str) -> None:
        try:
            self.scan(platform, handle, mode="auto")
        except Exception:  # noqa: BLE001
            traceback.print_exc()
        finally:
            self._running.discard((platform, handle))

    def kick(self) -> None:
        """Allow the next tick to run soon (used after schedule changes)."""
        self._last_tick = 0.0


# =====================================================================
# Self-test (local HTTP server on 127.0.0.1 only; no internet)
# =====================================================================
def selftest() -> dict:
    import shutil
    import tempfile
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from urllib.parse import parse_qs, urlsplit

    from .store import Store

    checks = []

    def chk(name, cond, detail=""):
        checks.append({"name": name, "ok": bool(cond), "detail": "" if cond else truncate(detail, 200)})
        return bool(cond)

    class Handler(BaseHTTPRequestHandler):
        server_version = "Apache/2.4.49"
        sys_version = "(Unix)"

        def log_message(self, *a):
            return

        def _send(self, code, body, ctype="text/html; charset=utf-8", extra=None):
            data = body.encode("utf-8") if isinstance(body, str) else body
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            try:
                self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def do_GET(self):
            u = urlsplit(self.path)
            path, q = u.path, parse_qs(u.query, keep_blank_values=True)
            extra = {}
            origin = self.headers.get("Origin")
            if origin:
                extra["Access-Control-Allow-Origin"] = origin
                extra["Access-Control-Allow-Credentials"] = "true"
            if path == "/":
                nxt = (q.get("next") or [""])[0]
                if nxt.startswith("https://sable-probe.example") or nxt.startswith("//sable-probe.example"):
                    self._send(302, "redirecting", "text/plain", {**extra, "Location": nxt})
                    return
                qv = (q.get("q") or [""])[0]
                if qv.endswith("'"):
                    body = ("<html><body><h1>Database error</h1><p>You have an error in your SQL syntax; check the manual that "
                            "corresponds to your MySQL server version for the right syntax to use near '' at line 1</p></body></html>")
                elif qv:
                    body = f'<html><head><title>Test</title><script src="/app.js"></script></head><body><h1>Search</h1><div id="out">{qv}</div></body></html>'
                else:
                    body = '<html><head><title>Test</title><script src="/app.js"></script></head><body><h1>Welcome</h1></body></html>'
                self._send(200, body, extra={**extra, "Set-Cookie": "sessionid=abc123def456; Path=/"})
                return
            if path == "/app.js":
                self._send(200, 'var cfg = { apiKey: "AKIAIOSFODNN7EXAMPLE" }; // demo bundle\n', "application/javascript", extra)
                return
            if path == "/.env":
                self._send(200, "APP_ENV=production\nDB_PASSWORD=supersecret123\nAWS_SECRET_ACCESS_KEY=abcdefghijklmnop\n", "text/plain", extra)
                return
            if path == "/uploads/":
                self._send(200, '<html><head><title>Index of /uploads</title></head><body><h1>Index of /uploads</h1>'
                                '<a href="../">Parent Directory</a><a href="dump.sql">dump.sql</a></body></html>', extra=extra)
                return
            if path == "/server-status":
                self._send(200, "<html><head><title>Apache Status</title></head><body><h1>Apache Server Status for 127.0.0.1</h1>"
                                "<dl><dt>Server Version: Apache/2.4.49 (Unix)</dt></dl></body></html>", extra=extra)
                return
            self._send(404, "<html><head><title>Not Found</title></head><body><h1>Not Found</h1></body></html>", extra=extra)

    tmp = tempfile.mkdtemp(prefix="sable_bounty_selftest_")
    httpd = None
    try:
        srv_store = Store(tmp)
        svc = BountyService(tmp, srv_store, srv_store.get_settings)
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        httpd.daemon_threads = True
        port = httpd.server_address[1]
        threading.Thread(target=httpd.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
        base = f"http://127.0.0.1:{port}/"

        # ---- scope guard (pure) ----
        scope_prog = bounty.normalize_import({
            "platform": "custom", "handle": "scope-demo", "name": "Scope Demo",
            "in_scope": [{"asset_type": "WILDCARD", "asset": "*.example.com"}, {"asset_type": "URL", "asset": "https://portal.example.org/app"},
                         {"asset_type": "CIDR", "asset": "203.0.113.0/24"}, {"asset_type": "DOMAIN", "asset": "example.net"}],
            "out_of_scope": [{"asset_type": "WILDCARD", "asset": "*.staging.example.com"}, {"asset_type": "URL", "asset": "https://portal.example.org/app/admin"}],
            "policy": "Out of scope:\n- blog.example.com\n- https://portal.example.org/app/legacy\n\nPlease keep automated scanning to 2 requests per second. Do not test third parties.",
        })
        chk("scope: wildcard subdomain allowed", scope_check(scope_prog, "https://api.example.com/v1")["allowed"])
        chk("scope: wildcard apex refused", not scope_check(scope_prog, "https://example.com/")["allowed"])
        chk("scope: excluded subdomain refused", not scope_check(scope_prog, "https://a.staging.example.com/")["allowed"]
            and "excluded" in scope_check(scope_prog, "https://a.staging.example.com/")["reason"].lower())
        chk("scope: in-scope URL path allowed", scope_check(scope_prog, "https://portal.example.org/app/home")["allowed"])
        chk("scope: other path on URL asset refused", not scope_check(scope_prog, "https://portal.example.org/other")["allowed"])
        chk("scope: excluded URL path refused", not scope_check(scope_prog, "https://portal.example.org/app/admin/users")["allowed"])
        chk("scope: CIDR IP allowed", scope_check(scope_prog, "http://203.0.113.5/")["allowed"])
        chk("scope: IP outside CIDR refused", not scope_check(scope_prog, "http://203.0.114.5/")["allowed"])
        chk("scope: out-of-scope host from policy text refused", not scope_check(scope_prog, "https://blog.example.com/")["allowed"])
        chk("scope: out-of-scope URL from policy text refused", not scope_check(scope_prog, "https://portal.example.org/app/legacy/x")["allowed"])
        chk("scope: plain domain allowed", scope_check(scope_prog, "https://example.net/login")["allowed"])
        ev = scope_check(scope_prog, "https://evil.example.org/")
        chk("scope: unrelated host refused with reason", not ev["allowed"] and "Not in scope" in ev["reason"] and ev["kind"] == "not_listed", ev)
        chk("scope: rate limit parsed from policy", scope_prog.get("policy_max_rps") == 2.0, scope_prog.get("policy_max_rps"))
        chk("scope: exclusions parsed from policy text", any("blog.example.com" in (x.get("asset") or "") for x in scope_prog.get("out_of_scope", [])))
        chk("scope: automated allowed when rules allow it", scope_prog.get("automated_allowed") is True, scope_prog.get("automated_note"))
        chk("rewards parsed", bounty.parse_rewards("Bounties range from $100 to $5,000 per report.") == {"min": 100, "max": 5000, "currency": "USD"})
        ban = bounty.detect_automation_rules("Automated scanning is not allowed on this program. Do not use automated tools.")
        chk("automated ban detected", ban["allowed"] is False and "forbid" in ban["note"], ban)
        chk("automated ban not triggered by 'automated scanning is allowed'", bounty.detect_automation_rules("Automated scanning is allowed at 2 requests per second.")["allowed"] is True)

        # ---- platform normalisers (no network) ----
        h1p = bounty.h1_normalize_program("acme", {"handle": "acme", "name": "Acme", "offers_bounties": True, "policy": "Rewards $500 - $2,500. Automated scanning is not allowed."}, [
            {"attributes": {"asset_type": "URL", "asset_identifier": "https://acme.example", "eligible_for_submission": True, "eligible_for_bounty": True, "max_severity": "critical", "instruction": ""}},
            {"attributes": {"asset_type": "WILDCARD", "asset_identifier": "acme-test.example", "eligible_for_submission": False, "instruction": ""}},
        ], [{"attributes": {"category": "Self-XSS"}}])
        chk("hackerone normaliser: in/out scope, rewards, ban", len(h1p["in_scope"]) == 1 and len(h1p["out_of_scope"]) == 1 and h1p["in_scope"][0]["max_severity"] == "critical"
            and h1p["in_scope"][1 if False else 0]["asset"] == "https://acme.example" and (h1p.get("reward_range") or {}).get("max") == 2500 and h1p["automated_allowed"] is False, h1p.get("reward_range"))
        bcp = bounty.bc_normalize_program("acme", "Acme BC", "https://bugcrowd.com/engagements/acme", [
            {"type": "website", "target": "https://acme.example", "uri": "https://acme.example", "name": "Main"}], [{"type": "website", "target": "*.acme.example", "uri": "*.acme.example"}], max_payout=3000)
        chk("bugcrowd normaliser: scope + reward max", len(bcp["in_scope"]) == 1 and len(bcp["out_of_scope"]) == 1 and (bcp.get("reward_range") or {}).get("max") == 3000)
        chk("import validation rejects empty scope", _raises(lambda: bounty.normalize_import({"handle": "x", "in_scope": []})))

        # ---- drafts ----
        demo_finding = {"title": "Exposed .env configuration file", "severity": "high", "category": "Exposed sensitive file (CWE-538)", "target": "https://acme.example/.env",
                        "host": "acme.example", "evidence": "GET /.env -> HTTP 200", "detail": "The .env file is public.", "advice": "Remove it.",
                        "confidence": "high", "meta": {"steps": ["Send GET https://acme.example/.env", "Read the file."]}, "first_seen": "2026-12-25T00:00:00Z"}
        d1 = bounty.build_draft(demo_finding, h1p, "hackerone")
        d2 = bounty.build_draft(demo_finding, bcp, "bugcrowd")
        chk("hackerone draft has title, steps, evidence, impact", all(x in d1 for x in ("# Exposed .env configuration file", "## Steps To Reproduce", "## Supporting Material / References", "## Impact", "Draft only")))
        chk("bugcrowd draft has priority, steps, impact", all(x in d2 for x in ("Priority:** P2", "### Steps to Reproduce", "### Evidence", "### Impact", "Draft only")))

        # ---- pure analysers ----
        chk("tls analyser flags weak protocol and expiry", len(bounty_hunter.evaluate_tls("tls.example", {"ok": True, "version": "TLSv1.1", "days_left": 3, "verified": True})) == 2)
        to = bounty_hunter.match_takeover("blog.acme.example", ["acme.github.io"], {"status": 404, "headers": {"content-type": ["text/html"]}, "body": b"There isn't a GitHub Pages site here.", "error": None})
        chk("takeover matcher needs provider fingerprint", bool(to) and to["severity"] == "high" and bounty_hunter.match_takeover("blog.acme.example", ["acme.github.io"], {"status": 200, "headers": {}, "body": b"Welcome to our site", "error": None}) is None)
        sec = bounty_hunter.scan_secrets('const k="AKIAIOSFODNN7EXAMPLE"; const api_key="your_api_key_here_1234567890abcdef";', "https://acme.example/app.js")
        chk("secret scanner finds AWS key and ignores placeholder", [s["kind"] for s in sec] == ["aws_access_key"], sec)
        spa = {"status": 200, "headers": {"content-type": ["text/html"]}, "body": b"<html><body>app</body></html>", "error": None}
        chk("exposed validator rejects HTML fallback", bounty_hunter.validate_exposed("/.env", spa) is None)
        kev_hit = bounty_hunter.analyze_components("https://acme.example/", {"status": 200, "headers": {"server": ["Apache/2.4.49 (Unix)"], "content-type": ["text/html"]}, "body": b"<html></html>", "error": None}, {"CVE-2021-41773"})
        chk("component CVE match flags Apache 2.4.49 + KEV", bool(kev_hit) and kev_hit[0]["severity"] == "critical" and "CVE-2021-41773" in kev_hit[0]["cves"] and kev_hit[0]["kev"] == ["CVE-2021-41773"], kev_hit)
        chk("rate cap: missing policy text forces 1 rps even if the user asks for more",
            bounty_hunter._effective_rps({"policy": "", "rules_known": True}, {"rps": 5}) == 1.0
            and bounty_hunter._effective_rps({"policy": "Keep it to 2 requests per second.", "policy_max_rps": 2.0, "rules_known": True}, {"rps": 5}) == 2.0)
        overlay = bounty_hunter.rules_overlay()
        chk("hunter reuses 43 Advanced Detection rules (web_app mapped, brute force excluded)",
            overlay["rules_total"] >= 43 and set(overlay["unmapped_web_app"]) <= set(bounty_hunter.EXCLUDED_RULES) and "web_xss" in overlay["mapped"] and "web_sqli" in overlay["mapped"], overlay)

        # ---- confirmation + automated ban gates ----
        imp = svc.import_program({"platform": "custom", "handle": "gate-demo", "name": "Gate Demo", "in_scope": [base], "rules_text": "Automated scanning is not allowed."})
        chk("imported program saved", imp["loaded"] and imp["counts"]["in_scope"] == 1 and imp["automated_allowed"] is False, imp.get("blockers"))
        svc.confirm_program("custom", "gate-demo")
        try:
            svc.scan("custom", "gate-demo", targets=[base], checks=["headers"])
            banned_blocked = False
        except BountyError as exc:
            banned_blocked = exc.status == 409 and "automated" in exc.message.lower()
        chk("automated-scanning ban blocks the hunter", banned_blocked)

        local = bounty.normalize_import({"platform": "custom", "handle": "local-lab", "name": "Local Lab", "in_scope": [{"asset_type": "URL", "asset": base}],
                                         "out_of_scope": ["https://out.example.net"], "policy": "Test your own lab. Automated scanning is welcome at 5 requests per second."})
        svc.import_program(local)
        try:
            svc.scan("custom", "local-lab", targets=[base])
            gate_ok = False
        except BountyError as exc:
            gate_ok = exc.status == 409 and "confirm" in exc.message.lower()
        chk("first scan requires one-time confirmation", gate_ok)
        confirmed = svc.confirm_program("custom", "local-lab")
        chk("confirmation stored and kept", bool(confirmed["confirmed_at"]) and svc.confirm_program("custom", "local-lab")["confirmed_at"] == confirmed["confirmed_at"])

        # ---- full hunter run against the local test server ----
        res = svc.scan("custom", "local-lab", opts={"rps": 5, "concurrency": 8, "timeout": 6, "max_requests": 220})
        got = {f["check_id"] for f in res["findings"]}
        want = {"headers", "clickjacking", "cookies", "cors", "exposed", "secrets", "redirect", "listing", "default", "components", "injection"}
        chk("hunter finds seeded bugs with every web check", want.issubset(got), sorted(want - got))
        chk("hunter stays inside the request budget", 0 < res["requests"] <= 220 and res["refused"] == [], (res["requests"], res["refused"]))
        titles = {f["title"] for f in res["findings"]}
        chk("hunter findings are specific (env, git, js secret, redirect, XSS, SQLi, CVE)",
            any(".env" in t for t in titles) and any("Leaked AWS access key" in t for t in titles) and any("Open redirect" in t for t in titles)
            and any("Reflected cross-site scripting" in t for t in titles) and any("SQL injection" in t for t in titles) and any("Apache HTTP Server 2.4.49" in t for t in titles), sorted(titles))
        by_title = {f["title"]: f for f in res["findings"]}
        env_f = next((f for f in res["findings"] if f["check_id"] == "exposed" and f["title"] == "Exposed .env configuration file"), None)
        stored_all = [svc.finding(f["id"]) for f in res["findings"]]
        chk("each finding has HackerOne and Bugcrowd drafts ready to copy",
            all(f.get("draft_hackerone") and f.get("draft_bugcrowd") and "Draft only" in f["draft_hackerone"] and "Draft only" in f["draft_bugcrowd"] for f in stored_all))
        chk("findings are stored with ids and status", bool(env_f) and env_f["id"] > 0 and env_f["severity"] in ("critical", "high"), env_f)

        # ---- out-of-scope refusal through the scan API ----
        try:
            svc.scan("custom", "local-lab", targets=["https://out.example.net/", "https://evil.example.org/"], checks=["headers"], opts={"rps": 5})
            refused_ok = False
        except BountyError as exc:
            refused_ok = exc.status == 403 and "Out of scope" in exc.message and "evil.example.org" in exc.message
        chk("out-of-scope targets are refused with the reason", refused_ok)
        try:
            svc.scan("custom", "local-lab", targets=["https://evil.example.org/"], checks=["headers"])
            only_bad_refused = False
        except BountyError as exc:
            only_bad_refused = "Not in scope" in exc.message
        chk("scan with only out-of-scope targets fails with the reason", only_bad_refused)

        # ---- re-scan dedupes ----
        res2 = svc.scan("custom", "local-lab", checks=["exposed", "headers"], opts={"rps": 5})
        chk("re-scan dedupes findings", res2["new_findings"] == 0 and res2["findings"], (res2["new_findings"], res2["total_findings"]))

        # ---- one-click verify ----
        ver = svc.verify_finding(env_f["id"])
        chk("one-click verify re-runs the check and confirms the finding", ver["ok"] is True and ver["finding"]["status"] == "verified" and bool(ver["finding"]["verified_at"]) and ver["requests"] >= 1, ver.get("note"))
        st = svc.set_finding_status(env_f["id"], "reported")
        chk("finding status updates (reported)", st["status"] == "reported")
        chk("findings list + counts", svc.findings()["total"] >= 8 and svc.findings()["counts"]["by_status"].get("reported") == 1)
        det = svc.finding(env_f["id"])
        chk("draft endpoint returns both formats", "## Steps To Reproduce" in det["draft_hackerone"] and "### Steps to Reproduce" in det["draft_bugcrowd"])

        # ---- budget ----
        budget = svc.scan("custom", "local-lab", opts={"rps": 5, "max_requests": 5}, checks=["exposed"])
        chk("request budget caps a run", budget["requests"] <= 5 and budget["budget_exhausted"] is True, (budget["requests"], budget["budget_exhausted"]))

        # ---- schedule ----
        sch = svc.set_schedule("custom", "local-lab", 60)
        chk("schedule saved", sch["auto_minutes"] == 60)
        try:
            svc.set_schedule("custom", "local-lab", 7)
            sch_bad = False
        except BountyError:
            sch_bad = True
        chk("bad schedule rejected", sch_bad)
        chk("never auto-submits reports (no submit method)", not hasattr(svc, "submit_report") and not hasattr(svc, "submit"))

        # ---- adversarial: malformed targets ----
        chk("malformed target refused", not scope_check(scope_prog, "javascript:alert(1)")["allowed"] and not scope_check(scope_prog, "http://user:pass@api.example.com/")["allowed"])

        # ---- API keys live in the OS key store, never in plain text in the database ----
        import os
        import sqlite3

        from . import keystore, openrouter
        env_keys = {k: os.environ.pop(k, None) for k in ("SABLE_OPENROUTER_KEY", "OPENROUTER_API_KEY", "SABLE_HACKERONE_TOKEN", "HACKERONE_API_TOKEN", "SABLE_BUGCROWD_TOKEN")}
        try:
            ks_store = Store(tmp)
            ks_store.save_settings({"openrouter_key": "sk-or-v1-selftest-key", "hackerone_token": "h1-selftest-token", "bugcrowd_token": "Token bc-selftest-token"})
            con = sqlite3.connect(str(Path(tmp) / "sable.db"))
            try:
                row = con.execute("SELECT value FROM kv WHERE key='settings'").fetchone()
            finally:
                con.close()
            db_text = (row[0] if row else "") or ""
            got = ks_store.get_settings()
            chk("keys: OpenRouter, HackerOne and Bugcrowd keys are kept out of the database",
                all(x not in db_text for x in ("sk-or-v1-selftest-key", "h1-selftest-token", "bc-selftest-token", "openrouter_key", "hackerone_token", "bugcrowd_token")), db_text[:160])
            chk("keys: saved keys are read back from the key store",
                got.get("openrouter_key") == "sk-or-v1-selftest-key" and got.get("hackerone_token") == "h1-selftest-token" and got.get("bugcrowd_token") == "Token bc-selftest-token", {k: got.get(k) for k in keystore.KEYS})
            if keystore.backend() == "file":
                ks_file = keystore.fallback_path(tmp)
                mode_ok = ks_file.exists() and (os.stat(ks_file).st_mode & 0o777) == 0o600
            else:
                mode_ok = True
            chk("keys: store in use is reported (OS key store or owner-only private file)",
                keystore.backend() in ("windows", "macos", "secret-service", "keyring", "file") and mode_ok, keystore.public_status())
            pub = settings_public(got)
            chk("keys: saved keys stay masked in settings_public",
                pub["hackerone_token"]["saved"] is True and pub["hackerone_token"]["masked"] not in ("", "h1-selftest-token") and pub["bugcrowd_token"]["saved"] is True and "bc-selftest-token" not in json.dumps(pub),
                {k: pub[k] for k in ("hackerone_token", "bugcrowd_token")})
            os.environ["SABLE_OPENROUTER_KEY"] = "sk-or-v1-env-key"
            os.environ["SABLE_HACKERONE_TOKEN"] = "h1-env-token"
            os.environ["SABLE_BUGCROWD_TOKEN"] = "Token bc-env-token"
            chk("keys: environment variables still win over saved keys",
                openrouter.api_key(got) == "sk-or-v1-env-key" and env_or_setting(got, "hackerone_token") == "h1-env-token" and env_or_setting(got, "bugcrowd_token") == "Token bc-env-token"
                and settings_public(got)["hackerone_token"]["from_env"] is True, [openrouter.api_key(got), env_or_setting(got, "hackerone_token")])
            for k in ("SABLE_OPENROUTER_KEY", "SABLE_HACKERONE_TOKEN", "SABLE_BUGCROWD_TOKEN"):
                os.environ.pop(k, None)
            ks_store.save_settings({"openrouter_key": ""})
            chk("keys: clearing a key removes it from the key store", ks_store.get_settings().get("openrouter_key") == "" and keystore.get_secret(tmp, "openrouter_key") == "")
            raw = dict(srv_store.kv_get("settings", {}) or {})
            raw["hackerone_token"] = "h1-legacy-plain"
            srv_store.kv_set("settings", raw)
            migrated = ks_store.get_settings()
            row_text = json.dumps(srv_store.kv_get("settings", {}) or {})
            chk("keys: plain-text keys in an old settings row move to the key store and leave the database",
                migrated.get("hackerone_token") == "h1-legacy-plain" and "h1-legacy-plain" not in row_text and "hackerone_token" not in row_text, row_text[:160])
        finally:
            for k in keystore.KEYS:
                try:
                    keystore.delete_secret(tmp, k)
                except Exception:  # noqa: BLE001
                    pass
            keystore.reset_cache()
            for k, v in env_keys.items():
                if v is not None:
                    os.environ[k] = v

        passed = sum(1 for c in checks if c["ok"])
        ok = passed == len(checks)
        return {"name": "Bug Bounty", "ok": ok, "passed": passed, "total": len(checks),
                "summary": f"{passed}/{len(checks)} checks passed (scope guard, platform parsing, drafts, 13 live checks on a local test server, verify, schedule)",
                "failed": [{"name": c["name"], "detail": c["detail"]} for c in checks if not c["ok"]]}
    except Exception as exc:  # noqa: BLE001
        traceback.print_exc()
        passed = sum(1 for c in checks if c["ok"])
        return {"name": "Bug Bounty", "ok": False, "passed": passed, "total": max(len(checks), passed + 1),
                "summary": "self-test error: " + truncate(str(exc), 160), "failed": [{"name": "exception", "detail": str(exc)[:200]}]}
    finally:
        try:
            if httpd is not None:
                httpd.shutdown()
                httpd.server_close()
        except Exception:  # noqa: BLE001
            pass
        shutil.rmtree(tmp, ignore_errors=True)


def _raises(fn) -> bool:
    try:
        fn()
        return False
    except Exception:  # noqa: BLE001
        return True
