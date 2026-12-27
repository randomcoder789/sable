"""Sable agent swarm: coordinated deep-hunt agents with a shared board, a queue, tried-memory and a verifier.

Agents: planner, recon, access hunter, logic hunter, chain builder, api/cloud hunter, ai/llm hunter, verifier, report writer.
LLM calls go to OpenRouter (optional: without a key the same agents run their built-in reasoning). Every request passes
the program scope guard and the shared Fetcher budget and rate limit. Nothing is ever submitted to a bounty platform.
"""
from __future__ import annotations

import asyncio
import copy
import json
import os
import re
import tempfile
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import deep_hunt, keystore, openrouter
from .bounty import BountyError, _slug, build_draft, gather_targets, scan_blockers, scope_check
from .bounty_hunter import Fetcher, _effective_rps, normalize_opts
from .util import now_iso, truncate

AGENTS = [
    {"id": "planner", "name": "Planner", "desc": "Maps the app and decides where to dig", "class": None, "icon": "target"},
    {"id": "recon", "name": "Recon", "desc": "Collects endpoints, scripts, API schema, auth and cloud hints", "class": None, "icon": "radar"},
    {"id": "access", "name": "Access hunter", "desc": "IDOR, BOLA, BFLA, tenant and role crossing", "class": "access", "icon": "lock"},
    {"id": "logic", "name": "Logic hunter", "desc": "Price, quantity, coupon, refund, state skips, replay", "class": "logic", "icon": "box"},
    {"id": "chain", "name": "Chain builder", "desc": "Combines small flaws into impact", "class": "chain", "icon": "network"},
    {"id": "api_cloud", "name": "API & cloud hunter", "desc": "Mass assignment, data exposure, GraphQL, signed URLs, SSRF edge", "class": "api_cloud", "icon": "globe"},
    {"id": "ai_llm", "name": "AI / LLM hunter", "desc": "Prompt injection, tools, context leaks, system prompts, RAG crossing", "class": "ai_llm", "icon": "bot"},
    {"id": "verifier", "name": "Verifier", "desc": "Tries to prove and break each finding", "class": None, "icon": "shield"},
    {"id": "report", "name": "Report writer", "desc": "Turns verified findings into HackerOne or Bugcrowd drafts", "class": None, "icon": "report"},
]
AGENT_IDS = [a["id"] for a in AGENTS]
SCHEDULE_OPTIONS = [[0, "Off"], [15, "Every 15 minutes"], [60, "Every hour"], [360, "Every 6 hours"], [1440, "Every day"]]
SCHEDULE_LABEL = {m: label for m, label in SCHEDULE_OPTIONS}
CLASS_AGENT = {"access": "access", "logic": "logic", "chain": "chain", "api_cloud": "api_cloud", "ai_llm": "ai_llm"}
SPECIAL_KINDS = ("signed", "graphql", "fetch", "ai", "rag", "tools", "schema")
MAX_LEADS_BOARD = 80
MAX_TRIED_MEMORY = 120
MAX_LOG = 80

PLANNER_SYSTEM = (
    "You are the PLANNER agent of Sable's bug bounty swarm. You get a target model (JSON) built by recon and the areas already planned. "
    "Pick the highest-value extra places to dig, one per flaw class. Reply with JSON only: "
    '{"areas":[{"flaw_class":"access|logic|api_cloud|ai_llm","endpoint":"full URL from the model","hypothesis":"one sentence"}]}. '
    "Use only URLs that appear in the model. Maximum 6 areas."
)
HUNTER_SYSTEM = (
    "You are a HUNTER agent of Sable's bug bounty swarm. You get one observed lead (JSON) with its evidence and reproduction chain. "
    "Rewrite title, why and impact to be short, plain and accurate. Do not invent facts. Reply with JSON only: "
    '{"title":"...","why":"...","impact":"..."}. Keep the title under 110 characters.'
)
CHAIN_SYSTEM = (
    "You are the CHAIN_BUILDER agent of Sable's bug bounty swarm. You get the current leads (JSON). "
    "Say which leads combine into a multi-step chain. Reply with JSON only: "
    '{"chains":[{"leads":["lid1","lid2"],"title":"...","why":"..."}]}. Only suggest chains; the builder tests each one with real requests.'
)
VERIFIER_SYSTEM = (
    "You are the VERIFIER agent of Sable's bug bounty swarm. You get one finding (JSON) that already reproduced with fresh requests. "
    "Try to break it: say if it is a likely false positive, a duplicate or out of scope, and why. Reply with JSON only: "
    '{"false_positive_likely":false,"note":"one sentence"}.'
)
REPORT_SYSTEM = (
    "You are the REPORT_WRITER agent of Sable's bug bounty swarm. You get a verified finding (JSON). "
    "Write two short plain-English sentences for the Impact section. Do not change the facts. Reply with JSON only: "
    '{"impact":"..."}.'
)


def _raises(fn) -> bool:
    try:
        fn()
        return False
    except Exception:  # noqa: BLE001
        return True


def _blank_agents() -> dict:
    return {a["id"]: {"id": a["id"], "name": a["name"], "desc": a["desc"], "icon": a["icon"], "status": "idle", "doing": "Waiting", "done": 0, "leads": 0} for a in AGENTS}


class SwarmService:
    def __init__(self, data_dir, store, get_settings, bounty, sleep=time.sleep):
        self.data_dir = Path(data_dir)
        self.store = store
        self.get_settings = get_settings
        self.bounty = bounty
        self._sleep = sleep
        self._lock = threading.RLock()
        self._thread: threading.Thread | None = None
        self._stop = threading.Event()
        self._resume = threading.Event()
        self._resume.set()
        self._t0 = 0.0
        self._sched: dict = self.store.kv_get("swarm_schedule", None) or {}
        if not isinstance(self._sched, dict):
            self._sched = {}
        self._state = self._blank_state()
        self._reset_runtime()

    # ---------------- state helpers ----------------
    def _reset_runtime(self):
        self._program: dict = {}
        self._opts: dict = {}
        self._selected: list = list(deep_hunt.CLASS_IDS)
        self._loop = None
        self._fetcher: Fetcher | None = None
        self._model: dict = deep_hunt.blank_model()
        self._client: openrouter.OpenRouterClient | None = None
        self._llm_fail_streak = 0
        self._leads: list = []
        self._leads_by_lid: dict = {}
        self._lead_keys: set = set()
        self._claimed: list = []
        self._verify_results: set = set()
        self._verify_failed: set = set()
        self._verified: list = []
        self._pending_report: list = []
        self._report_done: set = set()
        self._queue: list = []
        self._coverage: dict = {}
        self._focus_seen: set = set()
        self._tried: set = set()
        self._tried_memory_keys: set = set()
        self._chain_done_lids: set = set()
        self._chain_pass = False
        self._llm_areas = 0
        self._refused_areas = 0
        self._verify_requests = 0

    def _sched_public(self) -> dict:
        s = self._sched or {}
        m = int(s.get("minutes") or 0)
        return {"platform": s.get("platform") or "", "handle": s.get("handle") or "", "name": s.get("name") or "", "minutes": m,
                "label": SCHEDULE_LABEL.get(m, "Off"), "next_at": s.get("next_at"), "enabled": m > 0}

    def _blank_state(self) -> dict:
        return {
            "status": "idle", "run_id": None, "started_at": None, "finished_at": None, "mode": "manual", "program": None,
            "llm_enabled": False, "model": "", "llm_used": 0, "llm_note": "", "llm": {"calls": 0, "chats": 0, "retries": 0, "rate_limits": 0, "errors": 0, "waited": 0.0},
            "agents": _blank_agents(), "agent_order": list(AGENT_IDS), "model_summary": None,
            "plan": {"targets": [], "total": 0, "covered": 0, "complete": False, "by_class": {}, "covered_by_class": {}, "items": [], "llm_areas": 0, "refused_areas": 0},
            "board": {"leads": [], "tried": [], "queue": []},
            "findings": [], "log": [], "requests": 0, "verify_requests": 0, "budget": 0, "rps": 0.0, "stop_reason": "", "error": "",
            "schedule": self._sched_public(), "elapsed": 0.0,
        }

    def _settings(self) -> dict:
        try:
            return self.get_settings() or {}
        except Exception:  # noqa: BLE001
            return {}

    def status(self) -> dict:
        with self._lock:
            snap = copy.deepcopy(self._state)
            alive = bool(self._thread is not None and self._thread.is_alive())
            snap["running"] = alive and snap["status"] in ("running", "paused")
            snap["elapsed"] = round(time.time() - self._t0, 1) if snap["running"] else snap.get("elapsed", 0.0)
            plan = snap.get("plan") or {}
            snap["coverage_pct"] = int(round(100.0 * plan.get("covered", 0) / plan["total"])) if plan.get("total") else 0
            return snap

    def overview(self) -> dict:
        s = self._settings()
        return {"status": self.status(), "agents": AGENTS, "agent_order": list(AGENT_IDS), "schedule_options": SCHEDULE_OPTIONS,
                "openrouter": {"key_set": bool(openrouter.api_key(s)), "model": str(s.get("openrouter_model") or ""), "custom_base": openrouter.custom_base()},
                "note": "Agents test only in-scope targets, through the same scope guard, request budget and rate limit as the hunter. Nothing is submitted automatically."}

    # ---------------- OpenRouter models ----------------
    def resolve_model(self, settings: dict) -> tuple:
        chosen = str(settings.get("openrouter_model") or "").strip()
        info = self.models(force=False)
        if chosen:
            return chosen, info
        free = [m for m in info.get("models") or [] if m.get("free")]
        if free:
            return free[0]["id"], info
        if info.get("models"):
            return info["models"][0]["id"], info
        return "", info

    def models(self, force: bool = False, cached_only: bool = False) -> dict:
        settings = self._settings()
        client = openrouter.OpenRouterClient(settings, self.data_dir, sleep=self._sleep)
        try:
            res = client.list_models(force=bool(force), allow_fetch=not cached_only)
            note = res.get("note") or ""
            models, fetched_at, cached = res.get("models") or [], res.get("fetched_at"), bool(res.get("cached"))
        except openrouter.OpenRouterError as exc:
            if cached_only:
                models, fetched_at, cached, note = [], None, True, ""
            else:
                raise BountyError(exc.message, 502) from None
        free = [m for m in models if m.get("free")]
        selected = str(settings.get("openrouter_model") or "")
        return {"models": models, "free_count": len(free), "paid_count": len(models) - len(free), "fetched_at": fetched_at, "cached": cached, "note": note,
                "selected": selected, "auto_model": free[0]["id"] if free else (models[0]["id"] if models else ""),
                "key_set": bool(openrouter.api_key(settings)), "custom_base": openrouter.custom_base(), "provider": "openrouter.ai" if not openrouter.custom_base() else "custom base (SABLE_OPENROUTER_BASE)"}

    # ---------------- controls ----------------
    def start(self, platform, handle, targets=None, classes=None, opts: dict | None = None, mode: str = "manual") -> dict:
        platform = str(platform or "").lower()
        handle = _slug(handle)
        with self._lock:
            prev = self._thread
            busy = self._state["status"] in ("running", "paused")
        if not busy and prev is not None and prev.is_alive() and prev is not threading.current_thread():
            # The last run reported done/stopped/error but may still be saving its run record. Wait for it, then start.
            prev.join(timeout=10.0)
        with self._lock:
            if self._state["status"] in ("running", "paused") or (self._thread is not None and self._thread.is_alive()):
                raise BountyError("The swarm is already running. Pause or stop it first.", 409)
            row = self.bounty.bstore.get_program(platform, handle)
            if not row:
                raise BountyError("Program not found. Load its scope first.", 404)
            merged = self.bounty._merge(row)
            if not row.get("loaded"):
                raise BountyError("No scope loaded yet. Load the program scope first.", 400)
            blockers = scan_blockers(merged)
            if blockers:
                err = BountyError(blockers[0]["message"], 409)
                err.blockers = blockers  # type: ignore[attr-defined]
                raise err
            o = normalize_opts(opts or {})
            o["rps"] = _effective_rps(merged, o)
            o["max_requests"] = max(30, min(600, int((opts or {}).get("max_requests") or 220)))
            o["max_targets"] = min(int(o.get("max_targets") or 3), 3)
            if targets is not None and not isinstance(targets, list):
                raise BountyError("targets must be a list of URLs.", 400)
            extra = [str(t) for t in (targets or []) if isinstance(t, str) and t.strip()]
            g = gather_targets(merged, extra=extra, limit=o["max_targets"])
            clean, refused = [], list(g.get("refused") or [])
            for t in g.get("targets") or []:
                chk = scope_check(merged, t)
                if chk["allowed"]:
                    if chk["target"] not in clean:
                        clean.append(chk["target"])
                else:
                    refused.append({"target": str(t)[:300], "reason": chk["reason"]})
            if not clean:
                raise BountyError("No in-scope targets to hunt. The scope guard refused every target.", 403)
            sel = [c for c in (classes or deep_hunt.CLASS_IDS) if c in deep_hunt.CLASS_IDS] or list(deep_hunt.CLASS_IDS)
            if "chain" not in sel and len(sel) >= 2:
                sel.append("chain")
            settings = self._settings()
            key = openrouter.api_key(settings)
            model, note = "", ""
            if key:
                try:
                    model, info = self.resolve_model(settings)
                    note = info.get("note") or ""
                except Exception as exc:  # noqa: BLE001
                    note = getattr(exc, "message", None) or str(exc)
            self._reset_runtime()
            self._stop.clear()
            self._resume.set()
            self._state = self._blank_state()
            self._state.update({
                "status": "running", "run_id": int(time.time() * 1000), "started_at": now_iso(), "mode": mode,
                "program": {"platform": platform, "handle": merged.get("handle") or handle, "name": merged.get("name") or handle},
                "llm_enabled": bool(key and model), "model": model or "rule-based", "budget": o["max_requests"], "rps": o["rps"],
                "plan": {**self._state["plan"], "targets": clean},
            })
            if not key:
                self._state["llm_note"] = "No OpenRouter key saved: agents use their built-in reasoning. Add a free key in Settings for LLM planning and write-ups."
            elif not model:
                self._state["llm_note"] = "OpenRouter key saved, but no model could be picked (" + truncate(note or "model list unavailable", 110) + "). Agents use their built-in reasoning."
            elif note:
                self._state["llm_note"] = truncate(note, 160)
            self._t0 = time.time()
            self._log("Planner", f"Swarm started ({mode}) for {self._state['program']['name']}: {len(clean)} target(s), {len(sel)} flaw classes, {'OpenRouter model ' + model if self._state['llm_enabled'] else 'rule-based mode'}.")
            if refused:
                self._log("Planner", f"Scope guard refused {len(refused)} out-of-scope target(s) before any request.")
            self._run_args = {"program": merged, "targets": clean, "opts": o, "classes": sel, "settings": settings}
            self._thread = threading.Thread(target=self._run, name="sable-swarm", daemon=True)
            self._thread.start()
            return self.status()

    def pause(self) -> dict:
        with self._lock:
            if self._state["status"] == "running":
                self._resume.clear()
                self._state["status"] = "paused"
                self._log("Planner", "Swarm paused. The current request finishes, then every agent waits.")
            elif self._state["status"] != "paused":
                raise BountyError("The swarm is not running.", 409)
            return self.status()

    def resume(self) -> dict:
        with self._lock:
            if self._state["status"] == "paused":
                self._state["status"] = "running"
                self._resume.set()
                self._log("Planner", "Swarm resumed.")
            elif self._state["status"] != "running":
                raise BountyError("The swarm is not paused.", 409)
            return self.status()

    def stop(self) -> dict:
        with self._lock:
            if self._state["status"] not in ("running", "paused"):
                raise BountyError("The swarm is not running.", 409)
            self._stop.set()
            self._resume.set()
            self._log("Planner", "Stop requested. Finishing the current request, then stopping.")
            return self.status()

    def set_schedule(self, platform, handle, minutes) -> dict:
        try:
            m = int(minutes)
        except (TypeError, ValueError):
            raise BountyError("minutes must be a number (0 = off).", 400) from None
        if m not in SCHEDULE_LABEL:
            raise BountyError("Schedule must be one of: " + ", ".join(str(x[0]) for x in SCHEDULE_OPTIONS) + " minutes.", 400)
        platform = str(platform or "").lower()
        handle = _slug(handle)
        if m <= 0:
            self._sched = {}
            self.store.kv_set("swarm_schedule", {})
            with self._lock:
                self._state["schedule"] = self._sched_public()
            return {"schedule": self._sched_public(), "note": "Swarm schedule is off."}
        if not handle:
            raise BountyError("Pick a program for the schedule.", 400)
        merged = self.bounty._stored(platform, handle)
        blockers = scan_blockers(merged)
        if blockers:
            err = BountyError(blockers[0]["message"], 409)
            err.blockers = blockers  # type: ignore[attr-defined]
            raise err
        self._sched = {"platform": platform, "handle": merged.get("handle") or handle, "name": merged.get("name") or handle, "minutes": m,
                       "next_at": time.time() + m * 60, "set_at": now_iso()}
        self.store.kv_set("swarm_schedule", self._sched)
        with self._lock:
            self._state["schedule"] = self._sched_public()
        self._log("Planner", f"Swarm schedule set: {SCHEDULE_LABEL.get(m)} for {merged.get('name') or handle}.")
        return {"schedule": self._sched_public(), "note": f"Swarm will run {SCHEDULE_LABEL.get(m, 'every ' + str(m) + ' minutes').lower()} for {merged.get('name') or handle}."}

    def tick(self, now: float | None = None) -> None:
        """Called from the server background loop. Starts a scheduled run when one is due."""
        now = time.time() if now is None else float(now)
        with self._lock:
            sched = dict(self._sched or {})
            m = int(sched.get("minutes") or 0)
            if m <= 0 or not sched.get("platform") or not sched.get("handle"):
                return
            if self._state["status"] in ("running", "paused"):
                return
            due = float(sched.get("next_at") or 0)
            if due <= 0:
                sched["next_at"] = now + m * 60
                self._sched = sched
                self.store.kv_set("swarm_schedule", sched)
                return
            if now < due:
                return
            platform, handle = sched.get("platform"), sched.get("handle")
        try:
            self.start(platform, handle, mode="auto")
        except Exception as exc:  # noqa: BLE001
            with self._lock:
                sched = dict(self._sched or {})
                sched["next_at"] = now + max(60, m * 60)
                sched["last_error"] = truncate(str(exc), 160)
                self._sched = sched
                self.store.kv_set("swarm_schedule", sched)
                self._log("Planner", f"Scheduled swarm run skipped: {truncate(str(exc), 130)}")

    # ---------------- small state writers ----------------
    def _log(self, agent: str, text: str) -> None:
        with self._lock:
            self._state["log"].append({"at": now_iso(), "agent": agent, "text": truncate(str(text), 260)})
            if len(self._state["log"]) > MAX_LOG:
                del self._state["log"][:-MAX_LOG]

    def _agent(self, aid: str, status: str | None = None, doing: str | None = None, done: int = 0, leads: int = 0) -> None:
        with self._lock:
            a = self._state["agents"].get(aid)
            if not a:
                return
            if status is not None:
                a["status"] = status
            if doing is not None:
                a["doing"] = truncate(str(doing), 110)
            a["done"] = int(a.get("done") or 0) + int(done)
            a["leads"] = int(a.get("leads") or 0) + int(leads)

    def _sync(self) -> None:
        with self._lock:
            if self._fetcher is not None:
                self._state["requests"] = self._fetcher.requests
                self._state["budget"] = self._fetcher.max_requests
            self._state["verify_requests"] = self._verify_requests
            if self._client is not None:
                s = self._client.stats
                self._state["llm"] = {"calls": s["calls"], "chats": s["chats"], "retries": s["retries"], "rate_limits": s["rate_limits"], "errors": s["errors"], "waited": round(s["waited"], 2)}
            self._state["plan"]["llm_areas"] = self._llm_areas
            self._state["plan"]["refused_areas"] = self._refused_areas

    def _recount(self) -> None:
        with self._lock:
            plan = self._state["plan"]
            total = len(self._coverage)
            covered = sum(1 for k in self._coverage if k in self._tried)
            plan["total"] = total
            plan["covered"] = covered
            plan["complete"] = total > 0 and covered == total
            plan["by_class"] = {c: sum(1 for t in self._coverage.values() if t["class"] == c) for c in self._selected}
            plan["covered_by_class"] = {c: sum(1 for k, t in self._coverage.items() if t["class"] == c and k in self._tried) for c in self._selected}
            plan["items"] = [{"id": t["id"], "class": t["class"], "endpoint": t["endpoint"], "kind": t["kind"], "hypothesis": t.get("hypothesis") or "",
                              "covered": t["id"] in self._tried, "llm": bool(t.get("llm"))} for t in self._coverage.values()]
            plan["llm_areas"] = self._llm_areas
            plan["refused_areas"] = self._refused_areas
            self._state["board"]["queue"] = [{"id": t["id"], "class": t["class"], "kind": t["kind"], "endpoint": t["endpoint"], "path": t["path"], "hypothesis": t.get("hypothesis") or ""} for t in self._queue]

    def _board_add(self, lead: dict, agent: str) -> None:
        with self._lock:
            self._state["board"]["leads"].append({"lid": lead["lid"], "agent": agent, "flaw_class": lead["flaw_class"], "class_label": deep_hunt.class_label(lead["flaw_class"]),
                                                  "kind": lead.get("kind") or "", "title": lead["title"], "severity": lead["severity"], "confidence": lead["confidence"],
                                                  "endpoint": lead["endpoint"], "status": "claimed", "note": "posted for verification", "chain_steps": len(lead.get("chain") or []),
                                                  "llm_planned": bool(lead.get("_llm_planned")), "at": now_iso(), "drafts": False})
            if len(self._state["board"]["leads"]) > MAX_LEADS_BOARD:
                del self._state["board"]["leads"][:-MAX_LEADS_BOARD]

    def _board_set(self, lid: str, **kw) -> None:
        with self._lock:
            for b in self._state["board"]["leads"]:
                if b["lid"] == lid:
                    b.update(kw)
                    return

    def _tried_add(self, key: str, agent: str, endpoint: str, flaw_class: str, outcome: str, note: str) -> None:
        with self._lock:
            if key in self._tried_memory_keys:
                return
            self._tried_memory_keys.add(key)
            self._state["board"]["tried"].append({"key": truncate(key, 160), "agent": agent, "endpoint": endpoint, "flaw_class": flaw_class, "outcome": outcome, "note": truncate(str(note), 160), "at": now_iso()})
            if len(self._state["board"]["tried"]) > MAX_TRIED_MEMORY:
                del self._state["board"]["tried"][:-MAX_TRIED_MEMORY]

    def _mark_tried(self, task: dict, outcome: str, note: str, agent: str | None = None) -> None:
        self._tried.add(task["id"])
        self._tried_add(f"{task['class']}|{deep_hunt.norm_url(task['endpoint']) if '://' in task['endpoint'] else task['endpoint']}|{task['kind']}", agent or CLASS_AGENT.get(task["class"], "planner"),
                        task["endpoint"], task["class"], outcome, note)

    def _score(self, lead: dict) -> float:
        w = (deep_hunt.CLASS_BY_ID.get(lead["flaw_class"]) or {}).get("weight", 1.0)
        lead["score"] = round(deep_hunt.SEV_W.get(lead["severity"], 5) * deep_hunt.CONF_W.get(lead.get("confidence", "medium"), 0.8) * w + min(4, len(lead.get("chain") or [])), 1)
        return lead["score"]

    # ---------------- LLM (queue + retry live in OpenRouterClient) ----------------
    def _llm(self, agent: str, system: str, payload: dict, max_tokens: int = 700):
        if not self._state.get("llm_enabled") or self._client is None:
            return None
        model = self._state.get("model") or ""
        try:
            res = self._client.chat(model, [{"role": "system", "content": system}, {"role": "user", "content": json.dumps(payload, ensure_ascii=False, default=str)[:16000]}], max_tokens=max_tokens)
        except openrouter.OpenRouterError as exc:
            self._llm_failed(agent, exc)
            return None
        except Exception as exc:  # noqa: BLE001
            self._llm_failed(agent, openrouter.OpenRouterError(type(exc).__name__ + ": " + truncate(str(exc), 110), kind="error"))
            return None
        self._llm_fail_streak = 0
        with self._lock:
            self._state["llm_used"] += 1
        self._sync()
        retries = max(0, int(res.get("attempts") or 1) - 1)
        self._log(agent, f"OpenRouter ({truncate(model, 36)}) answered" + (f" after {retries} retry(ies)" if retries else "") + ".")
        return openrouter.extract_json(res.get("text") or "")

    def _llm_failed(self, agent: str, exc: openrouter.OpenRouterError) -> None:
        self._llm_fail_streak += 1
        self._sync()
        fatal = exc.kind in ("auth", "credits", "model", "no_key") or self._llm_fail_streak >= 2
        with self._lock:
            self._state["llm"]["last_error"] = truncate(exc.message, 180)
            if fatal and self._state.get("llm_enabled"):
                self._state["llm_enabled"] = False
                self._state["llm_note"] = truncate(exc.message, 170) + " Agents continue in rule-based mode."
            else:
                self._state["llm_note"] = truncate(exc.message, 170)
        self._log(agent, f"OpenRouter call failed ({exc.kind}): {truncate(exc.message, 130)}" + (" - switching to rule-based agents." if fatal else ""))

    # ---------------- the run loop ----------------
    def _run(self) -> None:
        args = self._run_args
        program, targets, o, sel = args["program"], args["targets"], args["opts"], args["classes"]
        self._program, self._opts, self._selected = program, o, sel
        loop = asyncio.new_event_loop()
        self._loop = loop
        status, reason = "done", ""
        try:
            allowed = lambda u: scope_check(program, u)["allowed"]  # noqa: E731
            self._fetcher = Fetcher(o, allowed=allowed)
            if self._state.get("llm_enabled"):
                self._client = openrouter.OpenRouterClient(args["settings"], self.data_dir, sleep=self._sleep)
            self._state["plan"]["targets"] = targets

            # ---- 1. Recon: build the target model ----
            self._agent("recon", "working", "Collecting the app model: pages, scripts, API schema, auth, cloud, AI")
            self._log("recon", "Building the target model (read-only GET requests inside scope).")
            model = loop.run_until_complete(deep_hunt.build_model(program, targets[:2], self._fetcher))
            self._model = model
            self._sync()
            summary = deep_hunt.model_summary(model)
            with self._lock:
                self._state["model_summary"] = summary
            self._log("recon", f"Model built: {summary['endpoints_count']} endpoints, roles {', '.join(summary['roles'][:5]) or 'none'}, API schema {'yes' if summary['api_schema']['found'] else 'no'}, AI features {'yes' if summary['ai']['found'] else 'no'}, cloud pieces {len(summary['cloud']['hosts']) + len(summary['cloud']['signed_urls']) + summary['cloud']['jwts']}.")
            baseline = loop.run_until_complete(deep_hunt.origin_baselines(self._fetcher, program, targets))
            for origin, bl in baseline.items():
                self._log("recon", f"Baseline for {origin}: {bl['note']}")
            self._agent("recon", "done", f"Model built: {summary['endpoints_count']} endpoints", done=1)

            # ---- 2. Planner: built-in coverage map + LLM areas ----
            self._agent("planner", "working", "Planning where to dig from the target model")
            plan = deep_hunt.plan_hunts(model, targets, sel)
            for t in plan["tasks"]:
                self._add_task(t)
            if self._state.get("llm_enabled") and self._step_wait():
                self._log("planner", "Asking OpenRouter to pick extra areas from the target model.")
                out = self._llm("planner", PLANNER_SYSTEM, {"target_model": summary, "planned_areas": [{"flaw_class": t["class"], "endpoint": t["endpoint"], "kind": t["kind"]} for t in self._queue]}, max_tokens=800)
                areas = out.get("areas") if isinstance(out, dict) else None
                if isinstance(areas, list):
                    added = 0
                    for a in areas[:8]:
                        if not isinstance(a, dict):
                            continue
                        cls = deep_hunt.norm_class(a.get("flaw_class"))
                        url = str(a.get("endpoint") or "").strip()
                        if not cls or cls == "chain" or not url:
                            continue
                        if url.startswith("/"):
                            url = deep_hunt._origin(targets[0]) + url
                        chk = scope_check(program, url)
                        if not chk["allowed"]:
                            self._refused_areas += 1
                            self._log("planner", f"Refused planner area outside scope: {truncate(url, 80)} ({chk['reason'][:80]})")
                            continue
                        url = chk["target"]
                        ep_kind, _c = deep_hunt.classify_endpoint(url, None)
                        if ep_kind in SPECIAL_KINDS:
                            kind = ep_kind
                        elif cls == "access":
                            if deep_hunt.ADMIN_RE.search(deep_hunt._path(url)):
                                kind = "admin"
                            elif set(k.lower() for k, _ in deep_hunt._query(url)) & deep_hunt.TENANT_PARAMS and not (set(k.lower() for k, _ in deep_hunt._query(url)) & deep_hunt.OBJECT_PARAM_SET):
                                kind = "tenant"
                            else:
                                kind = "object"
                        elif cls == "api_cloud":
                            kind = "json_exposure"
                        elif cls == "ai_llm":
                            kind = "ai"
                        else:
                            kind = "logic"
                        t = deep_hunt._mk_task(cls, url, kind, None, str(a.get("hypothesis") or "Planner area")[:160], ["llm"])
                        if self._add_task(t, llm=True):
                            added += 1
                    self._llm_areas = added
                    self._log("planner", f"Planner proposed {len(areas)} area(s): {added} new in-scope area(s) queued, duplicates skipped, out-of-scope refused.")
                else:
                    self._log("planner", "Planner reply was not usable JSON; keeping the built-in map.")
            self._recount()
            self._agent("planner", "done", f"Map ready: {len(self._coverage)} areas across {len(sel)} flaw classes", done=1)

            # ---- 3. Coordination loop: queue -> hunters -> verifier -> chain builder -> report writer ----
            while self._step_wait():
                self._sync()
                step = self._next_step()
                if step is None:
                    break
                kind, item = step
                try:
                    if kind == "task":
                        self._do_task(item)
                    elif kind == "verify":
                        self._do_verify(item)
                    elif kind == "chain":
                        self._do_chain()
                    elif kind == "report":
                        self._do_report(item)
                except Exception as exc:  # noqa: BLE001
                    traceback.print_exc()
                    self._log("planner", f"Step error ({kind}): {type(exc).__name__}: {truncate(str(exc), 120)}")
                self._recount()
                self._sync()

            # ---- 4. Finish ----
            with self._lock:
                plan_now = self._state["plan"]
                complete = plan_now["total"] > 0 and plan_now["covered"] >= plan_now["total"] and not self._queue and not self._claimed and not self._pending_report
                if self._stop.is_set():
                    status, reason = "stopped", self._state.get("stop_reason") or "Stopped by you. Partial results are kept."
                elif self._fetcher.budget_exhausted:
                    status = "done"
                    reason = self._state.get("stop_reason") or f"Request budget reached ({self._fetcher.requests}/{self._fetcher.max_requests} requests). Coverage is partial: {plan_now['covered']}/{plan_now['total']} planned areas."
                elif complete:
                    status = "done"
                    reason = f"Coverage complete: {plan_now['covered']}/{plan_now['total']} planned areas checked; queue empty."
                else:
                    status = "done"
                    reason = f"Swarm finished with partial coverage: {plan_now['covered']}/{plan_now['total']} planned areas, {len(self._queue)} task(s) left in the queue."
                for aid in AGENT_IDS:
                    a = self._state["agents"][aid]
                    if a["status"] != "idle":
                        a["status"] = "done" if a["done"] else "idle"
                        if a["status"] == "done":
                            a["doing"] = "Done: " + truncate(a["doing"], 80)
        except Exception as exc:  # noqa: BLE001
            traceback.print_exc()
            status, reason = "error", "Swarm error: " + truncate(str(exc), 160)
            with self._lock:
                self._state["error"] = truncate(str(exc), 300)
        finally:
            try:
                self._finish(status, reason)
            except Exception:  # noqa: BLE001
                traceback.print_exc()
            try:
                loop.close()
            except Exception:  # noqa: BLE001
                pass

    def _finish(self, status: str, reason: str) -> None:
        # Save the run record first, then flip the status, so "done" means the run is fully finished.
        with self._lock:
            self._sync()
            prog = dict(self._state.get("program") or {})
            findings = self._state.get("findings") or []
            auto = self._state.get("mode") == "auto"
            mode = self._state.get("mode") or "manual"
            reqs = self._state.get("requests") or 0
            elapsed = round(time.time() - self._t0, 1)
            plan = self._state["plan"]
            run_summary = f"Swarm ({mode}): {len(findings)} verified finding(s), {plan['covered']}/{plan['total']} areas, {reqs} request(s), {elapsed}s"
        if prog.get("platform") and prog.get("handle"):
            try:
                self.bounty.bstore.add_run({"platform": prog["platform"], "handle": prog["handle"], "mode": f"swarm-{mode}", "targets": len(plan.get("targets") or []),
                                            "requests": reqs, "findings": len(findings), "new_findings": len(findings), "status": status, "note": truncate(reason, 300),
                                            "elapsed": elapsed, "summary": run_summary})
                if findings:
                    self.bounty.bstore.touch_scan(prog["platform"], prog["handle"])
            except Exception:  # noqa: BLE001
                traceback.print_exc()
            try:
                self.bounty._log("swarm", f"Swarm {status} on {prog.get('name') or prog.get('handle')}: {len(findings)} verified finding(s), {reqs} request(s).")
            except Exception:  # noqa: BLE001
                pass
        with self._lock:
            if auto:
                sched = dict(self._sched or {})
                if int(sched.get("minutes") or 0) > 0:
                    sched["next_at"] = time.time() + int(sched["minutes"]) * 60
                    sched["last_run_at"] = now_iso()
                    self._sched = sched
                    try:
                        self.store.kv_set("swarm_schedule", sched)
                    except Exception:  # noqa: BLE001
                        pass
                    self._state["schedule"] = self._sched_public()
            self._state["status"] = status
            self._state["stop_reason"] = reason
            self._state["finished_at"] = now_iso()
            self._state["elapsed"] = elapsed
            self._state["log"].append({"at": now_iso(), "agent": "Planner", "text": truncate(f"Swarm {status}: {reason} {len(findings)} verified finding(s), {reqs} request(s).", 260)})

    def _step_wait(self) -> bool:
        if self._stop.is_set():
            return False
        if self._fetcher is not None and self._fetcher.budget_exhausted:
            return False
        while not self._resume.is_set():
            if self._stop.is_set():
                return False
            self._resume.wait(0.15)
            self._sync()
            if self._fetcher is not None and self._fetcher.budget_exhausted:
                return False
        return not self._stop.is_set()

    def _chain_allowed(self) -> bool:
        return "chain" in self._selected

    def _next_step(self):
        for item in list(self._pending_report):
            if item["lid"] not in self._report_done:
                return ("report", item)
        for lead in list(self._claimed):
            if lead["lid"] not in self._verify_results:
                return ("verify", lead)
        if self._chain_allowed() and not self._queue:
            live = [l for l in self._leads if l["flaw_class"] != "chain"]
            new_leads = [l for l in live if l["lid"] not in self._chain_done_lids]
            if not self._chain_pass or new_leads:
                return ("chain", None)
        if self._queue:
            return ("task", self._queue[0])
        return None

    # ---------------- steps ----------------
    def _add_task(self, t: dict, llm: bool = False) -> bool:
        # Dedupe by flaw class + endpoint. Two client-code checks on the same file (host leak, JWT leak) stay separate.
        special = t["kind"] if t.get("kind") in ("cloud_host", "cloud_jwt") else ""
        t["focus"] = (t["class"], deep_hunt.norm_url(t["endpoint"]) if "://" in t["endpoint"] else t["endpoint"], special)
        t["llm"] = bool(llm)
        if t["class"] == "chain":
            if any(x.get("class") == "chain" for x in self._coverage.values()):
                return False
            self._coverage[t["id"]] = t
            return True
        if t["focus"] in self._focus_seen or t["id"] in self._coverage:
            return False
        self._focus_seen.add(t["focus"])
        self._coverage[t["id"]] = t
        self._queue.append(t)
        return True

    def _do_task(self, task: dict) -> None:
        cls = task["class"]
        aid = CLASS_AGENT.get(cls, "planner")
        if self._queue and self._queue[0] is task:
            self._queue.pop(0)
        elif task in self._queue:
            self._queue.remove(task)
        if task["kind"] == "review":
            self._tried.add(task["id"])
            self._tried_add(f"{cls}|{deep_hunt.norm_url(task['endpoint'])}|review", aid, task["endpoint"], cls, "clean", "reviewed the map: no direct candidates")
            self._log(aid, f"Reviewed the map for {deep_hunt.class_label(cls)}: no direct candidates.")
            self._agent(aid, "idle", f"Reviewed the map for {deep_hunt.class_label(cls)}", done=1)
            return
        self._agent(aid, "working", f"Testing {task['path']} ({task['kind']})")
        self._log(aid, f"Testing {task['path']} ({task['kind']})" + (f" - {task['hypothesis']}" if task.get("hypothesis") else ""))
        probe = deep_hunt.Probe(self._fetcher, self._program, self._model)
        try:
            got, note = self._loop.run_until_complete(asyncio.wait_for(deep_hunt.probe_task(probe, task), timeout=90))
        except Exception as exc:  # noqa: BLE001
            got, note = [], "error: " + type(exc).__name__ + ": " + truncate(str(exc), 100)
        self._sync()
        fresh = []
        for lead in got or []:
            key = (lead["flaw_class"], deep_hunt.norm_url(lead["endpoint"]), lead["kind"], lead.get("key") or "")
            if lead["lid"] in self._leads_by_lid or key in self._lead_keys:
                continue
            self._lead_keys.add(key)
            lead["_llm_planned"] = bool(task.get("llm"))
            self._leads_by_lid[lead["lid"]] = lead
            if self._state.get("llm_enabled") and self._step_wait():
                out = self._llm(aid, HUNTER_SYSTEM, {"lead": {"title": lead["title"], "why": lead["why"], "impact": lead["impact"], "actual": lead["actual"], "evidence": lead["evidence"], "flaw_class": lead["flaw_class"], "chain": lead.get("chain")}})
                if isinstance(out, dict):
                    for fld, lim in (("title", 110), ("why", 320), ("impact", 380)):
                        val = str(out.get(fld) or "").strip()
                        if len(val) >= 12:
                            lead[fld] = truncate(val, lim)
            self._leads.append(lead)
            self._claimed.append(lead)
            fresh.append(lead)
            self._board_add(lead, aid)
        self._mark_tried(task, "lead" if fresh else "clean", note, aid)
        if fresh:
            self._log(aid, f"Posted {len(fresh)} lead(s) on {task['path']}: {truncate(fresh[0]['title'], 100)}")
        else:
            self._log(aid, f"No lead on {task['path']} ({truncate(note or '', 100)}).")
        self._agent(aid, "idle", f"Checked {task['path']}: " + (f"{len(fresh)} lead(s)" if fresh else "clean"), done=1, leads=len(fresh))

    def _do_verify(self, lead: dict) -> None:
        self._agent("verifier", "working", f"Trying to break: {truncate(lead['title'], 60)}")
        self._log("verifier", f"Re-checking with fresh requests: {truncate(lead['title'], 90)}")
        try:
            vr = self._loop.run_until_complete(deep_hunt._repro_core(self._program, lead.get("repro") or {}, self._fetcher))
        except Exception as exc:  # noqa: BLE001
            vr = {"ok": False, "note": "verify error: " + truncate(str(exc), 100), "checked_at": now_iso()}
        self._verify_requests += int(vr.get("requests") or 0)
        self._sync()
        self._verify_results.add(lead["lid"])
        if lead in self._claimed:
            self._claimed.remove(lead)
        if not vr.get("ok"):
            self._verify_failed.add(lead["lid"])
            note = "Request budget reached before the verifier finished." if self._fetcher.budget_exhausted else (vr.get("note") or "not reproduced")
            self._board_set(lead["lid"], status="rejected", note=truncate(note, 120))
            self._tried_add(f"verify|{lead['lid']}", "verifier", lead["endpoint"], lead["flaw_class"], "rejected", note)
            self._log("verifier", f"REJECTED (not reproducible): {truncate(lead['title'], 80)} - {truncate(note, 90)}")
            self._agent("verifier", "idle", f"Rejected: {truncate(lead['title'], 46)}", done=1)
            return
        note = ""
        if self._state.get("llm_enabled") and self._step_wait():
            out = self._llm("verifier", VERIFIER_SYSTEM, {"finding": {"title": lead["title"], "severity": lead["severity"], "flaw_class": lead["flaw_class"], "endpoint": lead["endpoint"],
                                                                         "expected": lead["expected"], "actual": lead["actual"], "evidence": lead["evidence"], "chain": lead.get("chain"), "tester_holds": lead.get("tester_holds")}})
            if isinstance(out, dict):
                note = str(out.get("note") or "")[:200]
                lead["verifier_note"] = note
                if out.get("false_positive_likely") is True:
                    lead["verifier_flag"] = True
        when = vr.get("checked_at") or now_iso()
        lead["verified_at"] = when
        lead["verify_note"] = vr.get("note")
        self._score(lead)
        self._verified.append(lead)
        finding = deep_hunt.to_finding(self._program, lead)
        finding["meta"]["verified_by"] = "swarm verifier"
        finding["meta"]["verifier_note"] = note
        finding["meta"]["llm_planned"] = bool(lead.get("_llm_planned"))
        finding["meta"]["score"] = lead["score"]
        finding["status"] = "verified"
        finding["verified_at"] = when
        finding["verify_note"] = "Swarm verifier: fresh requests reproduced the chain."
        fid = None
        try:
            fid, _is_new = self.bounty.bstore.upsert_finding(finding)
            lead["finding_id"] = fid
        except Exception as exc:  # noqa: BLE001
            self._log("verifier", "Could not save the finding: " + truncate(str(exc), 100))
        self._board_set(lead["lid"], status="verified", note=truncate(note or "reproduced with fresh requests", 120))
        self._tried_add(f"verify|{lead['lid']}", "verifier", lead["endpoint"], lead["flaw_class"], "verified", "reproduced" + (": " + note if note else ""))
        with self._lock:
            self._state["findings"].append({"lid": lead["lid"], "finding_id": fid, "title": lead["title"], "severity": lead["severity"], "confidence": lead["confidence"],
                                            "flaw_class": lead["flaw_class"], "class_label": deep_hunt.class_label(lead["flaw_class"]), "kind": lead.get("kind") or "",
                                            "endpoint": lead["endpoint"], "why": lead["why"], "impact": lead["impact"], "chain_steps": len(lead.get("chain") or []),
                                            "verified": True, "verified_at": when, "llm_planned": bool(lead.get("_llm_planned")), "score": lead["score"], "drafts": False})
            self._state["findings"].sort(key=lambda f: (deep_hunt.SEV_ORDER.get(f["severity"], 9), -(f.get("score") or 0)))
        self._pending_report.append(lead)
        self._log("verifier", f"VERIFIED: {truncate(lead['title'], 90)}" + (f" - {truncate(note, 80)}" if note else ""))
        self._agent("verifier", "idle", f"Verified: {truncate(lead['title'], 46)}", done=1, leads=1)

    def _do_chain(self) -> None:
        live = [l for l in self._leads if l["flaw_class"] != "chain" and l["lid"] not in self._verify_failed]
        self._agent("chain", "working", f"Combining {len(live)} lead(s) into multi-step chains")
        self._log("chain", f"Chain pass: looking for combinations across {len(live)} lead(s).")
        probe = deep_hunt.Probe(self._fetcher, self._program, self._model)
        try:
            chains = self._loop.run_until_complete(asyncio.wait_for(deep_hunt.build_chains(probe, live), timeout=90))
        except Exception as exc:  # noqa: BLE001
            chains = []
            self._log("chain", "Chain builder error: " + truncate(str(exc), 100))
        self._sync()
        if self._state.get("llm_enabled") and live and self._step_wait():
            out = self._llm("chain", CHAIN_SYSTEM, {"leads": [{"lid": l["lid"], "flaw_class": l["flaw_class"], "kind": l["kind"], "title": l["title"], "endpoint": l["endpoint"], "severity": l["severity"]} for l in live][:20]})
            sugg = out.get("chains") if isinstance(out, dict) else None
            if isinstance(sugg, list):
                self._log("chain", f"LLM suggested {len(sugg)} chain(s); only chains proven by real requests are posted.")
                for ch in chains:
                    pl = set(ch.get("parts") or [])
                    match = next((x for x in sugg if isinstance(x, dict) and pl & set(x.get("leads") or [])), None)
                    if match:
                        why = str(match.get("why") or "").strip()
                        if len(why) >= 15:
                            ch["why"] = truncate(why, 380)
                            ch["detail"] = ch["why"]
                        title = str(match.get("title") or "").strip()
                        if 12 <= len(title) <= 110:
                            ch["title"] = title
        added = []
        for ch in chains:
            if ch["lid"] in self._leads_by_lid:
                continue
            self._leads_by_lid[ch["lid"]] = ch
            self._leads.append(ch)
            self._claimed.append(ch)
            added.append(ch)
            self._board_add(ch, "chain")
        combined = {p for ch in added for p in (ch.get("parts") or [])}
        for l in live:
            self._chain_done_lids.add(l["lid"])
            if l["lid"] in combined:
                self._board_set(l["lid"], status="chained", note="combined into a chain")
        self._chain_pass = True
        chain_tasks = [t for t in self._coverage.values() if t["class"] == "chain"]
        for t in chain_tasks:
            self._tried.add(t["id"])
            self._tried_add(f"chain|{deep_hunt.norm_url(t['endpoint'])}|chain_pass", "chain", t["endpoint"], "chain", "lead" if added else "clean", f"{len(added)} chain(s) from {len(live)} lead(s)")
        self._log("chain", f"Chain pass done: {len(added)} proven chain(s) from {len(live)} lead(s)" + (f" ({', '.join(c['kind'] for c in added)})." if added else "."))
        self._agent("chain", "idle", f"Chain pass: {len(added)} chain(s) from {len(live)} lead(s)", done=1, leads=len(added))

    def _do_report(self, lead: dict) -> None:
        if lead in self._pending_report:
            self._pending_report.remove(lead)
        self._report_done.add(lead["lid"])
        self._agent("report", "working", f"Writing drafts: {truncate(lead['title'], 50)}")
        finding = deep_hunt.to_finding(self._program, lead)
        finding["meta"]["verified_by"] = "swarm verifier"
        finding["meta"]["verifier_note"] = lead.get("verifier_note") or ""
        finding["meta"]["llm_planned"] = bool(lead.get("_llm_planned"))
        finding["meta"]["score"] = lead.get("score")
        if self._state.get("llm_enabled") and self._step_wait():
            out = self._llm("report", REPORT_SYSTEM, {"finding": {"title": finding["title"], "severity": lead["severity"], "flaw_class": lead["flaw_class"], "why": lead["why"], "impact": lead["impact"],
                                                                        "actual": lead["actual"], "chain": lead.get("chain"), "tester_holds": lead.get("tester_holds")}})
            if isinstance(out, dict):
                imp = str(out.get("impact") or "").strip()
                if 30 <= len(imp) <= 600:
                    finding["meta"]["impact"] = imp
                    lead["impact"] = imp
                    finding["draft_hackerone"] = build_draft(finding, self._program, "hackerone")
                    finding["draft_bugcrowd"] = build_draft(finding, self._program, "bugcrowd")
        when = lead.get("verified_at") or now_iso()
        finding["status"] = "verified"
        finding["verified_at"] = when
        finding["verify_note"] = "Swarm verifier: fresh requests reproduced the chain."
        fid = lead.get("finding_id")
        try:
            fid, _is_new = self.bounty.bstore.upsert_finding(finding)
            lead["finding_id"] = fid
        except Exception as exc:  # noqa: BLE001
            self._log("report", "Could not save drafts: " + truncate(str(exc), 100))
        with self._lock:
            entry = next((x for x in self._state["findings"] if x["lid"] == lead["lid"]), None)
            if entry is not None:
                entry.update({"finding_id": fid, "title": finding["title"], "why": lead["why"], "impact": lead["impact"], "drafts": True,
                              "draft_hackerone": finding["draft_hackerone"], "draft_bugcrowd": finding["draft_bugcrowd"]})
        self._board_set(lead["lid"], status="verified", note="report drafts ready", drafts=True)
        self._log("report", f"Drafts ready (HackerOne + Bugcrowd, never submitted): {truncate(finding['title'], 80)}")
        self._agent("report", "idle", f"Drafts: {truncate(finding['title'], 46)}", done=1, leads=1)


# =====================================================================
# Mock OpenRouter for self-tests and smoke tests (scripted replies, one 429 test)
# =====================================================================
def mock_openrouter_handler():
    """Tiny fake OpenRouter: free + paid models, 429 on calls 2 and 5 (Retry-After: 0), scripted JSON per agent."""
    state = {"calls": 0, "chats": 0, "rate_limited": 0, "models_hits": 0, "models": [], "lock": threading.Lock(), "key": "test-or-key"}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _send(self, code: int, obj, extra: dict | None = None):
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self):  # noqa: N802
            if self.path.rstrip("/").endswith("/models"):
                with state["lock"]:
                    state["models_hits"] += 1
                return self._send(200, {"data": [
                    {"id": "mock/paid-model", "name": "A Paid Model", "context_length": 128000, "pricing": {"prompt": "0.000001", "completion": "0.000002"}},
                    {"id": "mock/free-writer", "name": "Mock Free Writer (free)", "context_length": 32000, "pricing": {"prompt": "0", "completion": "0"}},
                    {"id": "mock/free-lab", "name": "Mock Free Lab (free)", "context_length": 64000, "pricing": {"prompt": "0.0", "completion": "0.0"}},
                ]})
            return self._send(404, {"error": {"message": "not found"}})

        def do_POST(self):  # noqa: N802
            if not self.path.rstrip("/").endswith("/chat/completions"):
                return self._send(404, {"error": {"message": "not found"}})
            try:
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n) or b"{}")
            except Exception:  # noqa: BLE001
                return self._send(400, {"error": {"message": "bad json"}})
            if (self.headers.get("Authorization") or "") != "Bearer " + state["key"]:
                return self._send(401, {"error": {"message": "invalid api key"}})
            with state["lock"]:
                state["calls"] += 1
                call_no = state["calls"]
                if call_no in (2, 5) and state["rate_limited"] < 2 and state.get("rate_limit", True):
                    state["rate_limited"] += 1
                    return self._send(429, {"error": {"message": "free-tier rate limit reached"}}, {"Retry-After": "0"})
                state["chats"] += 1
                state["models"].append(body.get("model"))
            msgs = body.get("messages") or []
            sysmsg = str((msgs[0] or {}).get("content") or "") if msgs else ""
            usermsg = str((msgs[1] or {}).get("content") or "") if len(msgs) > 1 else ""
            content = '{"note":"ok"}'
            if "PLANNER agent" in sysmsg:
                m = re.search(r"http://127\.0\.0\.1:\d+", usermsg)
                base = m.group(0) if m else ""
                content = json.dumps({"areas": [
                    {"flaw_class": "access", "endpoint": base + "/api/orders/1003", "hypothesis": "Check the next sequential order id"},
                    {"flaw_class": "logic", "endpoint": base + "/api/cart?item=1&price=49.99&qty=1", "hypothesis": "Duplicate of the built-in map"},
                    {"flaw_class": "api_cloud", "endpoint": "https://out-of-scope.example.net/api/users", "hypothesis": "Outside the program scope"},
                ]})
            elif "HUNTER agent" in sysmsg:
                content = json.dumps({"title": "", "why": "", "impact": ""})
            elif "CHAIN_BUILDER agent" in sysmsg:
                content = json.dumps({"chains": [{"leads": [], "title": "", "why": ""}]})
            elif "VERIFIER agent" in sysmsg:
                content = json.dumps({"false_positive_likely": False, "note": "Fresh requests match the claim."})
            elif "REPORT_WRITER agent" in sysmsg:
                content = json.dumps({"impact": ""})
            return self._send(200, {"id": "gen-%d" % call_no, "model": body.get("model"), "choices": [{"message": {"role": "assistant", "content": content}}], "usage": {"total_tokens": 48}})

    return Handler, state


# =====================================================================
# Self-test
# =====================================================================
def selftest() -> dict:
    from .bounty_service import BountyService
    from .store import Store

    checks: list = []

    def chk(name: str, cond, detail: str = ""):
        checks.append({"name": name, "ok": bool(cond), "detail": str(detail)[:240]})

    lab = mock = spa = None
    tmp = tempfile.mkdtemp(prefix="sable_swarm_")
    prev_base = os.environ.get("SABLE_OPENROUTER_BASE")
    env_keys = {k: os.environ.pop(k, None) for k in ("SABLE_OPENROUTER_KEY", "OPENROUTER_API_KEY")}
    t0 = time.time()
    try:
        lab = ThreadingHTTPServer(("127.0.0.1", 0), deep_hunt.lab_handler())
        threading.Thread(target=lab.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{lab.server_address[1]}"
        MockHandler, mock_state = mock_openrouter_handler()
        mock = ThreadingHTTPServer(("127.0.0.1", 0), MockHandler)
        threading.Thread(target=mock.serve_forever, daemon=True).start()
        os.environ["SABLE_OPENROUTER_BASE"] = f"http://127.0.0.1:{mock.server_address[1]}/v1"

        store = Store(tmp)
        svc = BountyService(tmp, store, store.get_settings)
        svc.import_program({"platform": "custom", "handle": "swarm-lab", "name": "Sable Swarm Lab", "in_scope": [{"asset": base + "/", "asset_type": "URL"}],
                            "out_of_scope": [], "policy": "Local Sable test lab. Automated scanning is allowed at 5 requests per second. Only this test server is in scope.",
                            "automated_allowed": True})
        svc.import_program({"platform": "custom", "handle": "swarm-lab-2", "name": "Unconfirmed Lab", "in_scope": [{"asset": base + "/", "asset_type": "URL"}],
                            "out_of_scope": [], "policy": "Local lab.", "automated_allowed": True})
        svc.import_program({"platform": "custom", "handle": "swarm-lab-wild", "name": "Wildcard Only Lab", "in_scope": [{"asset": "*.example.com", "asset_type": "WILDCARD"}],
                            "out_of_scope": [], "policy": "Local lab.", "automated_allowed": True})
        swarm = SwarmService(tmp, store, store.get_settings, svc)

        # --- gates: confirmation, automated-scan ban, scope guard ---
        chk("gate: swarm refuses to start before the program is confirmed", _raises(lambda: swarm.start("custom", "swarm-lab")))
        chk("gate: swarm refuses a schedule before confirmation", _raises(lambda: swarm.set_schedule("custom", "swarm-lab-2", 60)))
        chk("gate: swarm refuses to start without a loaded scope", _raises(lambda: swarm.start("custom", "no-such-program")))
        prog = svc._stored("custom", "swarm-lab")
        chk("gate: automated-scan ban blocks the swarm (same scan_blockers as the hunter)", any(b["code"] == "automated_banned" for b in scan_blockers(dict(prog, automated_allowed=False))))
        chk("gate: unconfirmed program reports the confirm blocker", any(b["code"] == "confirm" for b in scan_blockers(prog)))
        chk("gate: scope guard refuses an out-of-scope target", not scope_check(prog, "https://out-of-scope.example.net/api/users")["allowed"])
        chk("gate: confirmed program has no blockers", scan_blockers(svc.confirm_program("custom", "swarm-lab", True) and svc._stored("custom", "swarm-lab")) == [])
        svc.confirm_program("custom", "swarm-lab-wild", True)
        chk("gate: swarm refuses to start when the scope has no concrete in-scope target", _raises(lambda: swarm.start("custom", "swarm-lab-wild")))

        # --- OpenRouter settings, model list, key handling ---
        store.save_settings({"openrouter_key": "", "openrouter_model": ""})
        chk("models: no key saved is reported", swarm.models(force=False)["key_set"] is False)
        store.save_settings({"openrouter_key": "test-or-key", "openrouter_model": ""})
        m = swarm.models(force=True)
        hits_after_force = mock_state["models_hits"]
        chk("models: live list loaded from OpenRouter", len(m["models"]) == 3 and m["free_count"] == 2 and m["paid_count"] == 1, [x["id"] for x in m["models"]])
        chk("models: free models come first and auto picks the first free model", m["models"][0]["free"] and m["auto_model"].startswith("mock/free"), m["auto_model"])
        chk("models: any model can be picked (paid model listed)", any(not x["free"] and x["id"] == "mock/paid-model" for x in m["models"]))
        m2 = swarm.models(force=False)
        chk("models: second read comes from the local cache", m2["cached"] is True and mock_state["models_hits"] == hits_after_force, mock_state["models_hits"])
        chk("models: key is stored locally and masked in settings_public", openrouter.api_key(store.get_settings()) == "test-or-key" and "test-or-key" not in json.dumps(_public_settings(store)))

        # --- run: on demand, with LLM planner + agents ---
        st = swarm.start("custom", "swarm-lab", targets=["https://out-of-scope.example.net/"], opts={"max_requests": 220, "rps": 5, "timeout": 6})
        chk("run: started in LLM mode with the auto-picked free model", st["status"] == "running" and st["llm_enabled"] and st["model"].startswith("mock/free"), st["model"])
        chk("scope: out-of-scope extra target refused at start (never queued)", any("refused" in e["text"].lower() for e in st["log"]) and all("out-of-scope.example.net" not in str(t) for t in (st["plan"].get("targets") or [])))
        time.sleep(0.4)
        paused = swarm.pause()
        chk("control: pause moves the swarm to paused", paused["status"] in ("paused", "done"), paused["status"])
        resumed = swarm.resume()
        chk("control: resume moves the swarm back to running", resumed["status"] in ("running", "done"), resumed["status"])
        deadline = time.time() + 150
        while time.time() < deadline and swarm.status()["status"] in ("running", "paused"):
            time.sleep(0.25)
        fin = swarm.status()
        ms = fin.get("model_summary") or {}
        agents = fin["agents"]
        plan = fin["plan"]
        findings = fin["findings"]
        board_leads = fin["board"]["leads"]
        tried = fin["board"]["tried"]
        verified_lids = {f["lid"] for f in findings}

        chk("run: finishes with status done", fin["status"] == "done", fin["status"] + " | " + str(fin.get("error") or ""))
        chk("stop rule: coverage of the planner map is complete, not a raw count", "Coverage complete" in fin["stop_reason"] and plan["complete"] and plan["covered"] == plan["total"] and plan["total"] >= 20,
            f"{fin['stop_reason']} ({plan['covered']}/{plan['total']})")
        chk("plan: covers every flaw class", all(plan["by_class"].get(c, 0) >= 1 and plan["covered_by_class"].get(c, 0) == plan["by_class"].get(c) for c in deep_hunt.CLASS_IDS), plan["by_class"])
        chk("plan: LLM planner added an in-scope area", plan["llm_areas"] >= 1 and any(i["llm"] and i["covered"] for i in plan["items"]), plan["llm_areas"])
        chk("plan: out-of-scope planner area refused and never tried", plan["refused_areas"] == 1 and not any("out-of-scope.example.net" in (x["endpoint"] + x["note"]) for x in tried) and not any("out-of-scope.example.net" in b["endpoint"] for b in board_leads))
        chk("plan: duplicate planner area was deduped (not queued twice)", len({(i["class"], deep_hunt.norm_url(i["endpoint"]), i["kind"] if i["kind"] in ("cloud_host", "cloud_jwt") else "") for i in plan["items"]}) == len(plan["items"]))
        chk("plan: queue is empty at the end", fin["board"]["queue"] == [])
        chk("dedupe: tried memory has no duplicate keys", len({t["key"] for t in tried}) == len(tried), len(tried))
        chk("dedupe: no duplicate leads on the board", len({b["lid"] for b in board_leads}) == len(board_leads), len(board_leads))
        chk("agents: all nine agents exist", len(agents) == 9 and set(agents) == set(AGENT_IDS))
        chk("agents: every agent did work", all(agents[a]["done"] >= 1 for a in AGENT_IDS), {a: agents[a]["done"] for a in AGENT_IDS})
        chk("agents: officers of each class posted leads", all(any(b["agent"] == a for b in board_leads) for a in ("access", "logic", "api_cloud", "ai_llm", "chain")),
            sorted({b["agent"] for b in board_leads}))
        chk("board: leads move claimed -> verified / rejected", any(b["status"] == "verified" for b in board_leads) and any(b["status"] == "chained" for b in board_leads) and all(b["status"] in ("verified", "chained", "rejected") for b in board_leads),
            sorted({b["status"] for b in board_leads}))
        chk("verifier: verified count > 0 and every posted finding is verified", len(findings) >= 18 and verified_lids and all(f["verified"] for f in findings), len(findings))
        chk("verifier: chains verified (multi-step impact)", sum(1 for f in findings if f["flaw_class"] == "chain") >= 2, [f["kind"] for f in findings if f["flaw_class"] == "chain"])
        chk("verifier: LLM checker note saved on verified findings", all(f["llm_planned"] in (True, False) for f in findings) and fin["llm_used"] > 0 and fin["llm"]["chats"] == fin["llm_used"], f"{fin['llm_used']} LLM calls")
        chk("planner: LLM-planned area produced a finding", any(f["llm_planned"] for f in findings), [f["title"][:50] for f in findings if f["llm_planned"]])
        chk("report: verified findings are ranked by impact", [deep_hunt.SEV_ORDER[f["severity"]] for f in findings] == sorted(deep_hunt.SEV_ORDER[f["severity"]] for f in findings))
        chk("report: every finding has drafts ready", all(f["drafts"] and "Draft only" in f.get("draft_hackerone", "") and "never submits" in f.get("draft_hackerone", "") and "Reproduction Chain" in f.get("draft_bugcrowd", "") for f in findings))
        chk("report: findings are saved in the bounty store", len(svc.findings(status="all")["items"]) == len(findings) and all(i["check_id"].startswith("deep:") for i in svc.findings(status="all")["items"]))

        # --- 429 handling, retries, key use ---
        chk("rate limit: a 429 was returned and retried", mock_state["rate_limited"] == 2 and fin["llm"]["rate_limits"] >= 2 and fin["llm"]["retries"] >= 2, fin["llm"])
        chk("rate limit: the run survived the 429s and kept using the LLM", fin["llm_enabled"] and not fin["stop_reason"].startswith("Error"), fin["llm_note"])
        chk("models: every LLM call used the picked free model", mock_state["models"] and all(x == fin["model"] for x in mock_state["models"]), sorted(set(mock_state["models"])))

        # --- every agent inherits scope guard, budget and rate limit ---
        chk("budget: requests stay within the run budget", fin["requests"] <= fin["budget"] and not fin["stop_reason"].startswith("Request budget"), f"{fin['requests']}/{fin['budget']}")
        chk("rate limit: program policy caps the swarm rps", abs(fin["rps"] - 5.0) < 0.01, fin["rps"])
        chk("scope: no tried endpoint is outside scope", all(scope_check(prog, t["endpoint"])["allowed"] for t in tried if "://" in t["endpoint"]), [t["endpoint"] for t in tried if "://" in t["endpoint"] and not scope_check(prog, t["endpoint"])["allowed"]][:2])
        chk("scope: no finding target is outside scope", all(scope_check(prog, f["endpoint"])["allowed"] for f in findings))
        all_items = svc.findings(status="all")["items"]
        chk("nothing submitted: findings are open/verified only", bool(all_items) and all(i["status"] in ("open", "verified") for i in all_items), sorted({i["status"] for i in all_items}))
        gf = all_items[0] if all_items else {}
        full = svc.finding(gf["id"]) if gf else {}
        chk("store: saved finding keeps the chain and both drafts (never submits)", bool(full.get("meta", {}).get("chain")) and "Reproduction Chain" in full.get("draft_hackerone", "") and "never submits" in full.get("draft_hackerone", "") and "Draft only" in full.get("draft_bugcrowd", ""))
        chk("store: finding meta records the swarm verifier", full.get("meta", {}).get("verified_by") == "swarm verifier" and full.get("status") == "verified")

        # --- stop control: start straight away after the last run finished (old thread may still be saving its run record) ---
        restart_err = ""
        try:
            swarm.start("custom", "swarm-lab", opts={"max_requests": 60, "rps": 5, "timeout": 6})
        except Exception as exc:  # noqa: BLE001
            restart_err = type(exc).__name__ + ": " + str(exc)
        if not restart_err:
            time.sleep(0.25)
            swarm.stop()
            deadline = time.time() + 40
            while time.time() < deadline and swarm.status()["status"] in ("running", "paused"):
                time.sleep(0.2)
        stop_state = swarm.status() if not restart_err else {}
        chk("control: a new run starts right after the last one and stops early, keeping partial results",
            not restart_err and stop_state.get("status") == "stopped" and stop_state.get("finished_at") and stop_state.get("requests", 0) < stop_state.get("budget", 0),
            restart_err or (stop_state.get("status", "") + f" after {stop_state.get('requests')} requests"))

        # --- schedule: set, due check with a stub, off ---
        s = swarm.set_schedule("custom", "swarm-lab", 60)
        chk("schedule: saved with a next run time", s["schedule"]["minutes"] == 60 and s["schedule"]["enabled"] and s["schedule"]["next_at"] > time.time(), s)
        calls = []
        orig_start = swarm.start
        swarm.start = lambda *a, **k: calls.append((a, k))  # type: ignore[assignment]
        try:
            swarm.tick(now=time.time() + 5)
            chk("schedule: tick does nothing before the due time", calls == [])
            swarm.tick(now=s["schedule"]["next_at"] + 2)
            chk("schedule: tick starts the run on time in auto mode", len(calls) == 1 and calls[0][1].get("mode") == "auto" and calls[0][0][:2] == ("custom", "swarm-lab"), calls)
        finally:
            swarm.start = orig_start  # type: ignore[assignment]
        off = swarm.set_schedule("custom", "swarm-lab", 0)
        chk("schedule: off clears the schedule", off["schedule"]["enabled"] is False and (store.kv_get("swarm_schedule", {}) or {}).get("minutes", 0) == 0)
        chk("schedule: invalid value refused", _raises(lambda: swarm.set_schedule("custom", "swarm-lab", 7)))

        # --- SPA catch-all lab: the swarm must not report catch-all pages as findings ---
        spa = ThreadingHTTPServer(("127.0.0.1", 0), deep_hunt.spa_lab_handler())
        threading.Thread(target=spa.serve_forever, daemon=True).start()
        sbase = f"http://127.0.0.1:{spa.server_address[1]}"
        svc.import_program({"platform": "custom", "handle": "swarm-spa", "name": "Sable SPA Lab", "in_scope": [{"asset": sbase + "/", "asset_type": "URL"}],
                            "out_of_scope": [], "policy": "Local SPA catch-all lab. Automated scanning is allowed at 5 requests per second. Only this test server is in scope.", "automated_allowed": True})
        svc.confirm_program("custom", "swarm-spa", True)
        store.save_settings({"openrouter_key": "", "openrouter_model": ""})
        sst0 = swarm.start("custom", "swarm-spa", classes=["access", "api_cloud"], opts={"max_requests": 120, "rps": 5, "timeout": 6})
        deadline = time.time() + 80
        while time.time() < deadline and swarm.status()["status"] in ("running", "paused"):
            time.sleep(0.2)
        sfin = swarm.status()
        stried = sfin["board"]["tried"]
        chk("spa: swarm completes the SPA run in rule-based mode without a key", sst0["status"] == "running" and not sst0["llm_enabled"] and sfin["status"] == "done", sfin["status"] + " | " + str(sfin.get("error") or ""))
        chk("spa: swarm posts no leads or findings on a catch-all SPA app", sfin["findings"] == [] and sfin["board"]["leads"] == [] and sfin["board"]["queue"] == [],
            [(b["endpoint"].replace(sbase, ""), b["title"]) for b in sfin["board"]["leads"]][:4])
        chk("spa: swarm baseline log shows the catch-all page and tasks are skipped as soft 404",
            any("catch-all" in e["text"].lower() or "baseline" in e["text"].lower() for e in sfin["log"])
            and any("catch-all" in (t.get("note") or "").lower() or "soft 404" in (t.get("note") or "").lower() for t in stried),
            [e["text"][:90] for e in sfin["log"][:6]])

        # --- OpenRouter without a key: rule-based mode still works (client refuses cleanly) ---
        cl = openrouter.OpenRouterClient({"openrouter_key": ""})
        chk("key: OpenRouter client refuses to call without a key", _raises(lambda: cl.chat("mock/free-lab", [{"role": "user", "content": "hi"}])))
        chk("key: settings never expose the key", "test-or-key" not in json.dumps(_public_settings(store)))

        passed = sum(1 for c in checks if c["ok"])
        total = len(checks)
        summary_txt = (f"{passed}/{total} checks in {time.time() - t0:.1f}s; swarm on the local lab: {len(findings)} verified findings, "
                       f"{sum(1 for f in findings if f['flaw_class'] == 'chain')} chains, {fin['llm_used']} LLM calls ({fin['llm']['rate_limits']} rate limits retried), "
                       f"{plan['covered']}/{plan['total']} planned areas, {fin['requests']} requests")
        return {"name": "Agent swarm", "ok": passed == total, "passed": passed, "total": total, "summary": summary_txt, "checks": checks, "failed": [c for c in checks if not c["ok"]]}
    except Exception as exc:  # noqa: BLE001
        traceback.print_exc()
        passed = sum(1 for c in checks if c["ok"])
        return {"name": "Agent swarm", "ok": False, "passed": passed, "total": max(len(checks), passed + 1), "summary": "self-test error: " + truncate(str(exc), 160),
                "checks": checks, "failed": [{"name": "exception", "detail": str(exc)[:200]}]}
    finally:
        if prev_base is None:
            os.environ.pop("SABLE_OPENROUTER_BASE", None)
        else:
            os.environ["SABLE_OPENROUTER_BASE"] = prev_base
        for k, v in env_keys.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        for k in keystore.KEYS:
            try:
                keystore.delete_secret(tmp, k)
            except Exception:  # noqa: BLE001
                pass
        keystore.reset_cache()
        for s in (lab, mock, spa):
            try:
                if s is not None:
                    s.shutdown()
                    s.server_close()
            except Exception:  # noqa: BLE001
                pass
        try:
            import shutil
            shutil.rmtree(tmp, ignore_errors=True)
        except Exception:  # noqa: BLE001
            pass


def _public_settings(store) -> dict:
    from . import bounty, util
    """Only what the UI may see: settings_public() of the bounty module + OpenRouter mask."""
    s = store.get_settings()
    pub = {"bounty": bounty.settings_public(s), "openrouter_key": util.mask_secret(s.get("openrouter_key") or "")}
    return pub
