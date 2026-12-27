"""Sable combined self-test: run every bundled attack/benign test set and check module.

Usage:
    python -m sable.selftest          (prints a summary, exit code 0 when everything passes)
"""
from __future__ import annotations

import json
import sys
import time
import traceback

from . import __version__, ai_agent, ai_guard, ai_tools, australia, autoresponse, bounty_service, deep_hunt, detections, evidence, hardening, scamcheck, swarm, vulnmatch
from .util import now_iso


def _slim(mod: dict) -> dict:
    """Keep the useful bits of a module result for the API/UI."""
    out = {k: v for k, v in mod.items() if k not in ("results", "checks")}
    items = mod.get("results") or mod.get("checks") or []
    out["failed"] = [r for r in items if not r.get("ok")] or list(mod.get("failed") or [])
    out["items_total"] = len(items)
    return out


def run_all() -> dict:
    t0 = time.time()
    modules = []

    # 1. Existing AI text guard (prompt injection / jailbreak corpus)
    try:
        g = ai_guard.selftest()
        caught, attacks, benign = int(g.get("caught") or 0), int(g.get("attacks") or 0), int(g.get("benign") or 0)
        ff = g.get("false_flags") or []
        mod = {"name": "AI Text Guard", "ok": attacks > 0 and caught == attacks and len(ff) == 0,
               "passed": caught + max(0, benign - len(ff)), "total": attacks + benign,
               "attacks_ok": caught, "attacks": attacks, "benign_ok": max(0, benign - len(ff)), "benign": benign,
               "summary": f"{caught}/{attacks} injection/jailbreak attacks caught; {benign - len(ff)}/{benign} benign texts allowed"
                          + (f"; {len(ff)} false flag(s)" if ff else ""),
               "failed": [{"id": x} for x in ff[:10]]}
    except Exception as exc:  # noqa: BLE001
        mod = {"name": "AI Text Guard", "ok": False, "summary": "self-test error: " + str(exc)[:120], "failed": []}
    modules.append(mod)

    for fn in (ai_tools.selftest, detections.selftest, scamcheck.selftest, autoresponse.selftest, evidence.selftest,
               australia.selftest, ai_agent.selftest, vulnmatch.selftest, hardening.selftest, bounty_service.selftest,
               deep_hunt.selftest, swarm.selftest):
        try:
            modules.append(_slim(fn()))
        except Exception as exc:  # noqa: BLE001
            traceback.print_exc()
            modules.append({"name": getattr(fn, "__module__", "module").split(".")[-1], "ok": False,
                            "summary": "self-test error: " + str(exc)[:120], "failed": []})

    ok = all(m.get("ok") for m in modules)
    passed = sum(1 for m in modules if m.get("ok"))
    text = "\n".join(f"  [{'PASS' if m.get('ok') else 'FAIL'}] {m.get('name')}: {m.get('summary')}" for m in modules)
    summary = f"{passed}/{len(modules)} self-test groups passed in {time.time() - t0:.1f}s"
    return {"app": "Sable", "version": __version__, "checked_at": now_iso(), "ok": ok, "passed": passed, "total": len(modules),
            "summary": summary, "modules": modules, "text": text,
            "note": "Self-tests run bundled attack and benign samples through every rule set. They do not touch the network and do not change your device."}


def main() -> int:
    res = run_all()
    print(f"Sable {res['version']} self-test - {res['summary']}")
    print(res["text"])
    for m in res["modules"]:
        for f in m.get("failed") or []:
            print(f"    failed in {m['name']}: {truncate_obj(f)}")
    return 0 if res["ok"] else 1


def truncate_obj(o) -> str:
    s = json.dumps(o, ensure_ascii=False, default=str)
    return s if len(s) <= 240 else s[:237] + "..."


if __name__ == "__main__":
    sys.exit(main())
