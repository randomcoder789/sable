"""Build the report dict (schema expected by sable.report.render_markdown) from live app data."""
from __future__ import annotations

from . import __version__
from .report import render_markdown, markdown_to_pdf
from .util import SEV_ORDER, now_iso

SOURCES = [
    {"name": "CISA Known Exploited Vulnerabilities (KEV)", "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", "note": "US Government work, public domain"},
    {"name": "NIST National Vulnerability Database (NVD) API 2.0", "url": "https://nvd.nist.gov/", "note": "NIST public data"},
    {"name": "OpenPhish community feed", "url": "https://openphish.com/phishing_feeds.html", "note": "Free community feed, non-commercial terms"},
    {"name": "SANS Internet Storm Center threat intel feed", "url": "https://isc.sans.edu/feeds_doc.html", "note": "(c) SANS ISC, free daily feed with attribution"},
    {"name": "abuse.ch URLhaus and ThreatFox", "url": "https://abuse.ch/", "note": "Fair use; free Auth-Key; commercial use may need a paid plan"},
    {"name": "AlienVault OTX (LevelBlue)", "url": "https://otx.alienvault.com/", "note": "Free account API key, non-commercial terms"},
    {"name": "Security news RSS: The Hacker News, BleepingComputer, Krebs on Security, SecurityWeek, Dark Reading", "url": "https://thehackernews.com/", "note": "Headlines, short summaries and links only"},
    {"name": "OSV.dev vulnerability database", "url": "https://osv.dev/", "note": "Open source vulnerability data, free API"},
    {"name": "Natural Earth 1:110m country boundaries", "url": "https://www.naturalearthdata.com/", "note": "Public domain; used for the offline world map"},
    {"name": "OWASP Top 10 for LLM Applications 2026 and MITRE ATLAS", "url": "https://genai.owasp.org/llm-top-10/", "note": "Frameworks used to label AI risks"},
    {"name": "Sable rule packs", "url": "https://github.com/randomcoder789/flux-os", "note": "Guard corpus, log rules, file signatures, code rules and hardening checklist are bundled with the app"},
]
LIMITATIONS = [
    "Sable's checks are pattern-based heuristics. They can miss attacks and can flag honest activity. Treat findings as signals to review, not verdicts.",
    "AI Guard and the phishing/deepfake helpers are not machine-learning classifiers. A model with the same guard (garak, promptfoo, Llama Guard / Prompt Guard, Qwen3Guard) adds detection that pattern rules cannot.",
    "Image checks only read file metadata and byte markers. Metadata can be stripped or faked. Video and audio deepfakes are covered by a checklist, not by automated detection.",
    "Endpoint checks are read-only and run on the device where Sable runs. They do not replace an EDR agent such as Wazuh or Velociraptor.",
    "Network capture analysis is offline only (pcap/pcapng upload). Live packet capture needs Npcap/pcap and is not bundled. PCAP analysis does not decrypt TLS.",
    "The log analyzer is a lightweight Sigma-style engine (line, threshold and sequence rules), not a full Sigma/YAML engine.",
    "Code scanning uses pattern rules plus OSV.dev for pinned dependencies. There is no data-flow analysis and no git-history scan (run gitleaks for full history).",
    "Feed event locations are inferred from headlines or feed fields. Attack-source counts come from SANS ISC honeypot observations by country, not exact attacker locations.",
    "Threat intel is only as fresh as the last successful refresh. Without internet, Sable shows cached data.",
    "Sable has no login. Keep it bound to 127.0.0.1 (the default) and do not expose it to untrusted networks.",
]
DEFAULT_RECOMMENDATIONS = [
    "Turn on passkeys or app-based two-factor authentication on email, banking, GitHub and social accounts.",
    "Keep Windows, Flux OS, browsers and apps updated; restart after updates.",
    "Put Sable's guard (POST /api/ai/guard) in front of any AI app you build, and keep secrets out of cloud AI chats.",
    "Keep a tested backup of important files (3-2-1 rule) and disconnect the backup drive after copying.",
    "Run the Endpoint, Hardening and Code scans again after big changes, and review open alerts.",
]


def _risk_label(counts: dict) -> str:
    if counts.get("critical", 0) or counts.get("high", 0):
        return "elevated"
    if sum(counts.values()) > 0:
        return "guarded"
    return "quiet"


def _headline(sev: dict, total: int, threats: dict, days: int) -> str:
    active = sum(sev.values())
    if active == 0:
        head = "No open alerts right now."
    else:
        parts = [f"{sev.get(s, 0)} {s}" for s in SEV_ORDER if sev.get(s, 0)]
        head = f"{active} open alert(s) need review ({', '.join(parts)})."
    ev = threats.get("events", 0)
    head += f" In the last {days} days Sable tracked {ev} threat event(s) from public feeds"
    if threats.get("critical_or_high"):
        head += f", including {threats['critical_or_high']} rated critical or high"
    head += "."
    return head


def build_report(store, intel, days=7, include_resolved=True) -> dict:
    days = int(days) if days else 0
    counts = store.counts()
    sev = counts["active_by_severity"]
    alerts_rows = store.alerts_for_report(days=days, include_resolved=include_resolved)
    alerts = []
    for a in alerts_rows[:80]:
        details = a.get("details") or {}
        alerts.append({
            "id": a["id"], "severity": a["severity"], "title": a["title"], "module": a["module"], "source": a.get("source"),
            "created_at": a.get("created_at"), "updated_at": a.get("updated_at"), "status": a["status"], "summary": a.get("summary"),
            "mitre": a.get("mitre"), "explain": a.get("explain"), "evidence": a.get("evidence"), "hits": a.get("hits", 1),
            "advice": details.get("advice") if isinstance(details, dict) else None,
        })
    # scans: latest per module, most recent first
    latest_meta = store.latest_scans_by_module()
    scans = []
    for module, meta in sorted(latest_meta.items(), key=lambda kv: kv[1].get("created_at") or "", reverse=True)[:9]:
        row = store.latest_scan(module)
        if not row:
            continue
        scans.append({"module": row["module"], "target": row["target"], "created_at": row["created_at"],
                      "summary": row["summary"], "findings": row["findings"][:12]})

    # threat picture
    hours = days * 24 if days else None
    evs = intel._filtered(hours=hours) if hours else intel._filtered()
    by_sev = {s: 0 for s in SEV_ORDER}
    for e in evs:
        by_sev[e.get("severity", "info")] = by_sev.get(e.get("severity", "info"), 0) + 1
    crit_high = by_sev.get("critical", 0) + by_sev.get("high", 0)
    kev_recent = []
    for e in evs:
        if e.get("source") == "kev" and len(kev_recent) < 12:
            m = e.get("meta") or {}
            kev_recent.append({"cve": m.get("cve") or "", "vendor": m.get("vendor") or "", "product": m.get("product") or "",
                               "date": (e.get("published") or "")[:10], "ransomware": bool(m.get("ransomware"))})
    rank = {s: len(SEV_ORDER) - i for i, s in enumerate(SEV_ORDER)}
    top_evs = sorted(evs, key=lambda e: (rank.get(e.get("severity"), 0), e.get("published") or ""), reverse=True)[:12]
    top_events = [{"title": e.get("title"), "source": e.get("source_name"), "severity": e.get("severity"),
                   "published": (e.get("published") or "")[:19], "url": e.get("url")} for e in top_evs]
    summary = intel.summary()
    top_countries = [{"code": c["code"], "name": c["name"], "count": c["count"]} for c in summary.get("top_countries", [])[:12]]
    feed_status = []
    for f in intel.feed_list():
        detail = f["description"]
        if f["status"] == "needs_key":
            detail = "Needs a free API key in Settings."
        elif f["status"] == "error" and f.get("error"):
            detail = "Last refresh failed: " + str(f["error"])[:160]
        elif f["status"] == "never":
            detail = "Not fetched yet."
        elif f.get("item_count"):
            detail = f"{f['item_count']} item(s) cached. {f['description']}"
        feed_status.append({"name": f["name"], "status": f["status"], "last_updated": f.get("fetched_at") or "never", "detail": detail[:240]})
    threats = {"days": days, "events": len(evs), "critical_or_high": crit_high, "counts_by_severity": by_sev,
               "top_countries": top_countries, "recent_kev": kev_recent, "top_events": top_events, "feed_status": feed_status}

    guard = store.guard_stats()
    guard_out = {"checks": guard.get("checks", 0), "allowed": guard.get("allowed", 0), "flagged": guard.get("flagged", 0),
                 "blocked": guard.get("blocked", 0), "categories": guard.get("categories", [])}

    # recommendations: from top open alerts (advice), then defaults
    recs = []
    for a in alerts:
        if a.get("status") == "resolved":
            continue
        adv = (a.get("advice") or "").strip()
        if adv and adv not in recs and len(adv) > 12:
            recs.append(adv)
        if len(recs) >= 4:
            break
    for d in DEFAULT_RECOMMENDATIONS:
        if d not in recs:
            recs.append(d)
        if len(recs) >= 6:
            break

    risk = _risk_label(sev)
    report = {
        "title": "Sable Security Report",
        "generated_at": now_iso(),
        "host": __import__("platform").node() or "this device",
        "period": (f"Last {days} days" if days else "All time"),
        "summary": {"risk": risk, "total_open": counts["active_total"], "total_resolved": counts["resolved_total"],
                    "open_alerts": sev, "headline": _headline(sev, counts["active_total"], threats, days or 365), "notes": []},
        "alerts": alerts, "scans": scans, "threats": threats, "ai_guard": guard_out,
        "sources": SOURCES, "recommendations": recs, "limitations": LIMITATIONS,
        "app": {"name": "Sable", "version": __version__},
    }
    return report


def build_markdown(store, intel, days=7, include_resolved=True) -> str:
    return render_markdown(build_report(store, intel, days=days, include_resolved=include_resolved))


def build_pdf(store, intel, days=7, include_resolved=True) -> bytes:
    md = build_markdown(store, intel, days=days, include_resolved=include_resolved)
    return markdown_to_pdf(md, title="Sable Security Report")
