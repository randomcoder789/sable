"""Sable Australian focus - contacts, guides, privacy advice, local threat context and report drafts.

Data lives in sable/rules/australia.json (curated December 2026). Live Australian items come from
the intel feeds already cached in Sable; Australian government feeds could not be fetched
automatically when this was built, so official links are provided for the user to open.
"""
from __future__ import annotations

import json
import platform
from pathlib import Path

from . import autoresponse, evidence
from .util import json_load, now_iso, sha1_short, truncate, utc_now

AU_FILE = Path(__file__).resolve().parent / "rules" / "australia.json"
STATES = ["NSW", "VIC", "QLD", "WA", "SA", "TAS", "NT", "ACT"]


def load() -> dict:
    data = json_load(AU_FILE, {}) or {}
    if not isinstance(data, dict):
        data = {}
    return data


def contacts() -> list:
    return load().get("contacts", [])


def contact_map() -> dict:
    return {c["id"]: c for c in contacts() if c.get("id")}


def guide(guide_id: str) -> dict | None:
    data = load()
    g = next((x for x in data.get("guides", []) if x.get("id") == guide_id), None)
    if not g:
        return None
    cmap = contact_map()
    out = dict(g)
    out["contacts"] = [cmap[i] for i in (g.get("links") or []) if i in cmap]
    return out


def au_events(intel, limit: int = 12) -> list:
    """Australian-related items already in Sable's intel cache (incidents, advisories, local news)."""
    if intel is None:
        return []
    events = (getattr(intel, "_index", {}) or {}).get("events", []) or []
    out = []
    seen = set()
    for e in events:
        hay = " ".join([str(e.get("title") or ""), str(e.get("summary") or ""), " ".join(e.get("tags") or [])]).lower()
        countries = e.get("countries") or []
        if "AU" in countries or "australia" in hay or "australian" in hay or any(w in hay for w in ("woolworths", "everyday rewards", "scamwatch", "acsc", "mygov", "idcare", "reportcyber")):
            eid = e.get("id")
            if eid in seen:
                continue
            seen.add(eid)
            out.append({"id": eid, "title": truncate(e.get("title"), 160), "summary": truncate(e.get("summary"), 260),
                        "url": e.get("url"), "source_name": e.get("source_name"), "published": e.get("published"),
                        "severity": e.get("severity"), "countries": countries, "type": e.get("type")})
    order = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    out.sort(key=lambda e: (e.get("published") or "", order.get(e.get("severity"), 0)), reverse=True)
    return out[:limit]


def overview(store=None, intel=None) -> dict:
    data = load()
    live_events = au_events(intel, limit=12)
    alerts = []
    if store is not None:
        try:
            alerts = [{"id": a["id"], "title": a["title"], "severity": a["severity"], "module": a["module"], "created_at": a["created_at"]}
                      for a in store.list_alerts(limit=8, status="active").get("items", [])]
        except Exception:
            alerts = []
    note = ("Live Australian items come from Sable's threat feeds and local alerts. The ACSC, Scamwatch and OAIC websites "
            "could not be fetched automatically from this machine when built, so the official links below open in your browser.")
    return {
        "checked_at": now_iso(), "contacts": data.get("contacts", []), "police": data.get("police", []),
        "guides": data.get("guides", []), "privacy": data.get("privacy", {}), "context": data.get("context", {}),
        "emergency": data.get("emergency", []), "sources": data.get("sources", []), "notice": data.get("notice", ""),
        "live": {"events": live_events, "alerts": alerts, "note": note, "events_total": len(live_events)},
    }


def report_draft(store, data_dir=None, state: str = "", incident_type: str = "", victim_name: str = "", notes: str = "") -> dict:
    """Build a plain-English draft report the user can paste into ReportCyber or send to police."""
    data = load()
    today = now_iso()[:10]
    state = (state or "").strip().upper()
    police = next((p for p in data.get("police", []) if p.get("state") == state), None)
    alerts = []
    try:
        alerts = store.list_alerts(limit=12, status="active").get("items", [])
    except Exception:
        alerts = []
    if not alerts:
        try:
            alerts = store.list_alerts(limit=8, status="all").get("items", [])
        except Exception:
            alerts = []
    blocks = autoresponse.list_blocks(store)
    quarantine = autoresponse.list_quarantine(store)
    locked = store.kv_get("locked_accounts", []) or []
    chain = evidence.verify_chain(data_dir) if data_dir else None
    ips, users = [], []
    for a in alerts:
        extra = ((a.get("details") or {}).get("extra") or {})
        ind = extra.get("indicators") if isinstance(extra.get("indicators"), dict) else {}
        for ip in ind.get("ips") or []:
            if ip not in ips:
                ips.append(ip)
        for u in ind.get("users") or []:
            if u not in users:
                users.append(u)
    for b in blocks:
        if b.get("ip") and b["ip"] not in ips:
            ips.append(b["ip"])
    cmap = contact_map()
    rc = cmap.get("reportcyber", {})
    sw = cmap.get("scamwatch", {})
    idc = cmap.get("idcare", {})
    lines = []
    A = lines.append
    A("# Cyber incident report - DRAFT")
    A("")
    A(f"Draft prepared: {today} (Australia) using Sable {platform.system()} defensive tools.")
    A("This is a draft. Check every fact, date and amount before you send it. ReportCyber and your bank need accurate details.")
    A("")
    A("## 1. Who is reporting")
    A(f"- Name of victim / business: {victim_name.strip() or '[your name or business name]'}")
    A(f"- State or territory: {state if state in STATES else '[state or territory]'}")
    A("- Best contact: [phone] / [email]")
    A("")
    A("## 2. What happened")
    if incident_type.strip():
        A(f"- Type of incident: {incident_type.strip()}")
    else:
        A("- Type of incident: [for example: data leak, scam message, stolen money, hacked account, ransomware]")
    if notes.strip():
        A("- Details: " + notes.strip().replace("\n", " ")[:900])
    else:
        A("- Details: [date and time you noticed it, what you saw, what you clicked or sent, how much money is involved]")
    A("")
    A("## 3. Alerts recorded by Sable")
    if alerts:
        for a in alerts[:10]:
            A(f"- [{a.get('severity', 'info')}] {truncate(a.get('title'), 140)} ({a.get('module')}, {(a.get('created_at') or '')[:16].replace('T', ' ')}, alert #{a.get('id')})")
    else:
        A("- No Sable alerts are recorded yet. Add what you observed in your own words.")
    A("")
    A("## 4. Indicators seen")
    A("- IP addresses: " + (", ".join(ips[:20]) if ips else "none recorded"))
    A("- Account names involved: " + (", ".join(users[:12]) if users else "none recorded"))
    A("- Blocked IPs in Sable: " + (", ".join(b["ip"] for b in blocks[:20]) if blocks else "none"))
    A("- Phone numbers, emails, bank accounts or wallet addresses used by the scammer: [add here]")
    A("")
    A("## 5. Actions already taken")
    A(f"- IP addresses blocked: {len(blocks)}" + (f" ({', '.join(b['ip'] for b in blocks[:6])})" if blocks else ""))
    A(f"- Accounts locked in Sable: {len(locked)}" + (f" ({', '.join(x.get('account', '') for x in locked[:6])})" if locked else ""))
    A(f"- Files quarantined: {len(quarantine)}" + (f" ({', '.join(Path(q.get('stored', '')).name for q in quarantine[:4])})" if quarantine else ""))
    if chain:
        A(f"- Evidence chain: {chain.get('entries', 0)} entries, head {str(chain.get('head'))[:24]}..., verified: {'yes' if chain.get('ok') else 'NO - check the chain'}")
    A("- Bank contacted: [yes/no, date, reference]")
    A("- Passwords changed and two-factor authentication turned on: [yes/no]")
    A("- Evidence bundle exported from Sable: [yes/no, filename]")
    A("")
    A("## 6. What I am asking for")
    A("- [ ] Help recovering money or stopping a transaction")
    A("- [ ] Investigation of the account, phone number or website used")
    A("- [ ] Advice on identity protection")
    A("")
    A("## 7. Where to send this report")
    A(f"- ReportCyber (ASD/ACSC): {rc.get('url', 'https://www.cyber.gov.au/report-and-recover/report')} - phone {rc.get('phone', '1300 292 371')} (24/7)")
    A(f"- Scamwatch (ACCC): {sw.get('url', 'https://scamwatch.gov.au/report-a-scam')} - email {sw.get('email', 'ScamwatchInterimReporting@accc.gov.au')} while online forms are closed (reported closed noon 24 Dec 2026 to noon 4 Jan 2027)")
    A(f"- IDCARE: {idc.get('phone', '1800 595 160')} ({idc.get('hours', 'Mon-Fri 7am-7pm AEST')}) - {idc.get('url', 'https://www.idcare.org/contact')}")
    if police:
        A(f"- {police.get('name')}: {police.get('url')}")
    else:
        A("- State or territory police: choose your state on Sable's Australia page. Non-emergency 131 444; emergency 000.")
    A("")
    A("## 8. Attachments checklist")
    A("- [ ] Screenshots of messages, emails, call logs or bank transactions")
    A("- [ ] Sable evidence bundle (ZIP) from the Alerts page (Evidence tab)")
    A("- [ ] Bank or card statements showing the loss")
    A("- [ ] Copies of any messages you sent to the scammer (do not send identity documents unless asked)")
    A("")
    A("_Draft only. Sable did not contact anyone. Send this report yourself through the official channels above._")
    text = "\n".join(lines)
    return {
        "created_at": now_iso(), "draft_id": sha1_short(today, victim_name, incident_type, len(alerts))[:10],
        "text": text, "chars": len(text), "counts": {"alerts": len(alerts), "blocked_ips": len(blocks), "locked_accounts": len(locked),
                                                      "quarantined_files": len(quarantine),
                                                      "chain_entries": (chain or {}).get("entries", 0)},
        "note": "Draft only. Check every fact and send it yourself. In an emergency call 000.",
    }


# =====================================================================
# Self-test
# =====================================================================
def selftest() -> dict:
    from .store import Store
    import tempfile
    checks = []

    def chk(name, fn):
        try:
            ok, detail = fn()
            checks.append({"name": name, "ok": bool(ok), "detail": truncate(detail, 200)})
        except Exception as exc:  # noqa: BLE001
            checks.append({"name": name, "ok": False, "detail": f"{type(exc).__name__}: {truncate(str(exc), 160)}"})

    data = load()

    def t_contacts():
        ids = {c["id"] for c in data.get("contacts", [])}
        need = {"reportcyber", "acsc", "idcare", "scamwatch", "oaic", "esafety"}
        urls_ok = all(str(c.get("url", "")).startswith("https://") for c in data.get("contacts", []))
        numbers = " ".join(str(c.get("phone") or "") for c in data.get("contacts", []))
        return need.issubset(ids) and urls_ok and "1300 292 371" in numbers and "1800 595 160" in numbers, f"contacts={sorted(ids)}"

    chk("one-click contacts for ReportCyber, ACSC, IDCARE, Scamwatch, OAIC", t_contacts)

    def t_police():
        states = {p.get("state") for p in data.get("police", [])}
        return set(STATES).issubset(states) and all(str(p.get("url", "")).startswith("http") for p in data.get("police", [])), f"states={sorted(states)}"

    chk("state and territory police links (8 jurisdictions)", t_police)

    def t_guides():
        guides = data.get("guides", [])
        ids = {g["id"] for g in guides}
        need = {"data_leak", "scam_message", "money_stolen", "ransomware", "identity", "ai_voice_clone"}
        cmap = contact_map()
        links_ok = all(i in cmap for g in guides for i in (g.get("links") or []))
        steps_ok = all(len(g.get("steps") or []) >= 4 for g in guides)
        return need.issubset(ids) and links_ok and steps_ok, f"{len(guides)} guides"

    chk("step guides cover leaks, scams, money, ransomware, identity, voice clones", t_guides)

    def t_privacy():
        types = {t["id"] for t in data.get("privacy", {}).get("data_types", [])}
        need = {"name", "address", "dob", "loyalty", "contact", "credentials", "bank", "id_docs"}
        return need.issubset(types) and all(len(t.get("actions") or []) >= 2 for t in data["privacy"]["data_types"]), f"data types={sorted(types)}"

    chk("privacy guidance covers names, addresses, DOB and loyalty numbers", t_privacy)

    def t_context():
        facts = data.get("context", {}).get("facts", [])
        wool = next((f for f in facts if f.get("id") == "woolworths-2026"), None)
        if not wool:
            return False, "Woolworths fact missing"
        hay = (wool.get("summary", "") + " " + " ".join(wool.get("points", []))).lower()
        ok = ("14 million" in hay) and ("everyday rewards" in hay) and ("password" in hay) and len(wool.get("sources") or []) >= 4
        return ok, f"{len(facts)} facts; woolworths sources={len(wool.get('sources') or [])}"

    chk("Australian threat context includes the Dec 2026 Woolworths breach facts", t_context)

    def t_draft():
        with tempfile.TemporaryDirectory(prefix="sable-au-") as tmp:
            st = Store(tmp)
            st.add_alert("high", "Large outbound data transfer", "Advanced Detection", summary="test", evidence="x",
                         details={"advice": "x", "extra": {"category": "data_theft", "indicators": {"ips": ["45.33.32.220"], "users": ["eve"]}}},
                         dedupe_key="au|test")
            d = report_draft(st, data_dir=tmp, state="NSW", incident_type="Data leak", victim_name="Test User", notes="Test notes")
            text = d.get("text", "")
            need = ["DRAFT", "ReportCyber", "Scamwatch", "IDCARE", "NSW Police", "45.33.32.220", "Evidence chain", "Test User"]
            ok = all(n in text for n in need) and d["counts"]["alerts"] >= 1
            return ok, f"{d['chars']} chars, counts={d['counts']}"

    chk("one-click report draft includes contacts and alert indicators", t_draft)

    def t_live():
        with tempfile.TemporaryDirectory(prefix="sable-au2-") as tmp:
            st = Store(tmp)
            fake = type("I", (), {"_index": {"events": [
                {"id": "thn:x", "title": "Woolworths scam emails warning", "summary": "Everyday Rewards customers warned", "countries": ["AU"], "published": "2026-12-11T00:00:00Z", "severity": "high", "source_name": "The Hacker News", "url": "https://example.invalid/x"},
                {"id": "nvd:y", "title": "Unrelated router bug", "summary": "Somewhere else", "countries": ["US"], "published": "2026-12-11T00:00:00Z", "severity": "medium", "source_name": "NVD", "url": "https://example.invalid/y"},
            ]}})()
            o = overview(st, fake)
            ev = o["live"]["events"]
            return len(ev) == 1 and ev[0]["id"] == "thn:x" and "safety" not in o, f"AU events={len(ev)}"

    chk("local Australian incidents surface from the intel cache", t_live)

    passed = sum(1 for c in checks if c["ok"])
    return {"name": "Australian Focus", "ok": passed == len(checks), "passed": passed, "total": len(checks),
            "checks": checks, "summary": f"{passed}/{len(checks)} Australian focus checks passed"}
