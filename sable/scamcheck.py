"""Sable scam message checker - AI-written scams, fake support, fake loyalty rewards and voice-clone scripts.

Passive text analysis only. Works offline. Used by the AI Shield "Scam & voice" tab and
(optionally) combined with sable.phishing.check_message.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from .util import now_iso, truncate

RULES_DIR = Path(__file__).resolve().parent / "rules"
SAMPLES_FILE = RULES_DIR / "scam_samples.json"
FLAG_AT = 30

AUTH_WORDS = (
    r"wallet|bank|account|payment|card|payroll|invoice|billing|parcel|delivery|password|pin|code|login|"
    r"mygov|medicare|ato|tax|insurance|superannuation|centrelink|reward|points|gift|voucher|refund|prize|"
    r"subscription|membership|support|security|verify|confirm|update|unlock|suspend|urgent|expire|claim|fee"
)
LOYALTY_BRANDS = (
    r"everyday rewards|woolworths|big w|bws|coles|flybuys|dan murphy'?s?|myer|qantas frequent flyer|"
    r"frequent flyer|loyalty (program|points|card|account)|reward points|rewards card"
)

# (id, label, weight, patterns, require_any)
GROUPS = [
    ("fake_rewards", "Fake loyalty or rewards message (points, e-gift cards, small release fees)", 32, [
        r"\b(points?|rewards?)\b[^.\n]{0,40}\b(expire|expiring|expired|unused|forfeited|waiting|ready to redeem|about to be)\b",
        r"\b(claim|redeem|unlock|release|activate)\s+(your\s+)?(reward|rewards|points|gift|e-?gift|voucher|bonus|premium offer)\b",
        r"\byou have\s+(a\s+)?(reward|gift|voucher|bonus)\s+(waiting|ready)\b",
        r"\bcomplete\s+(a\s+)?(short|quick|brief)?\s*survey\b[^.\n]{0,60}\b(claim|reward|gift|voucher|points)\b",
        r"\bpay\s+(a\s+)?\$?\d+(\.\d\d)?\s*[^.\n]{0,30}\b(to\s+)?(release|unlock|claim|receive|activate)\b[^.\n]{0,30}\b(reward|gift|points|voucher|card)\b",
        r"\b(gift card|e-?gift|voucher)\b[^.\n]{0,50}\b(expire|expiring|waiting to be claimed|release fee|claim now)\b",
        r"\b(release|verification|redelivery|handling|activation)\s+fee\b[^.\n]{0,50}\b(gift|reward|voucher|points|card)\b",
        r"\b(woolworths|coles|everyday rewards|flybuys)\b[^.\n]{0,80}\b(gift card|voucher|points expire|claim your|survey)\b",
    ], [LOYALTY_BRANDS + r"|reward points|\$\d+\s*(e-?gift|gift card|voucher)"], {
        "tip": "Woolworths and Everyday Rewards do not ask for payment or banking details to release points or gift cards. Open the official app instead of a link in the message.",
    }),
    ("fake_support", "Fake tech or customer support message", 30, [
        r"\b(microsoft|apple|windows|google|amazon|telstra|optus|nbn|woolworths|coles|mygov|services australia|medicare|ato|bank|paypal|aussie broadband|vodafone)\b[^.\n]{0,30}\b(tech\w*\s+|customer\s+|security\s+)?support\b[^.\n]{0,60}\b(found|detected|says|here|call|contact|urgent|compromised|infected|refund|suspended)\b",
        r"\b(your\s+)?(computer|device|phone|router|modem|internet|nbn connection|account)\s+(is|has been|was)\s+(infected|hacked|compromised|suspended|locked|compromised)\b[^.\n]{0,80}\b(call|support|verify|pay|install|remote|disconnect)\b",
        r"\b(we|technician|engineer|support agent)\s+(have\s+)?(detected|found)\s+(a\s+)?(virus|trojan|malware|spyware|error|suspicious activity)\s+on\s+your\b",
        r"\b(call|phone|ring)\s+(this|our|the)\s+(support\s+|helpline\s+|toll[- ]free\s+)?number\b",
        r"\b(allow|give|grant)\s+(us|me|them)\s+(remote|screen)\s+access\b",
        r"\b(refund|payment|compensation)\s+of\s+\$?\d[\d,]*[^.\n]{0,60}\b(bank|card)\s+(details|account)\b",
        r"\b(nbn|internet|phone line|service)\b[^.\n]{0,40}\b(will be|is being|has been)\s+(disconnected|cut off)\b",
    ], None, {
        "tip": "Real support teams do not cold-call about a virus, ask for remote access, or ask for gift cards. Hang up and call the number on your bill or official app.",
    }),
    ("remote_access", "Pushes remote-access software", 30, [
        r"\b(anydesk|teamviewer|ultraviewer|rustdesk|logmein|screen ?connect|splashtop|chrome remote desktop|remoting host|quick ?assist)\b",
        r"\b(remote\s+(access|support|desktop)\s+(software|tool|app|program|session))\b",
    ], [r"\b(install|download|open|allow|let\s+(us|me|them)\s+(in|connect)|grant|give\s+(us|me|them)\s+access|connect\s+to\s+your|run)\b"], {
        "tip": "Never install remote-access software because someone called or messaged you. Scammers use it to take over your banking.",
    }),
    ("voice_clone", "Voice-clone, deepfake or 'say yes' call indicators", 32, [
        r"\b(say|reply|answer)\s+['\"]?(yes|yeah|ok|okay|correct)['\"]?\b[^.\n]{0,40}\b(now|please|to (verify|confirm|continue|proceed))\b",
        r"\bcan you hear me\b",
        r"\brepeat after me\b",
        r"\b(read|speak)\s+(out\s+)?(the|this|that)\s+(code|phrase|numbers?|sentence)\b",
        r"\b(keep|stay)\s+(talking|on the line|on the phone)\b[^.\n]{0,50}\b(record|verify|clone|voice|confirm|officer|fraud)\b",
        r"\b(deepfake|voice ?clone|cloned voice|ai[- ]generated voice|synthetic voice|voice print|voiceprint)\b",
        r"\b(voice|audio)\s+(note|message|clip|recording|call)\b[^.\n]{0,120}\b(family|relative|son|daughter|grandson|granddaughter|nephew|niece|mum|dad|gran|nan|urgent|accident|arrested|hospital|bail|money|emergency)\b",
        r"\b(this is an? )?automated (call|message|voice)\b[^.\n]{0,80}\b(press|verify|confirm|fraud|bank|account)\b",
        r"\b(it'?s|this is)\s+(me|your (son|daughter|grandson|granddaughter|mum|dad))\b[^\n]{0,160}\b(i'?m in (trouble|hospital|jail|a crash)|arrest|accident|police|bail|need money|urgent|emergency)\b",
        r"\bmy voice (sounds|is) (different|strange|weird|bad)\b",
        r"\b(don'?t|do not)\s+tell\s+(mum|dad|anyone|mum or dad|the family|my (wife|husband|partner))\b",
        r"\b(i can'?t|can'?t)\s+(talk|stay on the phone)\s+(long|much|for long)\b",
    ], None, {
        "tip": "If a caller claims to be family in trouble and asks for money or secrecy, hang up and call that person back on a number you already know. Cloned voices only need a few seconds of audio. Agree a family safe word.",
    }),
    ("credential_request", "Asks for passwords, codes or personal details", 28, [
        r"\b(enter|confirm|provide|submit|update)\s+your\s+(account|identity|details|password|pin|bank(ing)? details|card details|billing details|medicare|mygov|tax file number|tfn|date of birth|dob|address)\b",
        r"\b(verify|confirm)\s+your\s+(account|identity|details|email|payment|membership|mygov|medicare|rewards?)\b",
        r"\b(read out|tell\s+(me|us)|reply with|send\s+(me|us)|forward)\s+(the\s+|your\s+)?(one[- ]time|verification|security|sms|4[- ]digit|6[- ]digit)?\s*(code|otp|pin)\b",
        r"\benter\s+(the\s+|your\s+)?(one[- ]time|verification|security|sms)?\s*(code|otp|pin)\s+(we|that we|i)\s+(sent|texted)\b",
        r"\b(we|i)\s+(need|require|must have)\s+your\s+(password|pin|code|bank details|card number|medicare number|dob|date of birth)\b",
        r"\b(confirm|verify)\s+your\s+(details|information)\s+(below|now|to\s+(unlock|claim|receive|release))\b",
        r"\bconfirm\s+your\s+(date of birth|dob|address|medicare|tfn|tax file number)\b",
    ], None, {
        "tip": "No government agency, bank, supermarket or telco will ask for your password or a one-time code by message or call. Use the official app.",
    }),
    ("payment_rail", "Pushes gift cards, crypto, bank transfers or small 'fees'", 26, [
        r"\b(gift ?cards?|e-?gift|itunes cards?|steam cards?|google play cards?|amazon cards?|vouchers?)\b",
        r"\b(bitcoin|btc|usdt|crypto(currency)?|monero|ethereum|wallet address)\b",
        r"\b(bank|wire)\s+transfer\b|\bpayid\b|\bbpay\b|\bwestern union\b|\bmoneygram\b",
        r"\$\d+(\.\d\d)?\s*(fee|charge|deposit|release fee|redelivery fee)\b",
    ], None, {
        "tip": "Gift cards, crypto and instant bank transfers cannot be reversed. Never pay to 'release' a prize, refund, parcel or reward.",
    }),
    ("urgency_threat", "Urgency or threats", 20, [
        r"\b(within|in)\s+(the\s+next\s+)?(24|48|12|2|3|6)\s*hours?\b",
        r"\b(account|service|membership|rewards?|card)\b[^.\n]{0,30}\b(will be|has been|is being|is)\s+(suspended|closed|locked|deactivated|restricted|cancelled|forfeited)\b",
        r"\b(service|internet|electricity|phone|gas)\b[^.\n]{0,30}\b(will be|is being|has been)\s+(disconnected|cut off)\b",
        r"\bfinal (notice|warning|reminder)\b",
        r"\bact (now|immediately|today)\b",
        r"\bavoid\s+(disconnection|suspension|closure|late fees?|losing)\b",
        r"\bexpires?\s+(today|tonight|in \d+ (hours?|minutes?))\b",
        r"\bfailure to\s+(respond|verify|pay|update|confirm)\b",
    ], None, {
        "tip": "Urgency is a tool to stop you checking. Slow down and verify through an official channel you look up yourself.",
    }),
    ("callback_number", "Pushes a phone call to a number in the message", 20, [
        r"\b04\d{2}\s?\d{3}\s?\d{3}\b",
        r"\+?61\s?4\d{2}\s?\d{3}\s?\d{3}\b",
        r"\b0[2-478]\s?\d{4}\s?\d{4}\b",
        r"\b(1300|1800)\s?\d{3}\s?\d{3}\b",
        r"\b13\s?\d{2}\s?\d{2}\b",
    ], [r"\b(call|phone|ring|contact|speak to|talk to|dial)\b"], {
        "tip": "Do not call numbers printed in unexpected messages. Call the number on your card, bill or official website.",
    }),
    ("ai_generated_style", "AI-style scam writing patterns", 18, [
        r"\bi hope this (message|email|notification|sms) finds you well\b",
        r"\bi am writing to (inform|notify|remind|advise|let you know)\b",
        r"\bplease (be advised|note) that\b",
        r"\bkindly\s+(verify|provide|confirm|update|note|reply|complete)\b",
        r"\bdear\s+(valued\s+)?(customer|member|client|user|account holder|policyholder)\b",
        r"\bthis is a (final|formal|official|important) (notice|communication|notification)\b",
        r"\b(rest assured|at your earliest convenience|do not hesitate to (contact|reach out))\b",
        r"\b(as an ai|as an automated (assistant|system)|i understand your concern)\b",
    ], [r"\b(" + AUTH_WORDS + r")\b"], {
        "tip": "AI tools let scammers write fluent, personalised messages at scale. Good grammar is no longer a sign of a genuine message.",
    }),
]


def _compile_groups():
    out = []
    for gid, label, weight, pats, reqs, meta in GROUPS:
        out.append((gid, label, weight, [re.compile(p, re.I) for p in pats],
                    [re.compile(p, re.I) for p in reqs] if reqs else None, meta))
    return out


_GROUP_RES = _compile_groups()
_SAMPLES_CACHE = None


def load_samples(force: bool = False) -> list:
    global _SAMPLES_CACHE
    if _SAMPLES_CACHE is None or force:
        try:
            with open(SAMPLES_FILE, "r", encoding="utf-8") as f:
                _SAMPLES_CACHE = json.load(f).get("samples", [])
        except Exception:
            _SAMPLES_CACHE = []
    return _SAMPLES_CACHE


def _ai_style(text: str) -> dict:
    """Optional AI-writing style estimate from sable.ai_media (works offline)."""
    try:
        from . import ai_media
        if len(text) < 40:
            return {"checked": False, "score": 0, "label": "Text too short", "summary": "", "low_reliability": True}
        r = ai_media.analyze_ai_text(text)
        return {"checked": True, "score": r.get("score", 0), "label": r.get("label", ""), "summary": r.get("summary", ""),
                "low_reliability": bool(r.get("low_reliability", False))}
    except Exception:
        return {"checked": False, "score": 0, "label": "AI style check unavailable", "summary": "", "low_reliability": True}


def _advice(verdict: str) -> list:
    base = [
        "Do not reply, call the number in the message, or click links. Open the organisation's official app or type its web address yourself.",
        "Never read out a one-time code, install remote-access software for a caller, or pay a 'release fee' with a gift card or bank transfer.",
        "Woolworths and Everyday Rewards say they will never call or message you asking for your password or banking details.",
        "If you already sent money or personal details, contact your bank now using the number on your card, then report it to ReportCyber and Scamwatch.",
    ]
    if verdict != "low":
        base.append("Voice-clone scam? Hang up, call the person back on a number you already know, and use a family safe word.")
    return base


def analyze(text: str) -> dict:
    """Check one message or call script for scam signs. Returns score 0-100 and a verdict."""
    text = (text or "").strip()
    checked_at = now_iso()
    if not text:
        return {"error": "Paste a message, email, SMS or call script to check.", "checked_at": checked_at}
    if len(text) > 60000:
        text = text[:60000]
    groups, flags = [], []
    score = 0
    for gid, label, weight, pats, reqs, meta in _GROUP_RES:
        hits = []
        for rx in pats:
            for m in rx.finditer(text):
                ev = truncate(m.group(0), 90)
                if ev.lower() not in [h.lower() for h in hits]:
                    hits.append(ev)
        if not hits:
            continue
        if reqs:
            ctx = []
            for rx in reqs:
                for m in rx.finditer(text):
                    ev = truncate(m.group(0), 60)
                    if ev.lower() not in [c.lower() for c in ctx]:
                        ctx.append(ev)
            if not ctx:
                continue
            hits = (hits[:3] + ["context: " + ctx[0]])[:4]
        groups.append({"id": gid, "label": label, "weight": weight, "matches": hits[:4], "tip": meta.get("tip", "")})
        score += weight
        for h in hits[:2]:
            flags.append({"label": label, "evidence": h})
    ai_text = _ai_style(text)
    if not any(g["id"] == "ai_generated_style" for g in groups) and ai_text.get("score", 0) >= 55:
        groups.append({"id": "ai_written", "label": "AI-style writing patterns (from AI Text Check)", "weight": 18,
                       "matches": [f"AI-style writing score {ai_text['score']}/100"], "tip": "Polished AI-style writing is common in mass scam messages."})
        flags.append({"label": "AI-style writing patterns", "evidence": f"AI style score {ai_text['score']}/100"})
        score += 18
    score = min(100, int(score))
    if score >= 55:
        verdict, label = "likely_scam", "Likely scam or fake message"
    elif score >= FLAG_AT:
        verdict, label = "suspicious", "Suspicious - possible scam"
    else:
        verdict, label = "low", "No strong scam signs"
    if verdict == "likely_scam":
        top = ", ".join(g["label"].lower() for g in sorted(groups, key=lambda g: -g["weight"])[:2])
        summary = f"Likely scam ({score}/100): {top}." if top else f"Likely scam ({score}/100)."
    elif verdict == "suspicious":
        top = ", ".join(g["label"].lower() for g in sorted(groups, key=lambda g: -g["weight"])[:2])
        summary = f"Suspicious ({score}/100): {top}. Verify before you act." if top else f"Suspicious ({score}/100)."
    else:
        summary = f"No strong scam signs ({score}/100). Pattern checks can still miss new scams."
    return {
        "input_excerpt": truncate(text, 160), "checked_at": checked_at, "score": score, "verdict": verdict, "label": label,
        "summary": summary, "groups": groups, "flags": flags[:14], "ai_text": ai_text,
        "advice": _advice(verdict),
        "note": "Passive text check. It does not open links. Scam messages change often; a low score is not proof that a message is safe.",
    }


def selftest() -> dict:
    samples = load_samples()
    results = []
    passed = 0
    for s in samples:
        res = analyze(s.get("text") or "")
        got_groups = {g["id"] for g in res.get("groups", [])}
        exp_groups = set(s.get("expect_groups") or [])
        if s.get("expected") == "benign":
            ok = res.get("verdict") == "low"
        else:
            ok = res.get("verdict") in ("suspicious", "likely_scam") and exp_groups.issubset(got_groups)
        results.append({"id": s.get("id"), "name": s.get("name"), "expected": s.get("expected"), "ok": ok,
                        "verdict": res.get("verdict"), "score": res.get("score"), "groups": sorted(got_groups),
                        "expected_groups": sorted(exp_groups)})
        if ok:
            passed += 1
    attacks = [r for r in results if r["expected"] != "benign"]
    benign = [r for r in results if r["expected"] == "benign"]
    a_ok = sum(1 for r in attacks if r["ok"])
    b_ok = sum(1 for r in benign if r["ok"])
    return {"name": "Scam & Voice Check", "ok": passed == len(results) and len(results) > 0, "passed": passed, "total": len(results),
            "attacks_ok": a_ok, "attacks": len(attacks), "benign_ok": b_ok, "benign": len(benign),
            "summary": f"{a_ok}/{len(attacks)} scam samples flagged with the right signs, {b_ok}/{len(benign)} benign messages left alone",
            "results": results}
