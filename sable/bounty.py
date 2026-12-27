"""Bug bounty core: program data, scope guard, report drafts and platform clients.

Platforms:
  * HackerOne Hacker API (HTTP Basic username + personal API token), public mirror fallback.
  * Bugcrowd Hacker API (researcher token, JSON), public program mirror and Crowdstream fallback.

Everything here is read-only: Sable pulls program data and writes local findings/drafts. It never submits a report.
"""
from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import time
import urllib.parse
from pathlib import Path

from . import __version__
from .util import env_locked, env_or_setting, http_request, now_iso, sha1_short, truncate

PLATFORMS = ("hackerone", "bugcrowd", "custom")
PLATFORM_LABEL = {"hackerone": "HackerOne", "bugcrowd": "Bugcrowd", "custom": "Custom"}
H1_API = "https://api.hackerone.com/v1"
H1_PUBLIC_MIRROR = "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/hackerone_data.json"
BC_PUBLIC_MIRROR = "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/bugcrowd_data.json"
BC_API_BASES = {"us": "https://hacker-api.bugcrowd.com", "eu": "https://hacker-api.eu.bugcrowd.net"}
BC_CROWDSTREAM = "https://bugcrowd.com/crowdstream.json"

DEFAULT_LIMITS = {"max_targets": 20, "concurrency": 4, "rps": 2.0, "max_requests": 300, "timeout": 8, "max_bytes": 400_000}
HARD_LIMITS = {"max_targets": 40, "concurrency": 8, "rps": 5.0, "max_requests": 1500, "timeout": 15}

# Phrases that show a program forbids automated scanning. Kept narrow to avoid false bans.
_AUTO_BAN_PATTERNS = [
    r"\bno\s+automated\s+(?:vulnerability\s+)?(?:scan\w*|tools?|scanners?|testing|attacks?|probes?)\b",
    r"\bautomated\s+(?:vulnerability\s+)?(?:scan\w*|tools?|scanners?|testing|attacks?|probes?)\s+(?:is|are)\s+(?:strictly\s+)?(?:not\s+(?:allowed|permitted|authori[sz]ed)|prohibited|forbidden|banned)\b",
    r"\b(?:do\s+not|don't|must\s+not|never|should\s+not|may\s+not)\s+(?:use|run|perform|conduct|deploy|execute)\s+(?:any\s+)?(?:automated|automatic)\s+(?:vulnerability\s+)?(?:scan\w*|tools?|testing|attacks?|probes?|requests?)\b",
    r"\b(?:do\s+not|don't|must\s+not|never|should\s+not|may\s+not)\s+(?:use|run|deploy|execute)\s+(?:automated\s+)?(?:scanners?|scanning\s+tools?|automated\s+tools?)\b",
    r"\b(?:prohibits?|forbids?|bans?|disallows?)\s+(?:the\s+use\s+of\s+)?automated\s+(?:scan\w*|tools?|testing|attacks?)\b",
    r"\bautomated\s+(?:scanning|testing|tools?|scanners?|attacks?)\s+(?:is|are)\s+(?:not\s+permitted|prohibited|forbidden|banned|disallowed)\b",
    r"\bno\s+(?:active\s+)?scanning\s+(?:of|against)\b",
    r"\bscanning\s+tools?\s+(?:is|are)\s+(?:not\s+allowed|prohibited|forbidden|banned)\b",
]
_RATE_RE = re.compile(r"(?i)(\d{1,3})\s*(?:requests?|req)\s*(?:per|/|every)\s*(second|sec|s|minute|min)\b")
_MONEY_RE = re.compile(r"\$\s?([0-9][0-9,]{1,9})\s*(?:-|–|—|to)\s*\$\s?([0-9][0-9,]{1,9})")
_UPTO_RE = re.compile(r"(?i)up\s+to\s+\$\s?([0-9][0-9,]{1,9})")
_DOMAIN_RE = re.compile(r"(?i)(?<![@\w.-])(\*\.)?([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)")
_URL_RE = re.compile(r"https?://[^\s)\]>\"'`,;]+")
_NON_WEB_TYPES = {"ANDROID", "IOS", "GOOGLE_PLAY_APP_ID", "APPLE_STORE_APP_ID", "HARDWARE", "AI_MODEL", "SOURCE_CODE",
                  "DOWNLOADABLE_EXECUTABLES", "DEVICE", "MOBILE", "ANDROID_APP", "IOS_APP", "BINARY"}
_WEB_TYPES = {"URL", "DOMAIN", "WILDCARD", "IP_ADDRESS", "CIDR", "API", "WEBSITE", "IP", "HOST", "OTHER", "NETWORK"}
_SKIP_TLDS = {"example", "test", "invalid", "localhost", "local", "internal", "corp", "lan", "png", "jpg", "jpeg", "gif",
              "svg", "webp", "css", "js", "json", "html", "php", "asp", "aspx", "pdf", "zip", "gz", "ico", "woff", "woff2",
              "ttf", "eot", "mp4", "txt", "xml", "md", "py", "rb", "go", "sh", "exe", "dll", "apk", "ipa", "css", "scss"}


class BountyError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.message = message
        self.status = status


# =====================================================================
# Normalisation helpers
# =====================================================================
def _slug(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "-", str(value or "").strip()).strip("-.")[:80]


def norm_type(value) -> str:
    t = str(value or "").strip().upper().replace(" ", "_").replace("-", "_")
    aliases = {"WILDCARD": "WILDCARD", "DOMAIN": "DOMAIN", "URL": "URL", "IP_ADDRESS": "IP_ADDRESS", "IP": "IP_ADDRESS",
               "CIDR": "CIDR", "API": "API", "WEBSITE": "WEBSITE", "WEB": "WEBSITE", "ANDROID": "ANDROID", "IOS": "IOS",
               "OTHER": "OTHER", "HARDWARE": "HARDWARE", "AI_MODEL": "AI_MODEL", "SOURCE_CODE": "SOURCE_CODE",
               "DOWNLOADABLE_EXECUTABLES": "DOWNLOADABLE_EXECUTABLES", "GOOGLE_PLAY_APP_ID": "GOOGLE_PLAY_APP_ID",
               "APPLE_STORE_APP_ID": "APPLE_STORE_APP_ID", "APPLICATION": "OTHER", "MOBILE": "OTHER"}
    return aliases.get(t, t or "OTHER")


def infer_type(asset: str, fallback: str = "OTHER") -> str:
    a = str(asset or "").strip()
    if a.startswith("*.") or (a.startswith("https://*.") or a.startswith("http://*.")):
        return "WILDCARD"
    if "://" in a:
        return "URL"
    try:
        ipaddress.ip_address(a)
        return "IP_ADDRESS"
    except ValueError:
        pass
    if "/" in a:
        try:
            ipaddress.ip_network(a, strict=False)
            return "CIDR"
        except ValueError:
            pass
    if re.match(r"^[a-z0-9][a-z0-9.-]*\.[a-z]{2,}$", a, re.I):
        return "DOMAIN"
    return fallback


def make_scope_item(asset: str, asset_type: str | None = None, bounty=None, max_severity=None, instruction: str = "",
                    extra: dict | None = None) -> dict | None:
    a = str(asset or "").strip()
    if not a or len(a) > 400:
        return None
    t = norm_type(asset_type) if asset_type else infer_type(a)
    if t == "OTHER" or t == "UNKNOWN":
        t = infer_type(a, "OTHER")
    item = {"asset_type": t, "asset": a, "bounty": bool(bounty) if bounty is not None else None,
            "max_severity": (str(max_severity).lower() if max_severity else None), "instruction": truncate(instruction or "", 400)}
    if extra:
        item.update(extra)
    return item


# =====================================================================
# Policy text analysis
# =====================================================================
def clean_text(text) -> str:
    s = str(text or "")
    s = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", s)
    s = re.sub(r"(?s)<[^>]+>", " ", s)
    s = s.replace("&nbsp;", " ").replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">").replace("&#39;", "'").replace("&quot;", '"')
    s = re.sub(r"[ \t]+", " ", s)
    return s.strip()


def detect_automation_rules(text: str) -> dict:
    """Return {allowed, note, matched} by scanning program rules for an automated-scanning ban."""
    t = clean_text(text)
    for pat in _AUTO_BAN_PATTERNS:
        m = re.search(pat, t, re.I)
        if m:
            frag = truncate(m.group(0), 120)
            return {"allowed": False, "matched": frag, "note": "Program rules forbid automated scanning: \"" + frag + "\". Automated checks are skipped."}
    return {"allowed": True, "matched": "", "note": ""}


def parse_rate_limit(text: str) -> float | None:
    t = clean_text(text)
    best = None
    for m in _RATE_RE.finditer(t):
        n = float(m.group(1))
        unit = m.group(2).lower()
        rps = n if unit in ("second", "sec", "s") else n / 60.0
        if rps > 0 and (best is None or rps < best):
            best = rps
    if best is None:
        return None
    return max(0.1, min(5.0, round(best, 2)))


def parse_rewards(text: str) -> dict | None:
    t = clean_text(text)
    m = _MONEY_RE.search(t)
    if m:
        try:
            lo, hi = int(m.group(1).replace(",", "")), int(m.group(2).replace(",", ""))
            if 0 < lo <= hi:
                return {"min": lo, "max": hi, "currency": "USD"}
        except ValueError:
            pass
    m = _UPTO_RE.search(t)
    if m:
        try:
            hi = int(m.group(1).replace(",", ""))
            if hi > 0:
                return {"min": None, "max": hi, "currency": "USD"}
        except ValueError:
            pass
    return None


_HEADING_OUT = re.compile(r"(?i)^\s*(?:#{1,6}\s*)?(?:out[\s-]of[\s-]scope|not\s+in[\s-]scope|excluded(?:\s+assets?)?|exclusions?|do\s+not\s+test|don'?t\s+test|out\s+of\s+bounds)\b(.*)$")
_HEADING_ANY = re.compile(r"(?i)^\s*(?:#{1,6}\s*|[0-9]+[.)]\s*)?(in[\s-]of[\s-]?scope|in[\s-]scope|scope\b|rules\b|rewards?\b|bount(?:y|ies)\b|eligibility\b|program\s+description\b|focus\s+areas?\b|testing\s+rules?\b)")


def extract_exclusions(text: str) -> list:
    """Pull out-of-scope assets from policy or instruction text. Over-collecting is safe: the guard refuses more."""
    t = clean_text(text)
    found, seen = [], set()

    def add(asset: str):
        a = asset.strip().strip(".,;:")
        if not a or len(a) < 3 or len(a) > 200:
            return
        tld = a.lower().split(".")[-1]
        if tld in _SKIP_TLDS:
            return
        if a.lower().startswith("www.") and a.count(".") == 2 and tld in ("com", "org", "net") and " " in a:
            return
        key = a.lower()
        if key not in seen:
            seen.add(key)
            found.append(a)

    in_block = False
    for raw_line in t.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        hm = _HEADING_OUT.match(line)
        if hm:
            in_block = True
            rest = hm.group(1) or ""
            for u in _URL_RE.findall(rest):
                add(u)
            for m in _DOMAIN_RE.finditer(rest):
                add((m.group(1) or "") + m.group(2))
            continue
        if in_block:
            if _HEADING_ANY.match(line) and not _HEADING_OUT.match(line):
                in_block = False
                continue
            urls = _URL_RE.findall(line)
            for u in urls:
                add(u)
            for m in _DOMAIN_RE.finditer(_URL_RE.sub(" ", line)):
                cand = (m.group(1) or "") + m.group(2)
                if "." in cand and cand.split(".")[-1].lower() not in _SKIP_TLDS:
                    add(cand)
    return found


def extract_rules(text: str, limit: int = 12) -> list:
    t = clean_text(text)
    keep, out = [], []
    rx = re.compile(r"(?i)\b(do not|don't|must|not allowed|prohibited|forbidden|only|please|rate limit|automated|out of scope|excluded|never|avoid|require|responsible|disclos|safe harbor|focus|test)\b")
    for line in t.splitlines():
        line = re.sub(r"^[\s>*\-•\d.)]+", "", line).strip()
        if len(line) < 12:
            continue
        if rx.search(line) and line.lower() not in keep:
            keep.append(line.lower())
            out.append(truncate(line, 240))
        if len(out) >= limit:
            break
    if not out:
        for line in t.splitlines():
            line = line.strip()
            if len(line) >= 12 and line.lower() not in keep:
                keep.append(line.lower())
                out.append(truncate(line, 240))
            if len(out) >= 6:
                break
    return out


def finalize_program(program: dict) -> dict:
    """Fill derived fields: rule checks, exclusions from text, limits and reward range."""
    p = dict(program)
    p.setdefault("in_scope", [])
    p.setdefault("out_of_scope", [])
    p.setdefault("exclusions", [])
    p["platform"] = str(p.get("platform") or "custom").lower()
    p["handle"] = _slug(p.get("handle") or "")
    p["name"] = str(p.get("name") or p["handle"])[:200]
    policy_text = str(p.get("policy") or "")
    instructions = "\n".join(str(i.get("instruction") or "") for i in p["in_scope"] if isinstance(i, dict))
    all_text = "\n".join((policy_text, str(p.get("rules_text") or ""), instructions, " ".join(str(x) for x in p.get("exclusions") or [] if isinstance(x, str))))
    if not p.get("rules_known"):
        p["rules_known"] = bool(clean_text(all_text).strip())
    auto = detect_automation_rules(all_text)
    if p.get("automated_allowed") is False and not auto["matched"]:
        auto = {"allowed": False, "matched": "", "note": str(p.get("automated_note") or "Automated checks are turned off for this program.")}
    p["automated_allowed"] = bool(auto["allowed"])
    p["automated_note"] = auto["note"]
    p["rules"] = extract_rules(policy_text or str(p.get("rules_text") or "") or instructions)
    rl = parse_rate_limit(all_text)
    p["policy_max_rps"] = rl
    if not p.get("reward_range"):
        p["reward_range"] = parse_rewards(policy_text or str(p.get("rules_text") or ""))
    # Exclusions written inside policy/instruction text.
    seen = {str(x.get("asset") if isinstance(x, dict) else x).lower() for x in p["out_of_scope"] + p.get("exclusions", [])}
    for asset in extract_exclusions("\n".join([policy_text, str(p.get("rules_text") or ""), instructions])):
        if asset.lower() in seen:
            continue
        seen.add(asset.lower())
        t = infer_type(asset)
        item = make_scope_item(asset, t, instruction="Out of scope (from program rules)")
        if item:
            p["out_of_scope"].append(item)
    excl = []
    for x in p.get("exclusions") or []:
        val = (x.get("category") or x.get("details") or x.get("asset") or "") if isinstance(x, dict) else x
        if str(val).strip():
            excl.append(str(val)[:200])
    p["exclusions"] = excl
    return p


# =====================================================================
# Scope guard
# =====================================================================
def parse_target(target) -> dict | None:
    t = str(target or "").strip()
    if not t:
        return None
    if "://" not in t:
        t = ("http://" if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}(?::\d+)?(?:/|$)", t) or t.startswith("[") else "https://") + t.lstrip("/")
    try:
        u = urllib.parse.urlsplit(t)
        host = (u.hostname or "").lower().rstrip(".")
        port = u.port
    except ValueError:
        return None
    if u.scheme not in ("http", "https") or not host:
        return None
    if u.username or u.password:
        return None
    if not re.match(r"^[a-z0-9._:\-\[\]]+$", host):
        return None
    path = u.path or "/"
    netloc = u.netloc.lower()
    url = urllib.parse.urlunsplit((u.scheme, netloc, u.path or "/", u.query, ""))
    return {"url": url, "scheme": u.scheme, "host": host, "port": port, "path": path, "query": u.query}


def _wild_match(host: str, base: str) -> bool:
    """*.base covers subdomains only (not the bare apex)."""
    base = base.lower().strip(".")
    return host.endswith("." + base) and host != base


def match_entry(entry: dict, host: str, path: str) -> bool:
    """True when host/path falls under one scope entry (in-scope asset or exclusion)."""
    typ = norm_type(entry.get("asset_type"))
    raw = str(entry.get("asset") or "").strip()
    if not raw:
        return False
    if typ in ("GOOGLE_PLAY_APP_ID", "APPLE_STORE_APP_ID", "SOURCE_CODE", "DOWNLOADABLE_EXECUTABLES", "HARDWARE", "AI_MODEL"):
        return False
    path = path or "/"
    # CIDR
    if typ == "CIDR":
        try:
            ip = ipaddress.ip_address(host)
            return ip in ipaddress.ip_network(raw, strict=False)
        except ValueError:
            return False
    # URLs (including https://*.example.com/path)
    if "://" in raw:
        try:
            u = urllib.parse.urlsplit(raw)
            h = (u.hostname or "").lower().rstrip(".")
            upath = u.path or "/"
        except ValueError:
            return False
        if not h:
            return False
        if h.startswith("*."):
            if not _wild_match(host, h[2:]):
                return False
        elif host != h:
            return False
        if upath not in ("", "/"):
            base = upath.rstrip("/")
            if not (path == base or path.startswith(base + "/")):
                return False
        return True
    raw_host = raw.split("/", 1)[0].lower().rstrip(".")
    if raw_host.startswith("*."):
        return _wild_match(host, raw_host[2:])
    if typ == "WILDCARD":
        base = raw_host.lstrip(".")
        return host == base or host.endswith("." + base)
    if typ in ("IP_ADDRESS",):
        try:
            return ipaddress.ip_address(host) == ipaddress.ip_address(raw_host)
        except ValueError:
            return host == raw_host
    if typ == "DOMAIN":
        return host == raw_host
    if typ in ("URL", "API", "WEBSITE"):
        return host == raw_host
    # OTHER or unknown: try as a plain host
    if typ in _NON_WEB_TYPES:
        return False
    return host == raw_host


def scope_check(program: dict, target) -> dict:
    """Decide if target is inside the program's scope. Refusals carry a plain reason."""
    parsed = parse_target(target)
    name = program.get("name") or program.get("handle") or "this program"
    if not parsed:
        return {"allowed": False, "target": str(target or "")[:300], "host": "", "reason": "That is not a valid http(s) target.", "matched": None, "kind": "invalid"}
    host, path = parsed["host"], parsed["path"]
    for ex in program.get("out_of_scope") or []:
        if isinstance(ex, dict) and match_entry(ex, host, path):
            asset = ex.get("asset")
            return {"allowed": False, "target": parsed["url"], "host": host, "kind": "excluded", "matched": asset,
                    "reason": f"Out of scope: {asset} is excluded by {name}."}
    for item in program.get("in_scope") or []:
        if isinstance(item, dict) and item.get("eligible") is False:
            continue
        if isinstance(item, dict) and match_entry(item, host, path):
            return {"allowed": True, "target": parsed["url"], "host": host, "kind": "in_scope", "matched": item.get("asset"),
                    "reason": f"In scope: matches {item.get('asset')} ({item.get('asset_type')})."}
    return {"allowed": False, "target": parsed["url"], "host": host, "kind": "not_listed", "matched": None,
            "reason": f"Not in scope: {host} is not listed as an in-scope asset of {name}."}


def scan_blockers(program: dict) -> list:
    """Reasons the hunter must not run for this program (confirmation, automated ban, no scope)."""
    blockers = []
    if not program.get("confirmed_at"):
        blockers.append({"code": "confirm", "message": "Confirm you are allowed to test this program before the first scan."})
    if program.get("automated_allowed") is False:
        blockers.append({"code": "automated_banned", "message": program.get("automated_note") or "This program forbids automated scanning. Automated checks are skipped."})
    if not program.get("in_scope"):
        blockers.append({"code": "no_scope", "message": "No scope loaded yet. Load the program scope first."})
    return blockers


def is_web_asset(item: dict) -> bool:
    typ = norm_type(item.get("asset_type"))
    if typ in _NON_WEB_TYPES:
        return False
    raw = str(item.get("asset") or "").strip()
    if not raw:
        return False
    if "://" in raw:
        return True
    if typ in ("DOMAIN", "WILDCARD", "IP_ADDRESS", "API", "WEBSITE", "URL", "OTHER"):
        return True
    return False


def asset_to_target(item: dict) -> str | None:
    """Turn one in-scope asset into a concrete URL target, or None when it cannot be probed (wildcards, apps)."""
    typ = norm_type(item.get("asset_type"))
    raw = str(item.get("asset") or "").strip()
    if not raw or typ in _NON_WEB_TYPES:
        return None
    if "://" in raw:
        u = urllib.parse.urlsplit(raw)
        host = (u.hostname or "").lower()
        if host.startswith("*.") or "*" in host:
            return None
        p = parse_target(raw)
        return p["url"] if p else None
    if raw.startswith("*.") or "*" in raw:
        return None
    if typ == "CIDR" or "/" in raw:
        return None
    p = parse_target(raw)
    return p["url"] if p else None


def gather_targets(program: dict, extra=None, limit: int = 20) -> dict:
    """Collect concrete in-scope targets. Extra targets are scope-checked; refusals are reported, never scanned."""
    limit = max(1, min(HARD_LIMITS["max_targets"], int(limit or DEFAULT_LIMITS["max_targets"])))
    targets, seen, notes, refused = [], set(), [], []
    skipped_wild = 0
    for item in program.get("in_scope") or []:
        if not isinstance(item, dict):
            continue
        t = asset_to_target(item)
        if not t:
            typ = norm_type(item.get("asset_type"))
            raw = str(item.get("asset") or "")
            if "*" in raw or typ == "WILDCARD":
                skipped_wild += 1
            elif typ in _NON_WEB_TYPES:
                notes.append(f"{raw}: {typ} assets cannot be checked by Sable.")
            elif typ == "CIDR":
                notes.append(f"{raw}: CIDR range skipped. Add a URL in the extra targets box.")
            continue
        key = t.lower().rstrip("/")
        if key in seen:
            continue
        seen.add(key)
        targets.append(t)
        if len(targets) >= limit:
            notes.append(f"Limited to the first {limit} targets.")
            break
    if skipped_wild:
        notes.append(f"{skipped_wild} wildcard asset(s) are not enumerated. Add a full URL from the wildcard in extra targets.")
    for raw in (extra or []):
        raw = str(raw or "").strip()
        if not raw:
            continue
        chk = scope_check(program, raw)
        if not chk["allowed"]:
            refused.append({"target": raw[:300], "reason": chk["reason"]})
            continue
        t = chk["target"]
        key = t.lower().rstrip("/")
        if key in seen:
            continue
        if len(targets) >= limit:
            refused.append({"target": raw[:300], "reason": f"Target limit reached ({limit})."})
            continue
        seen.add(key)
        targets.append(t)
    return {"targets": targets, "notes": notes, "refused": refused}


# =====================================================================
# Draft reports (copy only; never submitted)
# =====================================================================
PRIORITY = {"critical": "P1", "high": "P2", "medium": "P3", "low": "P4", "info": "P5"}
SEV_TITLE = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Informational"}


def build_draft(finding: dict, program: dict, fmt: str = "hackerone") -> str:
    fmt = "bugcrowd" if str(fmt).lower().startswith("bug") else "hackerone"
    sev = str(finding.get("severity") or "info").lower()
    sev_t = SEV_TITLE.get(sev, "Informational")
    name = program.get("name") or program.get("handle") or ""
    handle = program.get("handle") or ""
    meta = finding.get("meta") or {}
    steps = [str(s) for s in (meta.get("steps") or []) if str(s).strip()]
    if not steps:
        steps = ["Open " + str(finding.get("target") or "the target URL") + ".", "Repeat the request shown in the evidence below."]
    evidence = str(finding.get("evidence") or "(no response excerpt saved)")
    impact = str(meta.get("impact") or "").strip() or _default_impact(sev)
    advice = str(finding.get("advice") or "Apply the vendor fix or configure the service as described above.")
    found = str(finding.get("first_seen") or finding.get("created_at") or now_iso())[:10]
    category = finding.get("category") or "Security misconfiguration"
    # Deep-hunt fields: exact requests in order, what the tester holds, expected vs actual, why it matters.
    chain = [c for c in (meta.get("chain") or []) if isinstance(c, dict) and str(c.get("request") or "").strip()]
    chain_lines = []
    for i, c in enumerate(chain):
        ln = f"{i + 1}. {c.get('request')}"
        if c.get("response"):
            ln += f"  ->  {c.get('response')}"
        if c.get("note"):
            ln += f"  [{c.get('note')}]"
        chain_lines.append(ln)
    if not steps and chain:
        steps = [str(c.get("request")) + (f" ({c.get('note')})" if c.get("note") else "") for c in chain]
    holds = str(meta.get("tester_holds") or "").strip()
    expected = str(meta.get("expected") or "").strip()
    actual = str(meta.get("actual") or "").strip()
    why = str(meta.get("why") or "").strip()
    flaw_label = str(meta.get("class_label") or "").strip()
    chain_block = ([f"```"] + chain_lines + [f"```"]) if chain_lines else []
    holds_block = [f"- **Tester holds:** {holds}", ""] if holds else []
    exp_block = (["- **Expected:** " + expected, "- **Actual:** " + actual, ""]) if (expected or actual) else []
    lines = []
    if fmt == "bugcrowd":
        lines += [
            "**Draft only. Review before you submit. Sable never submits reports.**",
            "",
            "# " + str(finding.get("title") or "Finding"),
            "",
            f"- **Program:** {name} ({handle}) - Bugcrowd",
            f"- **Target:** {finding.get('target') or ''}",
            f"- **Priority:** {PRIORITY.get(sev, 'P5')} ({sev_t})",
            f"- **VRT category:** {category}",
            f"- **Confidence:** {finding.get('confidence') or 'high'}",
            f"- **Affected host:** {finding.get('host') or ''}",
        ]
        if flaw_label:
            lines.append(f"- **Flaw class:** {flaw_label}")
        if holds:
            lines.append(f"- **Tester holds:** {holds}")
        lines += [
            "",
            "## Description",
            "",
            "### Summary",
            str(finding.get("detail") or finding.get("title") or ""),
            "",
            "### Steps to Reproduce",
            "\n".join(f"{i + 1}. {s}" for i, s in enumerate(steps)),
            "",
        ]
        if chain_lines:
            lines += ["### Reproduction Chain", "", "Exact requests in order:", ""] + chain_block + [""] + holds_block
        if exp_block:
            lines += ["### Expected vs Actual", ""] + exp_block
        lines += [
            "### Evidence",
            "```",
            evidence,
            "```",
            "",
            "### Impact",
            impact,
            "",
        ]
        if why:
            lines += ["### Why this matters", "", why, ""]
        lines += [
            "### Remediation",
            advice,
            "",
            "### Notes",
            f"- Draft generated by Sable {__version__} Bug Bounty hunter on {found} from read-only checks. No data was changed. Review the evidence and add screenshots before submitting.",
        ]
    else:
        lines += [
            "# " + str(finding.get("title") or "Finding"),
            "",
            "**Draft only. Review before you submit. Sable never submits reports.**",
            "",
            f"- **Program:** {name} ({handle}) - HackerOne",
            f"- **Asset:** {finding.get('target') or ''}",
            f"- **Severity:** {sev_t}",
            f"- **Weakness:** {category}",
            f"- **Confidence:** {finding.get('confidence') or 'high'}",
        ]
        if flaw_label:
            lines.append(f"- **Flaw class:** {flaw_label}")
        if holds:
            lines.append(f"- **Tester holds:** {holds}")
        lines += [
            "",
            "## Summary",
            str(finding.get("detail") or finding.get("title") or ""),
            "",
            "## Steps To Reproduce",
            "\n".join(f"{i + 1}. {s}" for i, s in enumerate(steps)),
            "",
        ]
        if chain_lines:
            lines += ["## Reproduction Chain", "", "Exact requests in order:", ""] + chain_block + [""] + holds_block
        if exp_block:
            lines += ["## Expected vs Actual", ""] + exp_block
        lines += [
            "## Supporting Material / References",
            "```",
            evidence,
            "```",
            "",
            "## Impact",
            impact,
            "",
        ]
        if why:
            lines += ["## Why this matters", "", why, ""]
        lines += [
            "## Suggested fix",
            advice,
            "",
            "---",
            f"Draft generated by Sable {__version__} on {found} from read-only checks. No data was changed. Review and add screenshots before submitting.",
        ]
    return "\n".join(lines).strip() + "\n"


def _default_impact(sev: str) -> str:
    return {
        "critical": "An attacker could take full control of the affected asset or its data.",
        "high": "An attacker could read or change sensitive data, or act as another user, without authorisation.",
        "medium": "An attacker could weaken the site's defences or trick users with a limited impact.",
        "low": "A small information leak or configuration weakness that makes other attacks easier.",
        "info": "No direct impact. Informational observation.",
    }.get(sev, "Impact needs analyst review.")


def finding_fingerprint(platform: str, handle: str, check_id: str, target: str, key: str = "") -> str:
    return sha1_short(platform, handle, check_id, str(target).lower(), key)[:32]


# =====================================================================
# Cache + HTTP helpers
# =====================================================================
def _cache_dir(data_dir) -> Path:
    d = Path(data_dir) / "cache" / "bounty"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _cached_get(data_dir, url: str, name: str, max_age_hours: float, max_bytes: int = 12 * 1024 * 1024,
               timeout: int = 45, force: bool = False) -> bytes:
    path = _cache_dir(data_dir) / name
    fresh = False
    if path.is_file() and not force:
        age = time.time() - path.stat().st_mtime
        fresh = age < max_age_hours * 3600 and path.stat().st_size > 2
    if fresh:
        try:
            return path.read_bytes()
        except OSError:
            pass
    try:
        raw = http_request(url, headers={"Accept": "application/json, */*", "User-Agent": "Sable/" + __version__ + " (bug bounty scope import)"},
                           timeout=timeout, max_bytes=max_bytes)
        if raw and len(raw) > 2:
            tmp = path.with_suffix(path.suffix + ".tmp")
            tmp.write_bytes(raw)
            os.replace(tmp, path)
            return raw
    except Exception:
        if path.is_file() and path.stat().st_size > 2:
            return path.read_bytes()
        raise
    if path.is_file() and path.stat().st_size > 2:
        return path.read_bytes()
    raise BountyError("The public program list could not be downloaded and no cached copy exists. Check your internet connection.", 502)


def _json_loads(raw: bytes):
    try:
        return json.loads(raw.decode("utf-8", "replace"))
    except Exception:
        raise BountyError("The platform returned data Sable could not read.", 502) from None


# =====================================================================
# HackerOne
# =====================================================================
def _h1_map_error(exc: Exception) -> BountyError:
    msg = str(exc)
    if "HTTP 401" in msg:
        return BountyError("HackerOne rejected the username or API token (HTTP 401). Check both in Settings.", 401)
    if "HTTP 403" in msg:
        return BountyError("HackerOne refused this request (HTTP 403). Check your token and account.", 403)
    if "HTTP 404" in msg:
        return BountyError("HackerOne could not find that program (HTTP 404).", 404)
    if "HTTP 429" in msg:
        return BountyError("HackerOne rate limit reached (HTTP 429). Wait a minute and try again.", 429)
    if "timed out" in msg.lower():
        return BountyError("HackerOne did not answer in time. Try again.", 504)
    return BountyError("HackerOne request failed: " + truncate(msg, 120), 502)


def _h1_get(path: str, user: str, token: str, timeout: int = 25) -> dict:
    auth = base64.b64encode((user + ":" + token).encode("utf-8")).decode("ascii")
    try:
        raw = http_request(H1_API + path, headers={"Authorization": "Basic " + auth, "Accept": "application/json"}, timeout=timeout, max_bytes=8 * 1024 * 1024)
    except Exception as exc:  # noqa: BLE001
        raise _h1_map_error(exc) from None
    return _json_loads(raw)


def h1_stub(attrs: dict, ident=None) -> dict:
    handle = attrs.get("handle") or str(ident or "")
    return {"platform": "hackerone", "handle": _slug(handle), "name": str(attrs.get("name") or handle)[:200],
            "offers_bounties": bool(attrs.get("offers_bounties")), "state": str(attrs.get("submission_state") or attrs.get("state") or ""),
            "url": "https://hackerone.com/" + _slug(handle), "source": "hackerone-api"}


def h1_api_list(user: str, token: str, max_pages: int = 12) -> list:
    out, page = [], 1
    while page <= max_pages:
        data = _h1_get(f"/hackers/programs?page%5Bsize%5D=100&page%5Bnumber%5D={page}", user, token)
        items = data.get("data") or []
        for it in items:
            attrs = it.get("attributes") or {}
            stub = h1_stub(attrs, it.get("id"))
            if stub["handle"]:
                out.append(stub)
        if len(items) < 100:
            break
        page += 1
    return out


def _exclusion_labels(items) -> list:
    out = []
    for e in items or []:
        if isinstance(e, dict) and isinstance(e.get("attributes"), dict):
            e = e["attributes"]
        val = (e.get("category") or e.get("details") or e.get("asset") or "") if isinstance(e, dict) else e
        if str(val).strip():
            out.append(str(val)[:200])
    return out


def h1_normalize_program(handle: str, attrs: dict, scopes: list, exclusions: list | None = None, source: str = "hackerone-api") -> dict:
    in_scope, out_scope = [], []
    for it in scopes or []:
        attr = it.get("attributes") if isinstance(it, dict) and "attributes" in it else (it if isinstance(it, dict) else {})
        raw = str(attr.get("asset_identifier") or "").strip()
        if not raw:
            continue
        typ = norm_type(attr.get("asset_type"))
        if typ == "WILDCARD" and not raw.startswith("*."):
            raw = "*." + raw.lstrip("*.")
            typ = "WILDCARD"
        item = make_scope_item(raw, typ, bounty=bool(attr.get("eligible_for_bounty")), max_severity=attr.get("max_severity"),
                               instruction=str(attr.get("instruction") or ""))
        if not item:
            continue
        if attr.get("eligible_for_submission") is False:
            out_scope.append(item)
        else:
            in_scope.append(item)
    exclusions = exclusions or []
    policy = clean_text(attrs.get("policy") or "")
    program = {
        "platform": "hackerone", "handle": _slug(attrs.get("handle") or handle), "name": str(attrs.get("name") or attrs.get("handle") or handle)[:200],
        "url": "https://hackerone.com/" + _slug(attrs.get("handle") or handle), "offers_bounties": bool(attrs.get("offers_bounties")),
        "state": str(attrs.get("submission_state") or attrs.get("state") or ""), "policy": policy[:20000],
        "in_scope": in_scope, "out_of_scope": out_scope,
        "exclusions": _exclusion_labels(exclusions),
        "rules_known": bool(policy or any(i.get("instruction") for i in in_scope)),
        "reward_range": parse_rewards(policy), "open_scope": bool(attrs.get("open_scope")), "source": source, "fetched_at": now_iso(),
    }
    return finalize_program(program)


def h1_api_program(user: str, token: str, handle: str) -> dict:
    handle = _slug(handle)
    data = _h1_get(f"/hackers/programs/{urllib.parse.quote(handle)}", user, token)
    attrs = (data.get("data") or {}).get("attributes") or {}
    scopes, page = [], 1
    while page <= 10:
        sdata = _h1_get(f"/hackers/programs/{urllib.parse.quote(handle)}/structured_scopes?page%5Bsize%5D=100&page%5Bnumber%5D={page}", user, token)
        items = sdata.get("data") or []
        scopes.extend(items)
        if len(items) < 100:
            break
        page += 1
    exclusions = []
    try:
        edata = _h1_get(f"/hackers/programs/{urllib.parse.quote(handle)}/scope_exclusions", user, token)
        exclusions = edata.get("data") or []
    except BountyError:
        exclusions = []
    return h1_normalize_program(handle, attrs, scopes, exclusions, source="hackerone-api")


def h1_public_stubs(data_dir, force: bool = False) -> list:
    raw = _cached_get(data_dir, H1_PUBLIC_MIRROR, "hackerone_public.json", 12, max_bytes=34 * 1024 * 1024, timeout=90, force=force)
    data = _json_loads(raw)
    out = []
    for it in data if isinstance(data, list) else []:
        if not isinstance(it, dict):
            continue
        handle = _slug(it.get("handle") or "")
        if not handle:
            continue
        out.append({"platform": "hackerone", "handle": handle, "name": str(it.get("name") or handle)[:200],
                    "offers_bounties": bool(it.get("offers_bounties")), "state": str(it.get("submission_state") or ""),
                    "url": str(it.get("url") or ("https://hackerone.com/" + handle))[:400], "source": "hackerone-public"})
    return out


def h1_public_program(data_dir, handle: str) -> dict:
    handle = _slug(handle)
    raw = _cached_get(data_dir, H1_PUBLIC_MIRROR, "hackerone_public.json", 12, max_bytes=34 * 1024 * 1024, timeout=90)
    data = _json_loads(raw)
    found = None
    for it in data if isinstance(data, list) else []:
        if isinstance(it, dict) and _slug(it.get("handle") or "") == handle:
            found = it
            break
    if not found:
        raise BountyError("Program not found in the public list. Sync programs again or add your HackerOne token in Settings.", 404)
    targets = found.get("targets") or {}
    scopes = []
    for key in ("in_scope", "out_of_scope"):
        for t in targets.get(key) or []:
            if isinstance(t, dict):
                d = dict(t)
                d["eligible_for_submission"] = key == "in_scope" and t.get("eligible_for_submission") is not False
                if key == "out_of_scope":
                    d["eligible_for_bounty"] = False
                scopes.append({"attributes": d})
    attrs = {"handle": found.get("handle"), "name": found.get("name"), "offers_bounties": found.get("offers_bounties"),
             "submission_state": found.get("submission_state"), "policy": ""}
    return h1_normalize_program(handle, attrs, scopes, [], source="hackerone-public")


# =====================================================================
# Bugcrowd
# =====================================================================
def _bc_handle_from_url(url: str) -> str:
    m = re.search(r"/engagements/([^/?#]+)", str(url or ""))
    return _slug(m.group(1)) if m else ""


def _bc_auth(token: str) -> str:
    t = str(token or "").strip()
    return t if t.lower().startswith("token ") else "Token " + t


def _bc_get(base: str, path: str, token: str, timeout: int = 25) -> dict:
    try:
        raw = http_request(base.rstrip("/") + path, headers={"Authorization": _bc_auth(token), "Accept": "application/json"}, timeout=timeout, max_bytes=8 * 1024 * 1024)
    except Exception as exc:  # noqa: BLE001
        msg = str(exc)
        if "HTTP 401" in msg:
            raise BountyError("Bugcrowd rejected the API token (HTTP 401). Check the token and the US/EU platform in Settings.", 401) from None
        if "HTTP 403" in msg:
            raise BountyError("Bugcrowd refused this request (HTTP 403). The account may need a verified identity or the token needs the engagement scope.", 403) from None
        if "HTTP 429" in msg:
            raise BountyError("Bugcrowd rate limit reached (HTTP 429). Wait a minute and try again.", 429) from None
        if "HTTP 404" in msg:
            raise BountyError("Bugcrowd has no data for that engagement (HTTP 404). The scope or brief may not be published.", 404) from None
        raise BountyError("Bugcrowd request failed: " + truncate(msg, 120), 502) from None
    return _json_loads(raw)


def bc_api_list(token: str, region: str = "us", max_pages: int = 6) -> list:
    base = BC_API_BASES.get(str(region or "us").lower(), BC_API_BASES["us"])
    out, offset, page = [], 0, 0
    while page < max_pages:
        data = _bc_get(base, f"/v1/engagements?limit=100&offset={offset}", token)
        items = data.get("data") or []
        for it in items:
            attrs = it.get("attributes") or {}
            ident = str(it.get("id") or "")
            code = attrs.get("code") or attrs.get("handle") or attrs.get("engagement_code") or ident
            name = attrs.get("name") or attrs.get("title") or code
            out.append({"platform": "bugcrowd", "handle": _slug(code), "name": str(name)[:200],
                        "offers_bounties": bool(attrs.get("offers_bounties", attrs.get("pay_for_success", attrs.get("rewards_offered", True)))),
                        "state": str(attrs.get("state") or attrs.get("status") or ""),
                        "url": "https://bugcrowd.com/engagements/" + str(code), "source": "bugcrowd-api", "id": ident})
        pag = data.get("pagination") or {}
        if not items or not pag.get("has_more"):
            break
        offset += len(items)
        page += 1
    return out


def _bc_collect_targets(node, bucket: list, depth: int = 0):
    """Walk loosely-shaped target containers from the Bugcrowd API and collect target dicts."""
    if depth > 6 or node is None:
        return
    if isinstance(node, dict):
        has_loc = any(k in node for k in ("target", "uri", "url", "location", "name")) and any(
            k in node for k in ("category", "type", "target_type", "priority", "reward_range", "description"))
        if has_loc and any(k in node for k in ("target", "uri", "url", "location")):
            bucket.append(node)
            return
        for v in node.values():
            _bc_collect_targets(v, bucket, depth + 1)
    elif isinstance(node, list):
        for v in node:
            _bc_collect_targets(v, bucket, depth + 1)


def _bc_target_item(t: dict, bounty=None) -> dict | None:
    raw = str(t.get("uri") or t.get("target") or t.get("url") or t.get("location") or "").strip()
    name = str(t.get("name") or t.get("description") or "")
    if not raw:
        return None
    typ = norm_type(t.get("category") or t.get("type") or t.get("target_type") or "")
    if typ in ("OTHER", ""):
        typ = infer_type(raw, "OTHER")
    if "://" not in raw and typ in ("API", "WEBSITE"):
        raw = "https://" + raw
    return make_scope_item(raw, typ, bounty=bounty, instruction=name)


def bc_normalize_program(handle: str, name: str, url: str, targets_in: list, targets_out: list, policy: str = "",
                         max_payout=None, min_payout=None, source: str = "bugcrowd-public", rules_known: bool = False,
                         extra_targets: list | None = None) -> dict:
    in_scope, out_scope = [], []
    for t in targets_in or []:
        item = _bc_target_item(t, bounty=(max_payout or 0) > 0 if max_payout is not None else None) if isinstance(t, dict) else make_scope_item(str(t))
        if item:
            if extra_targets and any(x in item.get("instruction", "").lower() for x in extra_targets):
                pass
            in_scope.append(item)
    for t in targets_out or []:
        item = _bc_target_item(t, bounty=False) if isinstance(t, dict) else make_scope_item(str(t))
        if item:
            out_scope.append(item)
    rewards = None
    if (max_payout or 0) > 0:
        rewards = {"min": int(min_payout) if min_payout else None, "max": int(max_payout), "currency": "USD"}
    program = {
        "platform": "bugcrowd", "handle": _slug(handle), "name": str(name or handle)[:200],
        "url": url or ("https://bugcrowd.com/engagements/" + _slug(handle)), "offers_bounties": bool(rewards),
        "policy": clean_text(policy)[:20000], "in_scope": in_scope, "out_of_scope": out_scope, "exclusions": [],
        "rules_known": bool(rules_known and clean_text(policy).strip()), "reward_range": rewards, "source": source, "fetched_at": now_iso(),
    }
    return finalize_program(program)


def bc_public_stubs(data_dir, force: bool = False) -> list:
    raw = _cached_get(data_dir, BC_PUBLIC_MIRROR, "bugcrowd_public.json", 12, max_bytes=12 * 1024 * 1024, timeout=60, force=force)
    data = _json_loads(raw)
    out = []
    for it in data if isinstance(data, list) else []:
        if not isinstance(it, dict):
            continue
        handle = _bc_handle_from_url(it.get("url"))
        if not handle:
            continue
        out.append({"platform": "bugcrowd", "handle": handle, "name": str(it.get("name") or handle).strip()[:200],
                    "offers_bounties": bool((it.get("max_payout") or 0) > 0), "state": "", "url": str(it.get("url") or ""),
                    "source": "bugcrowd-public"})
    return out


def bc_public_program(data_dir, handle: str) -> dict:
    handle = _slug(handle)
    raw = _cached_get(data_dir, BC_PUBLIC_MIRROR, "bugcrowd_public.json", 12, max_bytes=12 * 1024 * 1024, timeout=60)
    data = _json_loads(raw)
    found = None
    for it in data if isinstance(data, list) else []:
        if isinstance(it, dict) and _bc_handle_from_url(it.get("url")) == handle:
            found = it
            break
    if not found:
        raise BountyError("Program not found in the public Bugcrowd list. Sync programs again.", 404)
    tg = found.get("targets") or {}
    return bc_normalize_program(handle, found.get("name") or handle, found.get("url") or "", tg.get("in_scope") or [],
                                tg.get("out_of_scope") or [], max_payout=found.get("max_payout"), source="bugcrowd-public")


def _bc_walk_attrs_for_policy(node, out: list, depth: int = 0):
    if depth > 5 or len(out) > 20:
        return
    if isinstance(node, dict):
        for k, v in node.items():
            if isinstance(v, str) and len(v) > 40 and len(v) < 30000 and k.lower() in (
                    "description", "brief", "content", "body", "policy", "rules", "overview", "summary", "details", "instructions", "text"):
                out.append(v)
            else:
                _bc_walk_attrs_for_policy(v, out, depth + 1)
    elif isinstance(node, list):
        for v in node:
            _bc_walk_attrs_for_policy(v, out, depth + 1)


def bc_api_program(token: str, region: str, handle: str, ident: str | None = None) -> dict:
    """Load one engagement (brief + scope) through the Bugcrowd Hacker API. Field names are read defensively."""
    base = BC_API_BASES.get(str(region or "us").lower(), BC_API_BASES["us"])
    handle = _slug(handle)
    if not ident:
        for stub in bc_api_list(token, region):
            if stub["handle"] == handle:
                ident = stub.get("id")
                break
    if not ident:
        raise BountyError("Engagement id not found. Sync Bugcrowd programs again.", 404)
    scope = _bc_get(base, f"/v1/engagements/{urllib.parse.quote(str(ident))}/scope", token)
    brief = {}
    try:
        brief = _bc_get(base, f"/v1/engagements/{urllib.parse.quote(str(ident))}/brief", token)
    except BountyError:
        brief = {}
    sa = (scope.get("data") or {}).get("attributes") or scope.get("data") if isinstance(scope.get("data"), dict) else {}
    if isinstance(sa, dict) and "attributes" in sa and isinstance(sa["attributes"], dict):
        sa = sa["attributes"]
    ba = (brief.get("data") or {}).get("attributes") or {}
    name = str(ba.get("name") or sa.get("name") or handle)[:200]
    in_scope, out_scope = [], []
    inc = sa.get("in_scope") or sa.get("in_scope_targets") or sa.get("targets_in_scope") or []
    exc = sa.get("out_of_scope") or sa.get("out_of_scope_targets") or sa.get("targets_out_of_scope") or []
    inc_bucket, exc_bucket = [], []
    _bc_collect_targets(inc, inc_bucket)
    _bc_collect_targets(exc, exc_bucket)
    if not inc_bucket and isinstance(sa, dict):
        # Unknown shape: collect all target-like dicts; treat ones under an "out"/"excluded" key as exclusions.
        for k, v in sa.items():
            if not isinstance(v, (list, dict)):
                continue
            bucket = []
            _bc_collect_targets(v, bucket)
            if any(w in str(k).lower() for w in ("out", "excl", "not_in")):
                exc_bucket.extend(bucket)
            elif any(w in str(k).lower() for w in ("scope", "target", "group")):
                inc_bucket.extend(bucket)
    if not inc_bucket and isinstance(scope.get("included"), list):
        for inc_item in scope["included"]:
            if isinstance(inc_item, dict) and inc_item.get("type") in ("target", "targets", "target_group"):
                bucket = []
                _bc_collect_targets(inc_item.get("attributes") or inc_item, bucket)
                if inc_item.get("type") == "target_group":
                    exc_bucket.extend([b for b in bucket if "out" in str(b.get("name", "")).lower() or "excluded" in str(b.get("name", "")).lower()])
                    inc_bucket.extend([b for b in bucket if b not in exc_bucket])
                else:
                    inc_bucket.extend(bucket)
    policy_parts = []
    _bc_walk_attrs_for_policy(ba, policy_parts)
    _bc_walk_attrs_for_policy(sa, policy_parts)
    policy = "\n\n".join(dict.fromkeys(policy_parts))
    rewards = None
    rr = sa.get("reward_range") or ba.get("reward_range") or ba.get("rewards") or ba.get("reward_ranges")
    if isinstance(rr, dict):
        lo = rr.get("min") or rr.get("minimum") or rr.get("low")
        hi = rr.get("max") or rr.get("maximum") or rr.get("high")
        try:
            if hi:
                rewards = {"min": int(float(lo)) if lo else None, "max": int(float(hi)), "currency": str(rr.get("currency") or "USD")}
        except (TypeError, ValueError):
            rewards = None
    program = bc_normalize_program(handle, name, "https://bugcrowd.com/engagements/" + handle, inc_bucket, exc_bucket, policy=policy,
                                   source="bugcrowd-api", rules_known=bool(policy.strip()),
                                   max_payout=(rewards or {}).get("max"), min_payout=(rewards or {}).get("min"))
    if rewards:
        program["reward_range"] = rewards
    program["engagement_id"] = str(ident)
    return finalize_program(program)


def bc_crowdstream(limit: int = 15) -> dict:
    """Recent public Bugcrowd disclosures (Crowdstream JSON). Read-only public page."""
    try:
        raw = http_request(BC_CROWDSTREAM, headers={"Accept": "application/json", "User-Agent": "Mozilla/5.0 (compatible; Sable/" + __version__ + ")"}, timeout=20, max_bytes=3 * 1024 * 1024)
        data = json.loads(raw.decode("utf-8", "replace"))
    except Exception as exc:  # noqa: BLE001
        raise BountyError("Crowdstream could not be loaded: " + truncate(str(exc), 100), 502) from None
    items = []
    for r in (data.get("results") or [])[:limit]:
        if not isinstance(r, dict):
            continue
        items.append({"program": str(r.get("engagement_name") or r.get("engagement_code") or "")[:120],
                      "handle": _slug(r.get("engagement_code") or ""), "target": str(r.get("target") or "")[:300],
                      "priority": r.get("priority"), "substate": str(r.get("substate") or ""),
                      "accepted": str(r.get("accepted_at") or ""), "created": str(r.get("created_at") or "")[:10],
                      "status_text": str(r.get("submission_state_text") or "")[:240]})
    return {"items": items, "total": ((data.get("pagination_meta") or {}).get("totalCount")), "fetched_at": now_iso()}


# =====================================================================
# Manual scope import (also used by tests and custom programs)
# =====================================================================
def normalize_import(payload: dict) -> dict:
    if not isinstance(payload, dict):
        raise BountyError("Import must be a JSON object.", 400)
    platform = str(payload.get("platform") or "custom").lower()
    if platform not in PLATFORMS:
        raise BountyError("platform must be hackerone, bugcrowd or custom.", 400)
    handle = _slug(payload.get("handle") or payload.get("name") or "")
    if not handle:
        raise BountyError("handle is required.", 400)
    in_raw = payload.get("in_scope") or payload.get("targets") or []
    out_raw = payload.get("out_of_scope") or []
    if isinstance(in_raw, str):
        in_raw = [x.strip() for x in in_raw.splitlines() if x.strip()]
    if isinstance(out_raw, str):
        out_raw = [x.strip() for x in out_raw.splitlines() if x.strip()]
    if not isinstance(in_raw, list) or not in_raw:
        raise BountyError("in_scope must list at least one asset (domain or URL).", 400)
    in_scope = []
    for x in in_raw[:500]:
        if isinstance(x, dict):
            raw = x.get("asset") or x.get("asset_identifier") or x.get("target") or x.get("uri") or x.get("url") or ""
            item = make_scope_item(str(raw), x.get("asset_type") or x.get("type") or x.get("category"), bounty=x.get("bounty"),
                                   max_severity=x.get("max_severity"), instruction=str(x.get("instruction") or x.get("name") or ""))
        else:
            item = make_scope_item(str(x))
        if item:
            in_scope.append(item)
    out_scope = []
    for x in (out_raw or [])[:500]:
        if isinstance(x, dict):
            raw = x.get("asset") or x.get("asset_identifier") or x.get("target") or x.get("uri") or x.get("url") or ""
            item = make_scope_item(str(raw), x.get("asset_type") or x.get("type") or x.get("category"), bounty=False,
                                   instruction=str(x.get("instruction") or x.get("name") or ""))
        else:
            item = make_scope_item(str(x), bounty=False)
        if item:
            out_scope.append(item)
    if not in_scope:
        raise BountyError("No usable in-scope assets were found.", 400)
    rewards = payload.get("reward_range") if isinstance(payload.get("reward_range"), dict) else None
    program = {
        "platform": platform, "handle": handle, "name": str(payload.get("name") or handle)[:200],
        "url": str(payload.get("url") or "")[:400], "offers_bounties": bool(payload.get("offers_bounties", bool(rewards))),
        "policy": clean_text(payload.get("policy") or payload.get("rules_text") or "")[:20000],
        "in_scope": in_scope, "out_of_scope": out_scope, "exclusions": [str(x)[:200] for x in (payload.get("exclusions") or [])][:30],
        "rules_known": True, "reward_range": rewards, "source": "import", "fetched_at": now_iso(),
    }
    if "automated_allowed" in payload:
        program["automated_allowed"] = bool(payload.get("automated_allowed"))
        program["automated_note"] = str(payload.get("automated_note") or ("Automated checks are turned off for this program." if not payload.get("automated_allowed") else ""))
    return finalize_program(program)


def settings_public(settings: dict) -> dict:
    """Bounty-related settings for the UI (secrets masked, never returned in full)."""
    from .util import mask_secret
    out = {}
    for key in ("hackerone_user", "hackerone_token", "bugcrowd_token"):
        val = env_or_setting(settings, key)
        out[key] = {"configured": bool(val), "value": (val if key == "hackerone_user" else ""), "masked": (mask_secret(val) if key != "hackerone_user" and val else ""),
                    "from_env": bool(env_locked(key) or (key == "hackerone_user" and os.environ.get("SABLE_HACKERONE_USER"))),
                    "saved": bool(str(settings.get(key) or "").strip())}
    out["bugcrowd_region"] = str(env_or_setting(settings, "bugcrowd_region") or "us").lower() if (env_or_setting(settings, "bugcrowd_region") or "us").lower() in ("us", "eu") else "us"
    return out
