"""Sable threat intelligence: free public feeds -> events, map data and blocklists.

Feeds (all free and public; some need a free account key):
  CISA KEV JSON, NVD API 2.0 (recent critical), OpenPhish free feed, SANS ISC
  threat intel (honeypot sensors), abuse.ch URLhaus + ThreatFox (free Auth-Key),
  AlienVault OTX (free API key), and security news RSS feeds.

Everything is cached in data/cache/intel.json, so the app works offline with the
last good data. Sources and terms are shown in the app's Threat Map > Feeds list.
"""
from __future__ import annotations

import csv
import io
import json
import re
import threading
import urllib.parse
import xml.etree.ElementTree as ET
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import timedelta
from email.utils import parsedate_to_datetime
from pathlib import Path

from .util import (age_seconds, env_or_setting, http_request, iso_from_dt, json_load, json_save_atomic, now_iso,
                   parse_iso, sha1_short, strip_html, truncate, utc_now)

RULES_DIR = Path(__file__).parent / "rules"
COUNTRIES = json_load(RULES_DIR / "countries.json", {}) or {}

FEEDS = [
    {"id": "kev", "name": "CISA KEV", "kind": "events", "category": "Vulnerabilities",
     "description": "CVE catalog of vulnerabilities known to be exploited in the wild.",
     "home": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
     "terms": "US Government work; public domain (CC0 per cisagov/kev-data).",
     "needs_key": None, "ttl_minutes": 360},
    {"id": "nvd", "name": "NVD recent critical CVEs", "kind": "events", "category": "Vulnerabilities",
     "description": "New CRITICAL CVEs from the NIST National Vulnerability Database (last 7 days).",
     "home": "https://nvd.nist.gov/", "terms": "NIST public data. Anonymous rate limit: 5 requests / 30 s (optional free API key raises it).",
     "needs_key": None, "key_setting": "nvd_key", "ttl_minutes": 360},
    {"id": "openphish", "name": "OpenPhish community feed", "kind": "indicators", "category": "Phishing",
     "description": "Confirmed phishing URLs (live list, ~12h delay). Used as a blocklist by the phishing and link checks.",
     "home": "https://openphish.com/phishing_feeds.html",
     "terms": "Free community feed. No commercial use or redistribution without OpenPhish consent.",
     "needs_key": None, "ttl_minutes": 60},
    {"id": "sans_isc", "name": "SANS ISC threat intel", "kind": "indicators", "category": "Attack sources",
     "description": "IPs observed by SANS ISC honeypot sensors in the last 7 days, with country and abuse label. Powers the map's attack-source layer.",
     "home": "https://isc.sans.edu/feeds_doc.html",
     "terms": "(c) SANS Internet Storm Center; free daily data feed with attribution.",
     "needs_key": None, "ttl_minutes": 120},
    {"id": "urlhaus", "name": "abuse.ch URLhaus", "kind": "indicators", "category": "Malware URLs",
     "description": "Recent malware distribution URLs (last 30 days export).",
     "home": "https://urlhaus.abuse.ch/", "terms": "abuse.ch community API, fair use. Free Auth-Key required; commercial use may need a paid plan.",
     "needs_key": "abusech_key", "ttl_minutes": 120},
    {"id": "threatfox", "name": "abuse.ch ThreatFox", "kind": "indicators", "category": "Malware IOCs",
     "description": "Recent indicators of compromise (C2 IPs, domains, URLs) with malware family.",
     "home": "https://threatfox.abuse.ch/", "terms": "abuse.ch community API, fair use. Free Auth-Key required; commercial use may need a paid plan.",
     "needs_key": "abusech_key", "ttl_minutes": 120},
    {"id": "otx", "name": "AlienVault OTX pulses", "kind": "events", "category": "Community reports",
     "description": "Community threat reports (pulses) from the accounts you follow, with targeted countries and indicators.",
     "home": "https://otx.alienvault.com/", "terms": "OTX DirectConnect API with a free account API key. Free for non-commercial use (see LevelBlue/OTX terms).",
     "needs_key": "otx_key", "ttl_minutes": 180},
    {"id": "thn", "name": "The Hacker News (RSS)", "kind": "events", "category": "News", "url": "https://feeds.feedburner.com/TheHackersNews",
     "description": "Security news headlines and links.", "home": "https://thehackernews.com/",
     "terms": "Public RSS feed. Headlines, short summary and link only. Content (c) The Hacker News.", "needs_key": None, "ttl_minutes": 60},
    {"id": "bleepingcomputer", "name": "BleepingComputer (RSS)", "kind": "events", "category": "News", "url": "https://www.bleepingcomputer.com/feed/",
     "description": "Security news headlines and links.", "home": "https://www.bleepingcomputer.com/",
     "terms": "Public RSS feed. Headlines, short summary and link only. Content (c) BleepingComputer.", "needs_key": None, "ttl_minutes": 60},
    {"id": "krebs", "name": "Krebs on Security (RSS)", "kind": "events", "category": "News", "url": "https://krebsonsecurity.com/feed/",
     "description": "Investigative security news.", "home": "https://krebsonsecurity.com/",
     "terms": "Public RSS feed. Headlines, short summary and link only. Content (c) Krebs on Security.", "needs_key": None, "ttl_minutes": 120},
    {"id": "securityweek", "name": "SecurityWeek (RSS)", "kind": "events", "category": "News", "url": "https://www.securityweek.com/feed/",
     "description": "Security news headlines and links.", "home": "https://www.securityweek.com/",
     "terms": "Public RSS feed. Headlines, short summary and link only. Content (c) SecurityWeek.", "needs_key": None, "ttl_minutes": 120},
    {"id": "darkreading", "name": "Dark Reading (RSS)", "kind": "events", "category": "News", "url": "https://www.darkreading.com/rss.xml",
     "description": "Security news headlines and links.", "home": "https://www.darkreading.com/",
     "terms": "Public RSS feed. Headlines, short summary and link only. Content (c) Dark Reading.", "needs_key": None, "ttl_minutes": 120},
]
FEED_BY_ID = {f["id"]: f for f in FEEDS}
SEV_ORDER = ["critical", "high", "medium", "low", "info"]

# ---------- news geocoding (inferred from headline words) ----------
_NEWS_ALIAS_GROUPS = {
    "US": ["United States", "U.S.", "USA", "America", "American"],
    "GB": ["United Kingdom", "UK", "Britain", "British", "England", "Scotland", "Wales", "Northern Ireland"],
    "RU": ["Russia", "Russian", "Moscow"], "CN": ["China", "Chinese", "Beijing"], "IR": ["Iran", "Iranian", "Tehran"],
    "KP": ["North Korea", "North Korean", "DPRK", "Pyongyang"], "KR": ["South Korea", "South Korean", "Seoul"],
    "UA": ["Ukraine", "Ukrainian", "Kyiv", "Kiev"], "IL": ["Israel", "Israeli"], "PS": ["Palestine", "Palestinian", "Gaza", "West Bank"],
    "IN": ["India", "Indian"], "PK": ["Pakistan", "Pakistani"], "DE": ["Germany", "German"], "FR": ["France", "French"],
    "ES": ["Spain", "Spanish"], "IT": ["Italy", "Italian"], "NL": ["Netherlands", "Dutch"], "BE": ["Belgium", "Belgian"],
    "CH": ["Switzerland", "Swiss"], "SE": ["Sweden", "Swedish"], "NO": ["Norway", "Norwegian"], "DK": ["Denmark", "Danish"],
    "FI": ["Finland", "Finnish"], "PL": ["Poland", "Polish"], "CZ": ["Czechia", "Czech"], "RO": ["Romania", "Romanian"],
    "BG": ["Bulgaria", "Bulgarian"], "GR": ["Greece", "Greek"], "TR": ["Turkey", "Türkiye", "Turkish"], "EG": ["Egypt", "Egyptian"],
    "SA": ["Saudi Arabia", "Saudi"], "AE": ["United Arab Emirates", "UAE", "Emirates"], "QA": ["Qatar"], "KW": ["Kuwait"],
    "NG": ["Nigeria", "Nigerian"], "KE": ["Kenya"], "ZA": ["South Africa", "South African"], "ET": ["Ethiopia"],
    "BR": ["Brazil", "Brazilian"], "MX": ["Mexico", "Mexican"], "AR": ["Argentina"], "CO": ["Colombia"], "CL": ["Chile"],
    "PE": ["Peru"], "CA": ["Canada", "Canadian"], "AU": ["Australia", "Australian"], "NZ": ["New Zealand"],
    "JP": ["Japan", "Japanese"], "TW": ["Taiwan", "Taiwanese"], "SG": ["Singapore"], "HK": ["Hong Kong"],
    "VN": ["Vietnam", "Vietnamese"], "TH": ["Thailand", "Thai"], "ID": ["Indonesia", "Indonesian"], "PH": ["Philippines", "Filipino"],
    "MY": ["Malaysia"], "MM": ["Myanmar", "Burma"], "BD": ["Bangladesh"], "LK": ["Sri Lanka"], "NP": ["Nepal"],
    "KZ": ["Kazakhstan"], "AZ": ["Azerbaijan"], "AM": ["Armenia"], "BY": ["Belarus", "Belarusian"], "LT": ["Lithuania"],
    "LV": ["Latvia"], "EE": ["Estonia"], "IE": ["Ireland", "Irish"], "PT": ["Portugal"], "AT": ["Austria"],
    "HU": ["Hungary"], "RS": ["Serbia"], "HR": ["Croatia"], "SK": ["Slovakia"], "SI": ["Slovenia"], "MA": ["Morocco"],
    "DZ": ["Algeria"], "TN": ["Tunisia"], "LY": ["Libya"], "SD": ["Sudan"], "SO": ["Somalia"], "YE": ["Yemen"],
    "SY": ["Syria", "Syrian"], "IQ": ["Iraq", "Iraqi"], "LB": ["Lebanon"], "JO": ["Jordan"], "OM": ["Oman"], "BH": ["Bahrain"],
    "AF": ["Afghanistan"], "UZ": ["Uzbekistan"], "TM": ["Turkmenistan"], "KG": ["Kyrgyzstan"], "TJ": ["Tajikistan"],
    "MN": ["Mongolia"], "KH": ["Cambodia"], "LA": ["Laos"], "CU": ["Cuba"], "VE": ["Venezuela"], "EC": ["Ecuador"],
    "BO": ["Bolivia"], "PY": ["Paraguay"], "UY": ["Uruguay"], "PA": ["Panama"], "CR": ["Costa Rica"], "GT": ["Guatemala"],
    "DO": ["Dominican Republic"], "HT": ["Haiti"], "JM": ["Jamaica"], "TT": ["Trinidad"], "BS": ["Bahamas"],
}
_NEWS_PATTERNS = []
for _code, _aliases in _NEWS_ALIAS_GROUPS.items():
    if _code not in COUNTRIES:
        continue
    for _a in _aliases:
        if _code == "US" and _a == "US":
            rx = re.compile(r"(?<![A-Za-z])US(?![A-Za-z])")  # case-sensitive: avoid the pronoun "us"
        else:
            rx = re.compile(r"(?<![A-Za-z])" + re.escape(_a) + r"(?![A-Za-z])", re.I)
        _NEWS_PATTERNS.append((rx, _code))
_NAME_TO_CODE = {}
for _code, _info in COUNTRIES.items():
    _NAME_TO_CODE[_code.upper()] = _code
    _NAME_TO_CODE[_info.get("name", "").lower()] = _code
for _code, _aliases in _NEWS_ALIAS_GROUPS.items():
    for _a in _aliases:
        _NAME_TO_CODE[_a.lower()] = _code
_NAME_TO_CODE.update({"united states of america": "US", "russian federation": "RU", "south korea": "KR", "republic of korea": "KR",
                      "vietnam": "VN", "viet nam": "VN", "czech republic": "CZ", "turkey": "TR", "türkiye": "TR"})

CRITICAL_WORDS = ["zero-day", "zero day", "0-day", "0day", "actively exploited", "actively exploiting", "active exploitation", "exploited in the wild", "mass exploitation",
                  "emergency", "wormable", "wiper", "destructive attack", "supply chain attack", "supply-chain attack",
                  "critical flaw", "critical vulnerability", "critical bug", "mass exploitation", "rce", "remote code execution"]
HIGH_WORDS = ["ransomware", "breach", "hacked", "hack", "malware", "exploited", "exploitation", "vulnerability", "vulnerabilities",
              "flaw", "flaws", "attack", "attacks", "data leak", "stolen", "phishing", "botnet", "trojan", "backdoor", "spyware",
              "compromise", "compromised", "ddos", "cve-", "patch", "warning", "scam", "fraud", "exposed", "leak", "hijack",
              "infostealer", "credential", "spoofing", "defaced", "cyberattack", "cyber attack"]
OPINION_WORDS = ["opinion", "analysis", "how to", "guide", "tips", "podcast", "webinar", "interview", "review", "survey",
                 "the case for", "why ", "what is", "explained"]


def news_countries(text: str) -> list:
    found = []
    t = text or ""
    for rx, code in _NEWS_PATTERNS:
        if code not in found and rx.search(t):
            found.append(code)
            if len(found) >= 4:
                break
    return found


def news_severity(title: str) -> str:
    low = (title or "").lower()
    if any(w in low for w in CRITICAL_WORDS):
        return "critical"
    if any(w in low for w in OPINION_WORDS):
        return "medium"
    if any(w in low for w in HIGH_WORDS):
        return "high"
    return "medium"


def _norm_pub(value):
    if not value:
        return None
    if len(str(value)) == 10 and str(value)[4] == "-" and str(value)[7] == "-":
        return str(value) + "T00:00:00Z"
    dt = parse_iso(value)
    if dt:
        return iso_from_dt(dt)
    try:
        dt = parsedate_to_datetime(str(value))
        return iso_from_dt(dt)
    except Exception:
        return None


def _country_from_value(value):
    if not value:
        return None
    v = str(value).strip()
    if v.upper() in COUNTRIES and len(v) == 2:
        return v.upper()
    return _NAME_TO_CODE.get(v.lower())


def _event(fid, eid, title, summary, url, published, severity, typ, countries=None, tags=None, meta=None):
    return {
        "id": f"{fid}:{eid}", "source": fid, "source_name": FEED_BY_ID[fid]["name"], "title": truncate(title, 180),
        "summary": truncate(summary, 340), "url": url, "published": published, "severity": severity, "type": typ,
        "countries": countries or [], "tags": (tags or [])[:8], "meta": meta or {},
    }


# ---------- individual feed fetchers (run in worker threads) ----------
def _fetch_kev(settings):
    raw = http_request(FEED_BY_ID["kev"].get("url", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"), timeout=40)
    data = json.loads(raw.decode("utf-8", "replace"))
    events = []
    for v in data.get("vulnerabilities", []):
        cve = v.get("cveID") or ""
        name = (v.get("vendorProject") or "") + " " + (v.get("product") or "")
        ransomware = (v.get("knownRansomwareCampaignUse") or "").lower() == "known"
        events.append(_event("kev", cve, f"{cve} - {name.strip()}", v.get("shortDescription") or v.get("vulnerabilityName") or "",
                             f"https://nvd.nist.gov/vuln/detail/{cve}", _norm_pub(v.get("dateAdded")),
                             "critical" if ransomware else "high", "vuln",
                             tags=["kev", "exploited"] + (["ransomware"] if ransomware else []),
                             meta={"cve": cve, "vendor": v.get("vendorProject"), "product": v.get("product"),
                                   "ransomware": ransomware, "due_date": v.get("dueDate"), "name": v.get("vulnerabilityName")}))
    events.sort(key=lambda e: e.get("published") or "", reverse=True)
    return {"events": events, "iocs": {}, "stats": {"catalog_count": len(events), "ransomware_known": sum(1 for e in events if e["meta"].get("ransomware")),
                                                    "newest": events[0]["published"] if events else None},
            "meta": {"catalog_version": data.get("catalogVersion"), "catalog_date": data.get("dateReleased")}}


def _fetch_nvd(settings):
    end = utc_now()
    start = end - timedelta(days=7)
    fmt = lambda d: d.strftime("%Y-%m-%dT%H:%M:%S.000")
    params = urllib.parse.urlencode({"pubStartDate": fmt(start), "pubEndDate": fmt(end), "cvssV3Severity": "CRITICAL", "resultsPerPage": "100"})
    headers = {"Accept": "application/json"}
    key = env_or_setting(settings, "nvd_key")
    if key:
        headers["apiKey"] = key
    raw = http_request("https://services.nvd.nist.gov/rest/json/cves/2.0?" + params, headers=headers, timeout=55)
    data = json.loads(raw.decode("utf-8", "replace"))
    events = []
    for item in data.get("vulnerabilities", []):
        cve = item.get("cve") or {}
        cid = cve.get("id") or ""
        desc = ""
        for d in cve.get("descriptions", []):
            if d.get("lang") == "en":
                desc = d.get("value") or ""
                break
        score, rating = None, None
        metrics = cve.get("metrics") or {}
        for mk in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
            arr = metrics.get(mk) or []
            if arr:
                cd = (arr[0] or {}).get("cvssData") or {}
                score = cd.get("baseScore")
                rating = cd.get("baseSeverity") or (arr[0] or {}).get("baseSeverity")
                break
        sev = "critical" if (score or 9.0) >= 9.0 else ("high" if (score or 0) >= 7.0 else "medium")
        events.append(_event("nvd", cid, f"{cid}: {desc[:110]}", desc, f"https://nvd.nist.gov/vuln/detail/{cid}",
                             _norm_pub(cve.get("published")), sev, "vuln", tags=["cve", str(rating or sev).lower()],
                             meta={"cve": cid, "score": score, "rating": rating, "last_modified": _norm_pub(cve.get("lastModified"))}))
    events.sort(key=lambda e: (e.get("meta", {}).get("score") or 0), reverse=True)
    return {"events": events, "iocs": {}, "stats": {"returned": len(events), "total_results": data.get("totalResults"), "window_days": 7}, "meta": {}}


def _fetch_openphish(settings):
    raw = http_request("https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt", timeout=30)
    urls = []
    for line in raw.decode("utf-8", "replace").splitlines():
        u = line.strip()
        if u.startswith(("http://", "https://")):
            urls.append(u)
    urls = list(dict.fromkeys(urls))[:4000]
    ioc_urls, ioc_hosts = {}, {}
    host_counts = Counter()
    for u in urls:
        try:
            host = (urllib.parse.urlsplit(u).hostname or "").lower()
        except Exception:
            host = ""
        ioc_urls[u.lower()] = "OpenPhish"
        if host:
            ioc_hosts[host] = "OpenPhish"
            host_counts[host] += 1
    return {"events": [], "iocs": {"urls": ioc_urls, "hosts": ioc_hosts},
            "stats": {"urls": len(urls), "hosts": len(ioc_hosts), "top_hosts": [{"host": h, "count": c} for h, c in host_counts.most_common(6)]},
            "meta": {}}


def _fetch_sans_isc(settings):
    raw = http_request("https://isc.sans.edu/feeds/threatintel.txt", headers={"Accept": "text/plain"}, timeout=40)
    text = raw.decode("utf-8", "replace")
    per_country = {}
    labels_all = Counter()
    total = 0
    updated = None
    for line in text.splitlines():
        if line.startswith("#"):
            m = re.search(r"last update\s*:\s*(\S+)", line)
            if m:
                updated = _norm_pub(m.group(1))
            continue
        cols = line.rstrip("\r\n").split("\t")
        if len(cols) < 5 or cols[0].lower() == "date":
            continue
        first_seen, last_seen, ip, label, country = cols[0], cols[1], cols[2].strip(), cols[3].strip(), cols[4].strip().upper()
        if not ip:
            continue
        total += 1
        labels_all[label] += 1
        code = country if re.fullmatch(r"[A-Z]{2}", country) and country in COUNTRIES else None
        if not code:
            continue
        entry = per_country.setdefault(code, {"count": 0, "labels": Counter(), "ips": []})
        entry["count"] += 1
        entry["labels"][label] += 1
        if len(entry["ips"]) < 6:
            entry["ips"].append({"ip": ip, "label": label, "last_seen": last_seen})
    countries = []
    for code, e in per_country.items():
        countries.append({"code": code, "count": e["count"],
                          "top_labels": [{"label": l, "count": c} for l, c in e["labels"].most_common(4)],
                          "sample_ips": e["ips"][:6]})
    countries.sort(key=lambda c: -c["count"])
    return {"events": [], "iocs": {}, "stats": {"total_ips": total, "countries": len(countries), "feed_updated": updated,
                                               "top_labels": [{"label": l, "count": c} for l, c in labels_all.most_common(10)]},
            "meta": {"attack_sources": countries, "total_ips": total, "feed_updated": updated}}


def _parse_keyed_csv(raw_bytes, max_rows=20000):
    text = raw_bytes.decode("utf-8", "replace")
    lines = text.splitlines()
    header = None
    rows = []
    for line in lines:
        if not line or line.startswith("#"):
            continue
        if header is None:
            header = [h.strip().strip('"').lower() for h in next(csv.reader([line]))]
            continue
        try:
            row = next(csv.reader([line]))
        except Exception:
            continue
        if row:
            rows.append(row)
            if len(rows) >= max_rows:
                break
    return header or [], rows


def _fetch_urlhaus(settings):
    key = env_or_setting(settings, "abusech_key")
    raw = http_request(f"https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv", timeout=50, max_bytes=25 * 1024 * 1024)
    header, rows = _parse_keyed_csv(raw)
    if "url" not in header:
        raise RuntimeError("Unexpected response from URLhaus (not the CSV export).")
    idx = {h: i for i, h in enumerate(header)}
    gi = lambda row, name: row[idx[name]] if name in idx and idx[name] < len(row) else ""
    ioc_urls, ioc_hosts = {}, {}
    online = 0
    threats = Counter()
    samples = []
    for row in rows:
        u = gi(row, "url").strip()
        if not u.startswith(("http://", "https://")):
            continue
        status = gi(row, "url_status").strip().lower()
        threat = gi(row, "threat").strip()
        if status == "online":
            online += 1
        if threat:
            threats[threat] += 1
        if len(ioc_urls) < 8000:
            ioc_urls.setdefault(u.lower(), "URLhaus")
            try:
                host = (urllib.parse.urlsplit(u).hostname or "").lower()
            except Exception:
                host = ""
            if host:
                ioc_hosts.setdefault(host, "URLhaus")
            if len(samples) < 6 and status == "online":
                samples.append({"url": u[:160], "threat": threat, "status": status, "date": gi(row, "dateadded")})
    return {"events": [], "iocs": {"urls": ioc_urls, "hosts": ioc_hosts},
            "stats": {"total": len(rows), "online": online, "iocs_indexed": len(ioc_urls),
                      "top_threats": [{"name": k, "count": v} for k, v in threats.most_common(6)], "sample": samples},
            "meta": {}}


def _fetch_threatfox(settings):
    key = env_or_setting(settings, "abusech_key")
    raw = http_request(f"https://threatfox-api.abuse.ch/v2/files/exports/{key}/recent.csv", timeout=50, max_bytes=25 * 1024 * 1024)
    header, rows = _parse_keyed_csv(raw)
    if "ioc_value" not in header:
        raise RuntimeError("Unexpected response from ThreatFox (not the CSV export).")
    idx = {h: i for i, h in enumerate(header)}
    gi = lambda row, name: row[idx[name]] if name in idx and idx[name] < len(row) else ""
    ioc_ips, ioc_domains, ioc_urls, ioc_hosts = {}, {}, {}, {}
    malware = Counter()
    types = Counter()
    for row in rows:
        val = gi(row, "ioc_value").strip()
        typ = gi(row, "ioc_type").strip().lower()
        fam = gi(row, "malware_printable").strip() or gi(row, "malware").strip()
        if not val or not typ:
            continue
        if fam:
            malware[fam] += 1
        types[typ] += 1
        if typ.startswith("ip") and len(ioc_ips) < 8000:
            ip = val.rsplit(":", 1)[0] if re.match(r"^.+:\d+$", val) else val
            if ":" in ip and ip.count(":") > 1 and not ip.startswith("["):
                ip = val  # bare IPv6
            ioc_ips.setdefault(ip.strip("[]"), "ThreatFox")
        elif typ in ("domain", "hostname") and len(ioc_domains) < 8000:
            d = val.lower().strip(".")
            ioc_domains[d] = "ThreatFox"
            ioc_hosts[d] = "ThreatFox"
        elif typ in ("url", "uri") and len(ioc_urls) < 8000:
            ioc_urls.setdefault(val.lower(), "ThreatFox")
            try:
                host = (urllib.parse.urlsplit(val).hostname or "").lower()
            except Exception:
                host = ""
            if host:
                ioc_hosts.setdefault(host, "ThreatFox")
    return {"events": [], "iocs": {"ips": ioc_ips, "domains": ioc_domains, "urls": ioc_urls, "hosts": ioc_hosts},
            "stats": {"total": len(rows), "iocs_indexed": len(ioc_ips) + len(ioc_domains) + len(ioc_urls),
                      "top_malware": [{"name": k, "count": v} for k, v in malware.most_common(6)],
                      "top_types": [{"name": k, "count": v} for k, v in types.most_common(5)]},
            "meta": {}}


def _fetch_otx(settings):
    key = env_or_setting(settings, "otx_key")
    raw = http_request("https://otx.alienvault.com/api/v1/pulses/subscribed?limit=20&page=1",
                       headers={"X-OTX-API-KEY": key, "Accept": "application/json"}, timeout=35)
    data = json.loads(raw.decode("utf-8", "replace"))
    events = []
    ioc_ips, ioc_domains, ioc_urls, ioc_hosts = {}, {}, {}, {}
    total_ind = 0
    for p in data.get("results", []) or []:
        pid = p.get("id") or ""
        name = p.get("name") or "OTX pulse"
        desc = strip_html(p.get("description") or "")
        tags = [str(t) for t in (p.get("tags") or [])][:8]
        countries = []
        for c in (p.get("targeted_countries") or []):
            code = _country_from_value(c)
            if code and code not in countries:
                countries.append(code)
        taglow = " ".join(tags).lower()
        sev = "high" if any(w in taglow for w in ("ransomware", "0day", "zero-day", "apt", "critical", "wiper")) else "medium"
        indicators = p.get("indicators") or []
        total_ind += len(indicators)
        for ind in indicators[:300]:
            itype = (ind.get("type") or "").lower()
            val = str(ind.get("indicator") or "").strip()
            if not val:
                continue
            if itype in ("ipv4", "ipv6") and len(ioc_ips) < 8000:
                ioc_ips.setdefault(val, "AlienVault OTX")
            elif itype in ("domain", "hostname") and len(ioc_domains) < 8000:
                ioc_domains.setdefault(val.lower().strip("."), "AlienVault OTX")
                ioc_hosts.setdefault(val.lower().strip("."), "AlienVault OTX")
            elif itype in ("url", "uri") and len(ioc_urls) < 8000:
                ioc_urls.setdefault(val.lower(), "AlienVault OTX")
                try:
                    host = (urllib.parse.urlsplit(val).hostname or "").lower()
                except Exception:
                    host = ""
                if host:
                    ioc_hosts.setdefault(host, "AlienVault OTX")
        events.append(_event("otx", pid, name, desc or "OTX community pulse", f"https://otx.alienvault.com/pulse/{pid}",
                             _norm_pub(p.get("created") or p.get("modified")), sev, "pulse", countries=countries, tags=tags,
                             meta={"author": p.get("author_name"), "adversary": p.get("adversary"), "tlp": p.get("tlp"),
                                   "indicator_count": len(indicators)}))
    events.sort(key=lambda e: e.get("published") or "", reverse=True)
    note = None
    if not events:
        note = "No pulses returned. Subscribe to pulses on otx.alienvault.com with this account, then refresh."
    return {"events": events, "iocs": {"ips": ioc_ips, "domains": ioc_domains, "urls": ioc_urls, "hosts": ioc_hosts},
            "stats": {"pulses": len(events), "subscribed_total": data.get("count"), "indicators": total_ind, "note": note}, "meta": {}}


_ATOM_NS = {"a": "http://www.w3.org/2005/Atom"}


def _fetch_rss(feed, settings):
    raw = http_request(feed["url"], headers={"Accept": "application/rss+xml, application/xml, text/xml, */*"}, timeout=25)
    try:
        root = ET.fromstring(raw)
    except ET.ParseError as exc:
        raise RuntimeError(f"Could not parse the RSS feed ({type(exc).__name__})") from None
    items = []
    for it in root.findall(".//item")[:35]:
        title = strip_html(it.findtext("title") or "")
        link = (it.findtext("link") or "").strip()
        if not title:
            continue
        desc = strip_html(it.findtext("description") or "")
        pub = _norm_pub(it.findtext("pubDate") or it.findtext("{http://purl.org/dc/elements/1.1/}date"))
        if pub and (parse_iso(pub) or utc_now()) > utc_now() + timedelta(hours=36):
            continue  # skip future-dated event announcements so "recent" stays recent
        items.append((title, link, desc, pub))
    if not items:
        for en in root.findall(".//a:entry", _ATOM_NS)[:35]:
            title = strip_html(en.findtext("a:title", default="", namespaces=_ATOM_NS))
            link_el = en.find("a:link", _ATOM_NS)
            link = (link_el.get("href") if link_el is not None else "") or ""
            desc = strip_html(en.findtext("a:summary", default="", namespaces=_ATOM_NS) or en.findtext("a:content", default="", namespaces=_ATOM_NS))
            pub = _norm_pub(en.findtext("a:published", default="", namespaces=_ATOM_NS) or en.findtext("a:updated", default="", namespaces=_ATOM_NS))
            if title:
                items.append((title, link, desc, pub))
    events, seen = [], set()
    for title, link, desc, pub in items:
        key = (link or title).lower()
        if key in seen:
            continue
        seen.add(key)
        events.append(_event(feed["id"], sha1_short(link or title), title, desc, link if link.startswith(("http://", "https://")) else feed["home"],
                             pub, news_severity(title), "news", countries=news_countries(title), tags=["news"], meta={"domain": (urllib.parse.urlsplit(link).hostname or "") if link else ""}))
    events.sort(key=lambda e: e.get("published") or "", reverse=True)
    return {"events": events, "iocs": {}, "stats": {"articles": len(events), "newest": events[0]["published"] if events else None}, "meta": {}}


def _fetch_feed(feed, settings):
    fid = feed["id"]
    if fid == "kev":
        return _fetch_kev(settings)
    if fid == "nvd":
        return _fetch_nvd(settings)
    if fid == "openphish":
        return _fetch_openphish(settings)
    if fid == "sans_isc":
        return _fetch_sans_isc(settings)
    if fid == "urlhaus":
        return _fetch_urlhaus(settings)
    if fid == "threatfox":
        return _fetch_threatfox(settings)
    if fid == "otx":
        return _fetch_otx(settings)
    if "url" in feed and feed.get("category") == "News":
        return _fetch_rss(feed, settings)
    raise RuntimeError("Unknown feed")


class IntelService:
    def __init__(self, data_dir, get_settings):
        self.data_dir = Path(data_dir)
        self.cache_dir = self.data_dir / "cache"
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self.path = self.cache_dir / "intel.json"
        self.get_settings = get_settings
        self._lock = threading.RLock()
        self._refresh_lock = threading.Lock()
        self._refreshing = False
        self._refresh_note = None
        loaded = json_load(self.path, None)
        if not isinstance(loaded, dict) or not isinstance(loaded.get("feeds"), dict):
            loaded = {"version": 1, "updated_at": None, "feeds": {}}
        self.data = loaded
        self._index = {"events": [], "iocs": {"ips": {}, "domains": {}, "urls": {}, "hosts": {}}, "attack_sources": [], "sans_meta": {}}
        self._rebuild_index()

    # ---------- persistence / index ----------
    def _save(self):
        try:
            json_save_atomic(self.path, self.data)
        except Exception:
            pass

    def _rebuild_index(self):
        feeds_data = self.data.get("feeds", {})
        merged = {"ips": {}, "domains": {}, "urls": {}, "hosts": {}}
        limits = {"ips": 20000, "domains": 12000, "urls": 12000, "hosts": 12000}
        events = []
        attack_sources = []
        sans_meta = {}
        for feed in FEEDS:
            fid = feed["id"]
            entry = feeds_data.get(fid)
            if not isinstance(entry, dict):
                continue
            evs = entry.get("events") or []
            events.extend(evs)
            iocs = entry.get("iocs") or {}
            for k in merged:
                target = merged[k]
                src = iocs.get(k) or {}
                if isinstance(src, dict):
                    for key, val in src.items():
                        if len(target) >= limits[k]:
                            break
                        if key not in target:
                            target[key] = val
            if fid == "sans_isc":
                sans_meta = entry.get("meta") or {}
                attack_sources = sans_meta.get("attack_sources") or []
        def _pkey(e):
            return e.get("published") or ""
        events.sort(key=_pkey, reverse=True)
        self._index = {"events": events, "iocs": merged, "attack_sources": attack_sources, "sans_meta": sans_meta}

    @property
    def refreshing(self) -> bool:
        return self._refreshing

    @property
    def refresh_note(self):
        return self._refresh_note

    def updated_at(self):
        return self.data.get("updated_at")

    # ---------- refresh ----------
    def _key_for(self, feed, settings):
        ks = feed.get("needs_key")
        if not ks:
            return None, True
        val = env_or_setting(settings, ks)
        return ks, bool(val)

    def refresh(self, force=False, feed_ids=None):
        """Refresh feeds (all, or the given ids). Skips fresh feeds unless force=True."""
        if not self._refresh_lock.acquire(blocking=False):
            return {"busy": True, "message": "A refresh is already running. Try again in a moment.", "refreshed": [], "errors": [], "skipped": [], "needs_key": []}
        try:
            self._refreshing = True
            settings = self.get_settings() or {}
            ids = list(feed_ids) if feed_ids else [f["id"] for f in FEEDS]
            todo, skipped, needs_key, unknown = [], [], [], []
            for fid in ids:
                feed = FEED_BY_ID.get(fid)
                if not feed:
                    unknown.append(fid)
                    continue
                ks, has_key = self._key_for(feed, settings)
                if ks and not has_key:
                    needs_key.append(fid)
                    with self._lock:
                        entry = self.data["feeds"].setdefault(fid, {})
                        entry.update({"status": "needs_key", "error": "Needs a free API key. Add it in Settings to turn this feed on."})
                        entry.setdefault("events", [])
                        entry.setdefault("iocs", {})
                        entry.setdefault("stats", {})
                        entry.setdefault("meta", {})
                    continue
                entry = self.data["feeds"].get(fid) or {}
                fresh = entry.get("status") == "ok" and age_seconds(entry.get("fetched_at")) is not None and age_seconds(entry.get("fetched_at")) < feed["ttl_minutes"] * 60
                if fresh and not force:
                    skipped.append(fid)
                    continue
                todo.append(feed)
            refreshed, errors = [], []
            if todo:
                with ThreadPoolExecutor(max_workers=5) as pool:
                    futures = {pool.submit(_fetch_feed, feed, settings): feed for feed in todo}
                    for fut in as_completed(futures):
                        feed = futures[fut]
                        fid = feed["id"]
                        try:
                            res = fut.result()
                            with self._lock:
                                prev = self.data["feeds"].get(fid) or {}
                                self.data["feeds"][fid] = {
                                    "status": "ok", "error": None, "fetched_at": now_iso(),
                                    "events": res.get("events") or [], "iocs": res.get("iocs") or {},
                                    "stats": res.get("stats") or {}, "meta": res.get("meta") or {},
                                }
                                _ = prev
                            refreshed.append(fid)
                        except Exception as exc:  # noqa: BLE001
                            msg = str(exc) or type(exc).__name__
                            with self._lock:
                                prev = self.data["feeds"].get(fid) or {}
                                prev.update({"status": "error", "error": truncate(msg, 240)})
                                prev.setdefault("events", [])
                                prev.setdefault("iocs", {})
                                prev.setdefault("stats", {})
                                prev.setdefault("meta", {})
                                self.data["feeds"][fid] = prev
                            errors.append({"id": fid, "name": feed["name"], "error": truncate(msg, 240)})
                with self._lock:
                    self.data["updated_at"] = now_iso()
                    self._rebuild_index()
                    self._save()
            self._refresh_note = now_iso()
            return {"busy": False, "refreshed": refreshed, "errors": errors, "skipped": skipped, "needs_key": needs_key, "unknown": unknown,
                    "message": self._refresh_message(refreshed, errors, skipped, needs_key)}
        finally:
            self._refreshing = False
            self._refresh_lock.release()

    @staticmethod
    def _refresh_message(refreshed, errors, skipped, needs_key):
        parts = []
        if refreshed:
            parts.append(f"Updated {len(refreshed)} feed(s)")
        if skipped:
            parts.append(f"{len(skipped)} already fresh")
        if needs_key:
            parts.append(f"{len(needs_key)} need a free key")
        if errors:
            parts.append(f"{len(errors)} failed: " + "; ".join(f"{e['name']} ({e['error']})" for e in errors[:3]))
        return "; ".join(parts) + "." if parts else "Nothing to refresh."

    # ---------- public views ----------
    def feed_list(self):
        settings = self.get_settings() or {}
        out = []
        feeds_data = self.data.get("feeds", {})
        for feed in FEEDS:
            entry = feeds_data.get(feed["id"]) or {}
            ks = feed.get("needs_key")
            has_key = True if not ks else bool(env_or_setting(settings, ks))
            status = entry.get("status") or ("needs_key" if not has_key else "never")
            if ks and not has_key:
                status = "needs_key"
            stats = entry.get("stats") or {}
            events = entry.get("events") or []
            newest = None
            if events:
                newest = max((e.get("published") or "" for e in events), default=None) or None
            item_count = len(events)
            if feed["kind"] == "indicators":
                if feed["id"] == "openphish":
                    item_count = stats.get("urls", 0)
                elif feed["id"] == "sans_isc":
                    item_count = stats.get("total_ips", 0)
                elif feed["id"] in ("urlhaus", "threatfox"):
                    item_count = stats.get("total", 0)
            out.append({
                "id": feed["id"], "name": feed["name"], "kind": feed["kind"], "category": feed["category"],
                "description": feed["description"], "home": feed["home"], "terms": feed["terms"],
                "needs_key": bool(feed.get("needs_key")), "key_setting": feed.get("needs_key"),
                "status": status, "error": entry.get("error"), "fetched_at": entry.get("fetched_at"),
                "item_count": item_count, "newest": newest, "stats": stats,
            })
        order = {s: i for i, s in enumerate(["ok", "needs_key", "error", "never"])}
        return out

    def events(self, severity=None, sources=None, type_=None, q=None, hours=None, limit=100, offset=0):
        sevs = set(s for s in (str(severity).split(",") if severity and severity != "all" else []) if s in SEV_ORDER)
        srcs = set(s for s in (str(sources).split(",") if sources and sources != "all" else []) if s in FEED_BY_ID)
        cutoff = None
        if hours:
            try:
                cutoff = utc_now() - timedelta(hours=float(hours))
            except Exception:
                cutoff = None
        ql = (q or "").strip().lower()
        counts = {s: 0 for s in SEV_ORDER}
        matched = []
        for e in self._index["events"]:
            if srcs and e.get("source") not in srcs:
                continue
            if type_ and type_ != "all" and e.get("type") != type_:
                continue
            if cutoff is not None:
                dt = parse_iso(e.get("published"))
                if dt is None or dt < cutoff:
                    continue
            if ql:
                hay = " ".join([e.get("title") or "", e.get("summary") or "", " ".join(e.get("tags") or []),
                                str((e.get("meta") or {}).get("cve") or ""), e.get("source_name") or ""]).lower()
                if ql not in hay:
                    continue
            counts[e.get("severity", "info")] = counts.get(e.get("severity", "info"), 0) + 1
            if sevs and e.get("severity") not in sevs:
                continue
            matched.append(e)
        total = len(matched)
        items = matched[max(0, offset): max(0, offset) + max(1, min(500, limit))]
        return {"total": total, "items": items, "counts_by_severity": counts, "limit": limit, "offset": offset}

    def _filtered(self, hours=None, severity=None, sources=None):
        sevs = set(s for s in (str(severity).split(",") if severity and severity != "all" else []) if s in SEV_ORDER)
        srcs = set(s for s in (str(sources).split(",") if sources and sources != "all" else []) if s in FEED_BY_ID)
        cutoff = None
        if hours:
            try:
                cutoff = utc_now() - timedelta(hours=float(hours))
            except Exception:
                cutoff = None
        out = []
        for e in self._index["events"]:
            if sevs and e.get("severity") not in sevs:
                continue
            if srcs and e.get("source") not in srcs:
                continue
            if cutoff is not None:
                dt = parse_iso(e.get("published"))
                if dt is None or dt < cutoff:
                    continue
            out.append(e)
        return out

    def map_data(self, hours=168, severity=None, sources=None):
        evs = self._filtered(hours=hours, severity=severity, sources=sources)
        by_country = {}
        unlocated = []
        sev_rank = {s: len(SEV_ORDER) - i for i, s in enumerate(SEV_ORDER)}
        for e in evs:
            codes = [c for c in (e.get("countries") or []) if c in COUNTRIES]
            if not codes:
                unlocated.append(e)
                continue
            for code in codes:
                slot = by_country.setdefault(code, {"count": 0, "max_severity": "info", "events": []})
                slot["count"] += 1
                if sev_rank.get(e.get("severity"), 0) > sev_rank.get(slot["max_severity"], 0):
                    slot["max_severity"] = e.get("severity")
                if len(slot["events"]) < 6:
                    slot["events"].append({"id": e.get("id"), "title": e.get("title"), "source": e.get("source"),
                                           "source_name": e.get("source_name"), "severity": e.get("severity"),
                                           "published": e.get("published"), "url": e.get("url"), "type": e.get("type")})
        event_countries = []
        for code, slot in by_country.items():
            info = COUNTRIES.get(code) or {}
            event_countries.append({"code": code, "name": info.get("name", code), "lat": info.get("lat"), "lon": info.get("lon"),
                                    "count": slot["count"], "max_severity": slot["max_severity"], "events": slot["events"]})
        event_countries.sort(key=lambda c: (-c["count"], c["name"]))
        unlocated.sort(key=lambda e: (-sev_rank.get(e.get("severity"), 0), e.get("published") or ""), reverse=False)
        attacks = []
        for a in self._index["attack_sources"]:
            info = COUNTRIES.get(a["code"]) or {}
            if info:
                attacks.append({"code": a["code"], "name": info.get("name", a["code"]), "lat": info.get("lat"), "lon": info.get("lon"),
                                "count": a["count"], "top_labels": a.get("top_labels") or [], "sample_ips": a.get("sample_ips") or []})
        sans = self._index["sans_meta"] or {}
        return {
            "generated_at": now_iso(),
            "filters": {"hours": hours, "severity": severity or "all", "sources": sources or "all"},
            "event_countries": event_countries,
            "unlocated": {"count": len(unlocated),
                          "items": [{"id": e.get("id"), "title": e.get("title"), "source": e.get("source"), "source_name": e.get("source_name"),
                                     "severity": e.get("severity"), "published": e.get("published"), "url": e.get("url"), "type": e.get("type")}
                                    for e in unlocated[:15]]},
            "attack_sources": {"countries": attacks, "total_ips": sum(a["count"] for a in attacks), "updated_at": sans.get("feed_updated"),
                               "top_labels": ((self.data.get("feeds", {}).get("sans_isc") or {}).get("stats") or {}).get("top_labels") or []},
            "counts": {"events": len(evs), "with_country": sum(c["count"] for c in event_countries), "unlocated": len(unlocated),
                       "countries_with_events": len(event_countries)},
            "note": "Event locations are inferred from headline words (news) or from feed fields (OTX targeted countries). "
                    "Attack sources are source IPs seen by SANS ISC honeypots in the last 7 days, placed at their country's centre - not exact locations.",
        }

    def summary(self):
        evs = self._index["events"]
        now = utc_now()
        c24 = c7 = 0
        by_sev = Counter()
        crit24 = 0
        for e in evs:
            dt = parse_iso(e.get("published"))
            if dt is None:
                continue
            age_h = (now - dt).total_seconds() / 3600.0
            if age_h <= 24:
                c24 += 1
                if e.get("severity") == "critical":
                    crit24 += 1
                by_sev[e.get("severity", "info")] += 1
            if age_h <= 168:
                c7 += 1
        kev = [e for e in evs if e.get("source") == "kev"]
        new_kev = []
        for e in kev:
            dt = parse_iso(e.get("published"))
            if dt and (now - dt).total_seconds() <= 7 * 86400:
                new_kev.append({"cve": (e.get("meta") or {}).get("cve"), "title": e.get("title"), "date": (e.get("published") or "")[:10],
                                "ransomware": bool((e.get("meta") or {}).get("ransomware")), "url": e.get("url")})
        attacks = []
        for a in self._index["attack_sources"][:10]:
            info = COUNTRIES.get(a["code"]) or {}
            attacks.append({"code": a["code"], "name": info.get("name", a["code"]), "count": a["count"],
                            "lat": info.get("lat"), "lon": info.get("lon")})
        feeds = self.feed_list()
        fstatus = {f["id"]: f["status"] for f in feeds}
        sans_stats = ((self.data.get("feeds", {}).get("sans_isc") or {}).get("stats") or {})
        return {
            "updated_at": self.data.get("updated_at"),
            "refreshing": self.refreshing,
            "refresh_note": self.refresh_note,
            "events_total": len(evs),
            "events_24h": c24, "events_7d": c7, "critical_24h": crit24, "counts_24h_by_severity": {s: by_sev.get(s, 0) for s in SEV_ORDER},
            "new_kev_7d": len(new_kev), "recent_kev": new_kev[:8],
            "kev_total": len(kev),
            "top_countries": attacks,
            "attack_sources": {"total_ips": sum(a["count"] for a in self._index["attack_sources"]),
                               "countries": len(self._index["attack_sources"]), "updated_at": self._index["sans_meta"].get("feed_updated") if self._index["sans_meta"] else None,
                               "top_labels": sans_stats.get("top_labels") or []},
            "feeds_total": len(feeds), "feeds_ok": sum(1 for f in feeds if f["status"] == "ok"),
            "feeds_needing_key": sum(1 for f in feeds if f["status"] == "needs_key"),
            "feeds_error": sum(1 for f in feeds if f["status"] == "error"),
            "feeds": [{"id": f["id"], "name": f["name"], "status": f["status"], "kind": f["kind"], "fetched_at": f["fetched_at"], "item_count": f["item_count"]} for f in feeds],
            "fstatus": fstatus,
            "ioc_counts": {k: len(v) for k, v in self._index["iocs"].items()},
        }

    # ---------- blocklists & watchlist ----------
    def blocklist(self):
        return self._index["iocs"]

    def network_ioc(self):
        """High-confidence IOCs for connection / pcap matching (dict keys are iterable sets)."""
        iocs = self._index["iocs"]
        return {"ips": iocs.get("ips") or {}, "domains": iocs.get("domains") or {},
                "hosts": iocs.get("hosts") or {}, "urls": iocs.get("urls") or {}}

    def check_watch(self, value: str):
        v = (value or "").strip()
        if not v:
            return []
        low = v.lower()
        iocs = self._index["iocs"]
        matches = []
        if low in (iocs.get("urls") or {}):
            matches.append({"kind": "url", "value": v, "source": iocs["urls"][low]})
        host = low
        if "://" in low:
            try:
                host = (urllib.parse.urlsplit(v).hostname or "").lower()
            except Exception:
                host = low
        elif "/" in low:
            host = low.split("/", 1)[0]
        if host and (host in (iocs.get("hosts") or {}) or host in (iocs.get("domains") or {})):
            src = (iocs.get("hosts") or {}).get(host) or (iocs.get("domains") or {}).get(host)
            if not any(m["kind"] == "host" and m["value"] == host for m in matches):
                matches.append({"kind": "host", "value": host, "source": src})
        if low in (iocs.get("ips") or {}):
            matches.append({"kind": "ip", "value": v, "source": iocs["ips"][low]})
        return matches
