"""Sable phishing and scam checker - passive URL + message analysis.

Nothing here opens, resolves or visits a link. It combines URL heuristics, brand
lookalike checks, social-engineering phrase checks and optional local blocklist
matches (OpenPhish / URLhaus / ThreatFox / OTX, cached by sable.intel).
"""
from __future__ import annotations

import ipaddress
import re
import urllib.parse

from .util import now_iso, shannon_entropy, truncate

SUSPICIOUS_TLDS = {
    "zip", "mov", "top", "xyz", "tk", "ml", "ga", "cf", "gq", "buzz", "click", "link", "live", "icu", "cam",
    "rest", "sbs", "cfd", "monster", "quest", "lol", "autos", "boats", "bond", "hair", "skin", "beauty", "mom",
    "dad", "lat", "cyou", "wsf", "fit", "xin", "kim", "work", "date", "party", "review", "trade", "stream",
    "download", "racing", "win", "bid", "loan", "men", "science", "accountant", "faith", "webcam", "country",
    "cricket", "gdn", "pw", "cc", "su", "ru", "cn", "tk", "ml", "ga", "cf", "gq", "buzz", "info", "online",
    "site", "shop", "store", "club", "pro", "vip", "app", "dev", "digital", "email", "support", "help", "today",
}
SHORTENERS = {
    "bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "buff.ly", "cutt.ly", "rb.gy", "shorturl.at",
    "rebrand.ly", "lnkd.in", "s.id", "tiny.cc", "adf.ly", "bit.do", "t.ly", "v.gd", "anon.to", "bl.ink",
    "short.io", "soo.gd", "clck.ru", "surl.li", "qrco.de", "snip.ly", "shorte.st", "bc.vc", "u.to", "x.co",
}
CRED_WORDS = [
    "login", "signin", "sign-in", "verify", "verification", "secure", "security", "account", "update", "wallet",
    "confirm", "password", "passwd", "billing", "invoice", "payment", "pay", "support", "helpdesk", "unlock",
    "suspend", "suspended", "limited", "recover", "recovery", "auth", "sso", "portal", "banking", "webscr",
    "alert", "validate", "restore", "reactivate", "refund", "gift", "claim",
]
EXEC_EXT = {"exe", "scr", "msi", "ps1", "hta", "vbs", "bat", "cmd", "dll", "jar", "js", "jse", "wsf", "pif", "com", "lnk", "iso", "img"}
MULTI_SUFFIX = {
    "co.uk", "org.uk", "gov.uk", "ac.uk", "me.uk", "com.au", "net.au", "org.au", "co.jp", "ne.jp", "or.jp",
    "com.br", "com.sg", "com.my", "com.hk", "com.tw", "com.cn", "com.mx", "com.ar", "com.tr", "com.ua", "com.ru",
    "co.za", "co.nz", "co.in", "co.id", "co.kr", "co.th", "co.il", "com.ng", "com.pk", "com.ph", "com.vn",
    "com.co", "com.pe", "com.ec", "com.uy", "co.ke", "com.eg", "com.sa", "com.qa", "com.bd", "com.np",
}
# brand -> official domains (accepted as legitimate for that brand)
BRANDS = {
    "paypal": ["paypal.com", "paypal.me", "paypalobjects.com"],
    "apple": ["apple.com", "icloud.com", "apple.co"],
    "microsoft": ["microsoft.com", "office.com", "office365.com", "live.com", "outlook.com", "onedrive.live.com",
                  "sharepoint.com", "microsoftonline.com", "msn.com", "bing.com", "xbox.com", "azure.com"],
    "google": ["google.com", "youtube.com", "gmail.com", "googleusercontent.com", "withgoogle.com", "g.co", "goo.gl"],
    "amazon": ["amazon.com", "amazon.co.uk", "amazon.de", "amazon.fr", "amazon.it", "amazon.es", "amazon.ca",
               "amazon.in", "amazon.com.au", "amazon.co.jp", "amazonaws.com", "amzn.to", "audible.com"],
    "netflix": ["netflix.com"],
    "facebook": ["facebook.com", "fb.com", "meta.com"],
    "instagram": ["instagram.com"],
    "whatsapp": ["whatsapp.com", "wa.me"],
    "discord": ["discord.com", "discord.gg", "discordapp.com"],
    "linkedin": ["linkedin.com", "lnkd.in"],
    "dropbox": ["dropbox.com"],
    "docusign": ["docusign.com", "docusign.net"],
    "github": ["github.com", "githubusercontent.com", "github.io"],
    "steam": ["steampowered.com", "steamcommunity.com", "steamgames.com"],
    "coinbase": ["coinbase.com"],
    "binance": ["binance.com"],
    "metamask": ["metamask.io"],
    "chase": ["chase.com"],
    "hsbc": ["hsbc.com", "hsbc.co.uk"],
    "barclays": ["barclays.co.uk", "barclays.com"],
    "wellsfargo": ["wellsfargo.com"],
    "revolut": ["revolut.com"],
    "monzo": ["monzo.com"],
    "dhl": ["dhl.com", "dhl.de"],
    "fedex": ["fedex.com"],
    "ups": ["ups.com"],
    "usps": ["usps.com"],
    "hmrc": ["gov.uk"],
    "irs": ["irs.gov"],
    "tiktok": ["tiktok.com"],
    "snapchat": ["snapchat.com"],
    "twitter": ["x.com", "twitter.com"],
    "x": ["x.com"],
    # Australian brands (added in 2.0; short names are matched by word only, not by host substring)
    "woolworths": ["woolworths.com.au", "woolworthsgroup.com.au", "everydayrewards.com.au", "woolworths.co.nz"],
    "everyday rewards": ["everydayrewards.com.au", "woolworths.com.au"],
    "big w": ["bigw.com.au"],
    "bws": ["bws.com.au"],
    "coles": ["coles.com.au", "flybuys.com.au"],
    "flybuys": ["flybuys.com.au", "coles.com.au"],
    "telstra": ["telstra.com.au", "telstra.com"],
    "optus": ["optus.com.au"],
    "nbn": ["nbn.com.au", "nbnco.com.au"],
    "mygov": ["my.gov.au", "mygov.au"],
    "medicare": ["servicesaustralia.gov.au", "medicare.gov.au"],
    "ato": ["ato.gov.au"],
    "services australia": ["servicesaustralia.gov.au"],
    "australia post": ["auspost.com.au"],
    "auspost": ["auspost.com.au"],
    "commbank": ["commbank.com.au"],
    "commonwealth bank": ["commbank.com.au"],
    "anz": ["anz.com.au", "anz.com"],
    "nab": ["nab.com.au"],
    "westpac": ["westpac.com.au"],
    "afterpay": ["afterpay.com", "afterpay.com.au"],
    "linkt": ["linkt.com.au"],
    "bunnings": ["bunnings.com.au"],
    "kmart": ["kmart.com.au"],
    "qantas": ["qantas.com"],
    "idcare": ["idcare.org"],
    "scamwatch": ["scamwatch.gov.au"],
}
BRAND_ALIASES = {
    "microsoft 365": "microsoft", "microsoft365": "microsoft", "office 365": "microsoft", "office365": "microsoft",
    "gmail": "google", "icloud": "apple", "google drive": "google", "one drive": "microsoft", "onedrive": "microsoft",
    "outlook": "microsoft", "hotmail": "microsoft", "windows": "microsoft", "xbox": "microsoft",
    "facebook marketplace": "facebook", "whatsapp": "whatsapp", "apple id": "apple", "amazon prime": "amazon",
    "royal mail": "hmrc", "bank of america": "chase",
    "everydayrewards": "everyday rewards", "everyday rewards card": "everyday rewards", "edr": "everyday rewards",
    "big w": "big w", "the reject shop": "coles", "my gov": "mygov", "my govt": "mygov",
    "services australia": "services australia", "centrelink": "services australia", "medicare card": "medicare",
    "australian taxation office": "ato", "australian tax office": "ato", "tax office": "ato", "ato": "ato",
    "australia post": "australia post", "aus post": "australia post", "post office": "australia post",
    "commonwealth bank": "commbank", "comm bank": "commbank", "cba": "commbank", "anz bank": "anz",
    "national australia bank": "nab", "westpac bank": "westpac", "linkt": "linkt", "linktgo": "linkt",
    "qantas frequent flyer": "qantas", "bunnings warehouse": "bunnings", "afterpay": "afterpay",
}

URL_RE = re.compile(r"https?://[^\s<>\"'\)\]\}]+", re.I)
BARE_DOMAIN_RE = re.compile(
    r"(?<![\w@/.:-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|co|app|dev|info|biz|online|site|"
    r"xyz|top|club|shop|live|link|click|zip|mov|tk|ml|ga|cf|gq|buzz|icu|sbs|cfd|fit|work|cyou|lat|monster|quest|cc|"
    r"gov|edu|uk|de|fr|au|ca|us|ru|cn|in|br|nl|pl|eu|es|it|ch|se|no|dk|fi|ie|nz|za|mx|jp|kr|sg|hk|tw)(?:/[^\s<>\"'\)\]]*)?",
    re.I,
)
IPV4_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
SIGNAL_GROUPS = [
    ("urgency", "Urgency or threats", 22, [
        r"\b(?:within|in)\s+(?:the\s+next\s+)?(?:24|48|12|2|3)\s*hours?\b", r"\burgent(?:ly)?\b", r"\bimmediately\b",
        r"\bfinal\s+(?:warning|notice|reminder)\b", r"\blast\s+chance\b", r"\bact\s+now\b", r"\bexpires?\s+(?:today|soon)\b",
        r"\b(?:account|profile|service|access|subscription|card)\s+(?:will|is\s+going\s+to|has\s+been)\s+(?:be\s+)?(?:suspended|closed|deleted|locked|terminated|limited|deactivated)\b",
        r"\bavoid\s+(?:suspension|closure|deactivation|termination)\b", r"\bfailure\s+to\s+(?:comply|respond|verify|update|pay)\b",
        r"\b(?:suspended|locked|compromised)\s+(?:account|profile|card)\b", r"\bwithin\s+48\s+hours\s+or\b",
    ]),
    ("credentials", "Asks for passwords, codes or personal details", 32, [
        r"\bverify\s+your\s+(?:account|identity|details|information|email|password|payment|card)\b",
        r"\bconfirm\s+your\s+(?:password|identity|account|details|billing|card)\b",
        r"\b(?:enter|re-?enter|update|provide|submit|confirm)\s+(?:your\s+)?(?:password|pin|login|credentials|card\s+(?:number|details)|one[- ]time|otp|2fa|mfa|verification\s+code|security\s+code)\b",
        r"\bone[- ]time\s+(?:code|password|pin)\b", r"\b(?:otp|2fa\s+code|two[- ]factor\s+code|verification\s+code)\b",
        r"\blogin\s+credentials\b", r"\bupdate\s+your\s+payment\s+(?:method|details|information)\b", r"\bvalidate\s+your\s+account\b",
    ]),
    ("payment", "Pushes gift cards, crypto or unusual payments", 32, [
        r"\bgift\s+cards?\b", r"\b(?:itunes|steam|google\s+play|amazon)\s+(?:gift\s+)?cards?\b",
        r"\b(?:bitcoin|btc|usdt|crypto(?:currency)?|monero)\b", r"\bwire\s+transfer\b", r"\bwestern\s+union\b",
        r"\bmoneygram\b", r"\bzelle\b", r"\bcash\s+app\b", r"\bbank\s+transfer\b", r"\bseed\s+phrase\b",
        r"\brecovery\s+phrase\b", r"\bwallet\s+phrase\b",
    ]),
    ("secrecy", "Asks to keep it secret", 25, [
        r"\b(?:don'?t|do\s+not|never)\s+tell\s+(?:anyone|anybody|your\s+(?:bank|manager|family|wife|husband|colleagues|boss))\b",
        r"\bkeep\s+(?:this|it)\s+(?:confidential|secret|between\s+us|quiet)\b", r"\bbetween\s+us\b", r"\bdon'?t\s+inform\b",
        r"\bdo\s+not\s+discuss\s+(?:this|it)\s+with\b",
    ]),
    ("impersonation", "Claims to be a trusted organisation or authority", 15, [
        r"\b(?:microsoft|apple|google|paypal|amazon|netflix|facebook|instagram|whatsapp|dhl|fedex|ups|usps|hmrc|irs|chase|hsbc|barclays|revolut|coinbase|binance)\s+(?:support|security|team|account|billing|service|helpdesk|account\s+team)\b",
        r"\b(?:your\s+)?(?:bank|it\s+department|it\s+support|helpdesk|security\s+team|technical\s+support|account\s+team)\b",
        r"\b(?:police|government|tax\s+office|law\s+enforcement|fraud\s+department)\b",
    ]),
    ("lure", "Too-good-to-be-true offer", 25, [
        r"\byou(?:'ve|\s+have)?\s+won\b", r"\bclaim\s+your\s+(?:prize|reward|gift|refund|winnings|bonus)\b",
        r"\b(?:lottery|jackpot|sweepstakes)\b", r"\bfree\s+gift\b", r"\bguaranteed\s+(?:returns?|profits?|income)\b",
        r"\bdouble\s+your\s+(?:money|bitcoin|crypto|investment)\b", r"\binvestment\s+opportunity\b", r"\bwork\s+from\s+home\b",
        r"\bearn\s+(?:up\s+to\s+)?[$£€]\d", r"\bpassive\s+income\b", r"\brisk[- ]free\b", r"\blimited[- ]time\s+offer\b",
        r"\bexclusive\s+offer\b", r"\bselected\s+(?:as\s+a\s+)?winner\b", r"\byou\s+were\s+selected\b",
    ]),
    ("blackmail", "Sextortion or blackmail threat", 45, [
        r"\byour\s+(?:webcam|computer|phone|device|account|email|pc)\s+(?:has\s+been|was)\s+(?:hacked|compromised|infected)\b",
        r"\bi\s+have\s+(?:your|access\s+to\s+your)\s+(?:contacts|videos|photos|passwords|messages|webcam|pictures)\b",
        r"\bpay\s+(?:me\s+|us\s+)?(?:in\s+)?(?:bitcoin|btc|crypto|money)\b",
        r"\b(?:i\s+will|we\s+will)\s+(?:release|publish|share|send|leak)\s+(?:your|the)\s+(?:videos|photos|pictures|data|files)\b",
    ]),
    ("tech_support", "Fake tech-support scare", 30, [
        r"\byour\s+(?:computer|pc|device|phone|system)\s+(?:is|has\s+been)\s+(?:infected|hacked|compromised)\b",
        r"\bcall\s+(?:this|our)\s+(?:number|support|helpdesk)\b", r"\bcall\s+us\s+immediately\b",
        r"\bmicrosoft\s+(?:support|technician)\s+(?:has\s+detected|detected)\b",
    ]),
    ("attachment", "Pushes an attachment or macro", 22, [
        r"\bopen\s+(?:the\s+)?attach(?:ed|ment)\b", r"\bsee\s+(?:the\s+)?attached\b",
        r"\battached\s+(?:invoice|receipt|document|statement|file|report|order|bill|remittance)\b",
        r"\benable\s+(?:editing|macros?|content)\b", r"\bdownload\s+(?:the\s+)?(?:attachment|document|file)\b",
        r"\b(?:invoice|receipt|statement|order|remittance|shipping)[-_ ]?(?:copy|details|info|document|number)?[-_ ]?\d*\.(?:zip|rar|7z|html?|exe|scr|iso|img|lnk|hta)\b",
        r"\b(?:\.zip|\.rar|\.7z|\.exe|\.scr|\.hta|\.lnk|\.iso|\.img)\b",
    ]),
    ("legal_threat", "Threatens legal action or fines", 28, [
        r"\bunpaid\s+(?:tax|fine|toll|invoice|balance)\b", r"\barrest\s+warrant\b",
        r"\blegal\s+action\s+will\s+be\s+taken\b", r"\byou\s+will\s+be\s+(?:fined|arrested|prosecuted|charged)\b",
    ]),
    ("generic_greeting", "Generic greeting", 8, [
        r"\bdear\s+(?:customer|user|client|member|account\s+holder|valued\s+customer|sir/madam|sir\s+or\s+madam)\b",
    ]),
]
_GROUP_RES = [(gid, label, weight, [re.compile(p, re.I) for p in pats]) for gid, label, weight, pats in SIGNAL_GROUPS]
CEO_URGENT = re.compile(r"\b(?:are\s+you\s+at\s+your\s+desk|are\s+you\s+available|need\s+(?:a|your)\s+(?:favour|favor|help)|urgent\s+(?:request|matter|task|payment|transfer)|can\s+you\s+do\s+me\s+a\s+favou?r|i\s+need\s+you\s+to)\b", re.I)
CEO_PAY = re.compile(r"\b(?:transfer|payment|gift\s+cards?|wire|buy|purchase|pay|send\s+money|send\s+funds)\b", re.I)


def registrable_domain(host: str) -> str:
    host = (host or "").strip(".").lower()
    parts = [p for p in host.split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if ".".join(parts[-2:]) in MULTI_SUFFIX:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _norm_homoglyph(s: str) -> str:
    s = s.lower()
    for a, b in (("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"), ("7", "t"), ("rn", "m"), ("vv", "w"), ("cl", "d")):
        s = s.replace(a, b)
    return re.sub(r"[^a-z0-9]", "", s)


def _brand_match(host: str, reg: str):
    """Return (brand, official_domains) if host contains a brand name but is not on its official domains."""
    host_l = host.lower()
    reg_l = reg.lower()
    compact = _norm_homoglyph(host_l)
    labels = [l for l in host_l.split(".") if l]
    for brand, official in BRANDS.items():
        if len(brand) < 4:
            continue  # short names like 'ato' or 'anz' are matched on full words, not host substrings
        is_official = any(reg_l == d or host_l == d or host_l.endswith("." + d) or reg_l.endswith("." + d) for d in official)
        if is_official:
            continue
        if brand in compact or brand in labels:
            return brand, official
    return None


def _flag(flags, fid, label, weight, detail):
    flags.append({"id": fid, "label": label, "weight": weight, "detail": detail})


def _advice(verdict: str) -> list:
    if verdict == "likely_phishing":
        return [
            "Do not click links, open attachments, reply, or send money, passwords or one-time codes.",
            "Report it as phishing and then delete it.",
            "If you already acted, change the password through the official app or site and call your bank using the number on your card.",
            "Turn on two-factor authentication on the real account.",
        ]
    if verdict == "suspicious":
        return [
            "Do not enter passwords, codes or payment details from this message.",
            "Verify the sender through a channel you already trust (not the contact details in the message).",
            "Go to the official website or app yourself instead of using the link.",
            "When unsure, delete it and report it.",
        ]
    return [
        "No common scam signs were found, but stay careful with money, passwords and one-time codes.",
        "Check unexpected urgent requests through a second channel.",
    ]


def _blocklist_lookup(url_norm: str, host: str, blocklist):
    if not blocklist:
        return None, None
    urls = blocklist.get("urls") or {}
    hosts = blocklist.get("hosts") or {}
    cands = {url_norm, url_norm.rstrip("/"), url_norm.replace("https://", "http://"), url_norm.replace("http://", "https://")}
    for c in cands:
        if c in urls:
            return "url", urls[c]
    bare = host[4:] if host.startswith("www.") else host
    for h in (host, bare, "www." + bare):
        if h in hosts:
            return "host", hosts[h]
    return None, None


def check_url(url: str, blocklist: dict | None = None) -> dict:
    """Passive URL analysis. Never opens the link."""
    raw = (url or "").strip().strip('<>"\'')
    flags = []
    checked_at = now_iso()
    result = {
        "input": raw, "normalized": raw, "host": "", "registrable_domain": "", "flags": flags, "score": 0,
        "verdict": "low", "label": "No strong phishing signs", "blocklist": None, "advice": _advice("low"),
        "checked_at": checked_at, "note": "Passive check only. The link was not opened or resolved.",
    }
    if not raw:
        result["error"] = "No URL supplied."
        return result
    m = re.match(r"^([a-zA-Z][a-zA-Z0-9+.\-]*):", raw)
    scheme = m.group(1).lower() if m else ""
    if scheme in ("javascript", "data", "vbscript", "file"):
        _flag(flags, "dangerous_scheme", "Dangerous link type (" + scheme + ":)", 85, "This link type can run code or embed a fake page.")
        return _finish_url(result, flags, blocklist)
    work = raw
    if scheme not in ("http", "https"):
        _flag(flags, "no_scheme", "No http(s):// prefix", 10, "A link without a scheme may be hiding where it really goes.")
        work = "http://" + raw.lstrip("/")
        scheme_used = "http"
    else:
        scheme_used = scheme
    try:
        parts = urllib.parse.urlsplit(work)
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except Exception:
        result["error"] = "This does not look like a valid URL."
        return result
    if not host:
        result["error"] = "No host name found in the URL."
        return result
    try:
        host_ascii = host.encode("idna").decode("ascii")
    except Exception:
        host_ascii = host
    host_unicode = host
    if "xn--" in host_ascii:
        try:
            host_unicode = host_ascii.encode("ascii").decode("idna")
        except Exception:
            host_unicode = host
        _flag(flags, "punycode", "Punycode (xn--) domain", 45, "Punycode can make a foreign domain look like a familiar brand (homoglyph attack).")
    if any(ord(c) > 127 for c in host_unicode):
        _flag(flags, "non_ascii_host", "Non-ASCII characters in the domain", 35, "Look-alike letters from other alphabets are common in phishing domains.")
    if IPV4_RE.match(host):
        try:
            ipaddress.ip_address(host)
            _flag(flags, "ip_literal", "Uses a raw IP address instead of a domain", 45, "Legitimate brands rarely send users to a bare IP address.")
        except ValueError:
            pass
    elif ":" in host and re.match(r"^[0-9a-f:]+$", host):
        _flag(flags, "ip_literal", "Uses a raw IP address instead of a domain", 45, "Legitimate brands rarely send users to a bare IP address.")
    if parts.username or "@" in (parts.netloc or ""):
        _flag(flags, "userinfo", "Contains '@' before the host", 40, "Everything before '@' is ignored by browsers; the real site is after it.")
    reg = registrable_domain(host_ascii)
    path = parts.path or ""
    query = parts.query or ""
    url_norm = urllib.parse.urlunsplit((scheme_used, host_ascii + ((":" + str(port)) if port else ""), path, query, ""))
    result.update({"host": host_ascii, "host_display": host_unicode, "registrable_domain": reg, "normalized": url_norm,
                   "scheme": scheme_used, "port": port})
    tld = reg.rsplit(".", 1)[-1] if "." in reg else ""
    bare = host_ascii[4:] if host_ascii.startswith("www.") else host_ascii
    if bare in SHORTENERS or reg in SHORTENERS:
        _flag(flags, "shortener", "URL shortener hides the real destination", 25, "You cannot see where this link goes until it is opened.")
    if tld in SUSPICIOUS_TLDS:
        _flag(flags, "tld", "Domain ends in a high-abuse TLD (.%s)" % tld, 22, "This ending is often used for cheap, disposable phishing domains.")
    if scheme_used == "http":
        _flag(flags, "no_https", "Not HTTPS (unencrypted)", 10, "Traffic to this site is not encrypted.")
    if port and port not in (80, 443):
        _flag(flags, "port", "Unusual port (: %d)" % port, 25, "Websites normally run on port 80 or 443; other ports are unusual.")
    # credential / lure words
    host_words = host_ascii + " " + path + " " + query
    cred_hits = [w for w in CRED_WORDS if re.search(r"(?<![a-z])" + re.escape(w) + r"(?![a-z])", host_words, re.I)]
    brand_info = _brand_match(host_ascii, reg)
    labels = host_ascii.split(".")
    if len(labels) >= 6:
        _flag(flags, "subdomains", "Very deep subdomain chain (%d labels)" % len(labels), 22, "Long chains of subdomains are used to hide the real domain.")
    if len(host_ascii) > 45:
        _flag(flags, "long_host", "Unusually long host name", 14, "Long host names can hide the real domain far to the left.")
    if host_ascii.count("-") >= 3:
        _flag(flags, "hyphens", "Many hyphens in the host name", 16, "Phishing domains often chain words with hyphens, e.g. secure-login-bank.")
    if re.search(r"\d", ".".join(labels[:-1])) and re.search(r"[a-z]", ".".join(labels[:-1])):
        _flag(flags, "digits", "Letters and digits mixed in the domain name", 10, "Common in look-alike domains such as paypa1-secure.com.")
    if len(raw) > 140:
        _flag(flags, "long_url", "Very long URL (%d characters)" % len(raw), 14, "Long URLs can push the real domain out of view and hide parameters.")
    if cred_hits:
        _flag(flags, "cred_words", "Credential or payment words in the URL: " + ", ".join(sorted(set(cred_hits))[:5]), 24,
              "Words like 'login', 'verify' or 'wallet' in a link are common in phishing.")
    if brand_info:
        brand, official = brand_info
        if cred_hits:
            _flag(flags, "brand_lookalike", "Looks like the brand '%s' but is not on its official domain" % brand, 55,
                  "Official domains for %s include %s. This link uses %s." % (brand, ", ".join(official[:3]), reg))
        else:
            _flag(flags, "brand_lookalike", "Contains the brand '%s' but is not on its official domain" % brand, 45,
                  "Official domains for %s include %s. This link uses %s." % (brand, ", ".join(official[:3]), reg))
        if brand in host_ascii and not host_ascii.startswith(brand + ".") and not reg.startswith(brand + "."):
            _flag(flags, "brand_subdomain", "Brand '%s' is only in a subdomain, path or suffix" % brand, 15, "The real owner of the site is %s." % reg)
    # top-level domain label entropy (random-looking)
    mid = labels[-2] if len(labels) >= 2 else labels[0]
    if len(mid) >= 14 and shannon_entropy(mid) > 3.4 and not mid.isalpha():
        _flag(flags, "random_domain", "Random-looking domain name", 20, "Long random strings are typical of automatically generated phishing domains.")
    if re.search(r"@", path + query):
        _flag(flags, "at_in_path", "'@' inside the path or query", 12, "Sometimes used to confuse URL parsers.")
    if re.search(r"(%[0-9a-fA-F]{2}){5,}", raw):
        _flag(flags, "encoded", "Heavily percent-encoded URL", 16, "Encoding hides the real characters from filters and from you.")
    if re.search(r"(?:^|[/?&=._-])(?:redirect|url|next|goto|return|continue|target|dest|r)=https?%3a|(?:^|[/?&=._-])(?:redirect|url|next|goto|return|continue|target|dest|r)=https?://", raw, re.I):
        _flag(flags, "redirect_param", "Open-redirect style parameter", 16, "The link may send you to a different site after clicking.")
    path_ext = (path.rsplit(".", 1)[-1] if "." in path.rsplit("/", 1)[-1] else "").lower()
    if path_ext in EXEC_EXT:
        _flag(flags, "exec_download", "Links directly to an executable or script (.%s)" % path_ext, 50, "Downloading and opening this file can infect your device.")
    if re.search(r"\.(?:pdf|docx?|xlsx?|jpg|jpeg|png|txt|zip)(?:\.(?:exe|scr|hta|js|vbs|bat|cmd|ps1|msi))(?:\?|$)", path, re.I):
        _flag(flags, "double_ext", "Double file extension in the path", 35, "Files like invoice.pdf.exe are a classic malware trick.")
    # blocklist
    kind, source = _blocklist_lookup(url_norm, host_ascii, blocklist)
    if kind == "url":
        _flag(flags, "blocklist_url", "Exact URL is on the %s blocklist" % source, 92, "This exact link was reported as malicious/phishing.")
        result["blocklist"] = {"match": "exact_url", "source": source}
    elif kind == "host":
        _flag(flags, "blocklist_host", "Host is on the %s blocklist" % source, 58,
              "The host was reported as malicious/phishing. Shared hosting can occasionally cause false matches.")
        result["blocklist"] = {"match": "host", "source": source}
    return _finish_url(result, flags, blocklist)


def _finish_url(result, flags, blocklist):
    score = min(100, int(sum(f["weight"] for f in flags)))
    result["flags"] = flags
    result["score"] = score
    if score >= 60:
        result["verdict"], result["label"] = "likely_phishing", "Likely phishing"
    elif score >= 30:
        result["verdict"], result["label"] = "suspicious", "Suspicious"
    else:
        result["verdict"], result["label"] = "low", "No strong phishing signs"
    result["advice"] = _advice(result["verdict"])
    result["summary"] = _url_summary(result)
    return result


def _url_summary(r: dict) -> str:
    if r["verdict"] == "likely_phishing":
        top = "; ".join(f["label"] for f in sorted(r["flags"], key=lambda f: -f["weight"])[:3])
        return "Likely phishing (%d/100): %s." % (r["score"], top)
    if r["verdict"] == "suspicious":
        top = "; ".join(f["label"] for f in sorted(r["flags"], key=lambda f: -f["weight"])[:2])
        return "Suspicious (%d/100): %s." % (r["score"], top)
    return "No strong phishing signs (%d/100). The link was not opened." % r["score"]


def _extract_urls(text: str, limit: int = 10) -> list:
    urls, seen = [], set()
    for m in URL_RE.finditer(text or ""):
        u = m.group(0).rstrip(".,;:!?")
        if u and u.lower() not in seen:
            seen.add(u.lower())
            urls.append(u)
    stripped = URL_RE.sub(" ", text or "")
    for m in BARE_DOMAIN_RE.finditer(stripped):
        cand = m.group(0).rstrip(".,;:!?")
        if not cand or "." not in cand:
            continue
        low = cand.lower()
        if low.startswith(("www.", "http")) or low in seen:
            if not low.startswith("http"):
                cand = "http://" + cand
                urls.append(cand)
            continue
        if low.endswith((".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf", ".docx", ".xlsx")) and "//" not in cand:
            continue
        seen.add(low)
        urls.append("http://" + cand)
    return urls[:limit]


def check_message(text: str, blocklist: dict | None = None) -> dict:
    """Check an email/SMS/DM or a single URL for phishing and scam signs. Passive only."""
    text = (text or "").strip()
    checked_at = now_iso()
    if not text:
        return {"error": "Paste a message or a link to check.", "checked_at": checked_at}
    text_l = text.lower()
    group_hits = []
    score = 0
    for gid, label, weight, regexes in _GROUP_RES:
        matched = []
        for rx in regexes:
            for m in rx.finditer(text):
                ev = truncate(m.group(0), 80)
                if ev not in matched:
                    matched.append(ev)
        if matched:
            group_hits.append({"id": gid, "label": label, "weight": weight, "matches": matched[:4]})
            score += weight
    if CEO_URGENT.search(text) and CEO_PAY.search(text):
        group_hits.append({"id": "ceo_fraud", "label": "Impersonates a boss or colleague asking for an urgent payment", "weight": 40,
                           "matches": [truncate(CEO_URGENT.search(text).group(0), 60), truncate(CEO_PAY.search(text).group(0), 60)]})
        score += 40
    # Brand mentions and mismatched links
    mentioned = {}
    for alias, brand in BRAND_ALIASES.items():
        if re.search(r"(?<![a-z])" + re.escape(alias) + r"(?![a-z])", text, re.I):
            mentioned[alias] = brand
    for brand in BRANDS:
        if len(brand) >= 3 and brand != "x" and re.search(r"(?<![a-z])" + re.escape(brand) + r"(?![a-z])", text, re.I):
            mentioned.setdefault(brand, brand)
    urls = _extract_urls(text)
    url_results = [check_url(u, blocklist) for u in urls]
    mismatch = []
    for res in url_results:
        reg = res.get("registrable_domain") or ""
        hostl = res.get("host") or ""
        if not reg:
            continue
        for alias, brand in mentioned.items():
            official = BRANDS.get(brand, [])
            if any(reg == d or reg.endswith("." + d) or hostl.endswith("." + d) for d in official):
                continue
            mismatch.append((alias, brand, reg))
    seen_pairs = set()
    uniq_mismatch = []
    for alias, brand, reg in mismatch:
        if (brand, reg) not in seen_pairs:
            seen_pairs.add((brand, reg))
            uniq_mismatch.append((alias, brand, reg))
    # Scam & voice check (AI-written scams, fake support, fake loyalty rewards, voice-clone scripts)
    scam_res = None
    scam_score = 0
    try:
        from . import scamcheck
        scam_res = scamcheck.analyze(text)
        if scam_res.get("verdict") in ("likely_scam", "suspicious"):
            sg = sorted(scam_res.get("groups") or [], key=lambda g: -int(g.get("weight") or 0))[:3]
            w = 36 if scam_res["verdict"] == "likely_scam" else 22
            if sg:
                top = sg[0]
                matches = [m for g in sg for m in (g.get("matches") or [])[:2]][:4]
                group_hits.append({"id": "scam_" + top["id"], "label": "Scam pattern: " + top["label"].lower(), "weight": w, "matches": matches})
                score += w
            scam_score = int(scam_res.get("score") or 0)
    except Exception:  # noqa: BLE001 - the scam check must never break the phishing check
        scam_res = None
    mismatch_weight = 45 if uniq_mismatch else 0
    max_url = max((u.get("score", 0) for u in url_results if not u.get("error")), default=0)
    total = min(100, max(score + (10 if (group_hits and max_url >= 30) else 0), max_url, scam_score,
                          mismatch_weight + min(20, score // 3 if uniq_mismatch else 0)))
    verdict = "likely_phishing" if total >= 55 else ("suspicious" if total >= 30 else "low")
    label = {"likely_phishing": "Likely phishing / scam", "suspicious": "Suspicious - check before acting", "low": "No strong scam signs"}[verdict]

    flags = []
    for g in group_hits:
        for mt in g["matches"]:
            flags.append({"label": g["label"], "evidence": mt})
    for alias, brand, reg in uniq_mismatch:
        flags.append({"label": "Mentions %s, but a link goes to %s instead of an official domain" % (alias, reg), "evidence": reg})
    for u in url_results:
        for f in sorted(u.get("flags", []), key=lambda f: -f["weight"])[:4]:
            if f["weight"] >= 22:
                flags.append({"label": "Link " + (u.get("host") or "?") + ": " + f["label"], "evidence": f.get("detail", "")})

    if verdict == "likely_phishing":
        top = [g["label"].lower() for g in sorted(group_hits, key=lambda g: -g["weight"])[:2]]
        if uniq_mismatch:
            top.append("brand name does not match the link")
        summary = "Likely phishing or scam (%d/100)" % total + (": " + ", ".join(top) if top else "") + "."
    elif verdict == "suspicious":
        summary = "Suspicious (%d/100): some scam signs were found. Verify before acting." % total
    else:
        summary = "No strong scam signs found (%d/100). Links were not opened." % total

    return {
        "input_excerpt": truncate(text, 160), "score": total, "verdict": verdict, "label": label, "summary": summary,
        "signal_groups": group_hits,
        "brand_mismatches": [{"mentioned": a, "brand": b, "link_domain": r} for a, b, r in uniq_mismatch],
        "flags": flags[:20], "urls": url_results, "advice": _advice(verdict), "checked_at": checked_at,
        "scam": ({"score": scam_res.get("score"), "verdict": scam_res.get("verdict"), "label": scam_res.get("label"),
                  "groups": [{"id": g["id"], "label": g["label"]} for g in (scam_res.get("groups") or [])],
                  "ai_text": scam_res.get("ai_text")} if scam_res and not scam_res.get("error") else None),
        "note": "Passive check: links were not opened or resolved. Pattern checks can miss scams and can flag honest messages.",
    }
