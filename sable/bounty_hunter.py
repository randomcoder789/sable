"""Bug bounty auto hunter: bounded asyncio pipeline with safe, read-only web checks.

Every request is GET/HEAD (or a TLS handshake) and every target passes the scope guard before any check runs.
No exploitation, no brute force, no fuzzing floods, no data extraction: checks only read public responses.
"""
from __future__ import annotations

import asyncio
import http.client
import json
import re
import socket
import ssl
import time
import urllib.parse

from . import __version__, detections
from .bounty import (DEFAULT_LIMITS, HARD_LIMITS, build_draft, finding_fingerprint, parse_target, scope_check)
from .util import now_iso, sha1_short, shannon_entropy, truncate

PROBE_ORIGIN = "https://sable-probe.example"  # reserved .example domain: never resolves, harmless redirect target
USER_AGENT = "Sable/" + __version__ + " (bug bounty helper; in-scope read-only checks)"

# Check catalogue. "rules" links each check to the Advanced Detection rule IDs it reuses.
CHECK_META = [
    {"id": "headers", "label": "Security headers", "short": "Missing headers", "severity": "low", "rules": []},
    {"id": "clickjacking", "label": "Clickjacking", "short": "Frame protection", "severity": "low", "rules": []},
    {"id": "cookies", "label": "Cookie flags", "short": "Cookie flags", "severity": "low", "rules": []},
    {"id": "cors", "label": "CORS", "short": "CORS misconfig", "severity": "medium", "rules": []},
    {"id": "tls", "label": "TLS and certificate", "short": "TLS", "severity": "medium", "rules": []},
    {"id": "exposed", "label": "Exposed files", "short": "Exposed files", "severity": "medium", "rules": ["web_path_traversal"]},
    {"id": "secrets", "label": "Secrets in JS", "short": "Leaked secrets", "severity": "high", "rules": []},
    {"id": "redirect", "label": "Open redirect", "short": "Open redirect", "severity": "medium", "rules": []},
    {"id": "listing", "label": "Directory listing", "short": "Dir listing", "severity": "low", "rules": []},
    {"id": "takeover", "label": "Subdomain takeover", "short": "Takeover hint", "severity": "high", "rules": []},
    {"id": "default", "label": "Default pages and panels", "short": "Default panels", "severity": "medium", "rules": ["web_scanner_probe", "web_auth_bypass"]},
    {"id": "components", "label": "Outdated components (CVEs)", "short": "Old components", "severity": "medium", "rules": []},
    {"id": "injection", "label": "Injection probe (read-only)", "short": "Injection probe", "severity": "high", "rules": ["web_sqli", "web_xss"]},
]
CHECK_IDS = [c["id"] for c in CHECK_META]
CHECK_LABEL = {c["id"]: c["label"] for c in CHECK_META}
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Detection rules that deliberately have no hunter probe (brute force is never run).
EXCLUDED_RULES = ["web_login_bruteforce", "web_ssrf"]  # brute force is never run; SSRF needs an out-of-band listener

EXPOSED_PATHS = ["/.env", "/.git/HEAD", "/.git/config", "/.svn/entries", "/.aws/credentials", "/.htpasswd",
                 "/web.config", "/backup.zip", "/backup.sql", "/database.sql", "/dump.sql", "/.DS_Store"]
LISTING_PATHS = ["/uploads/", "/images/", "/assets/", "/files/", "/backup/", "/backups/", "/data/", "/logs/", "/static/", "/downloads/"]
DEFAULT_PATHS = ["/server-status", "/server-info", "/phpinfo.php", "/actuator", "/actuator/env", "/manager/html",
                 "/swagger-ui.html", "/swagger-ui/index.html", "/v2/api-docs", "/jenkins/", "/debug/pprof/"]
REDIRECT_PARAMS = ["next", "url", "redirect", "redirect_uri", "return", "returnUrl", "continue", "dest", "goto", "link", "callback", "to"]
INJECT_PARAMS = ["q", "id", "search", "page"]
SQL_ERROR_RE = re.compile(
    r"(?i)(you have an error in your sql syntax|warning:\s*mysql|mysqli?_|unclosed quotation mark after the character string|"
    r"quoted string not properly terminated|pg_query\(\)|postgresql query failed|syntax error at or near|ora-\d{5}|sqlstate\[|"
    r"odbc sql server driver|sqlite3?\.operationalerror|sqlite error|jdbc\.sql|microsoft ole db provider for (odbc|sql server)|"
    r"supplied argument is not a valid (mysql|postgresql)|microsoft odbc sql server driver|invalid query)")

# Subdomain takeover fingerprints: a dangling CNAME to one of these providers plus the provider's "unclaimed" page.
TAKEOVER_FINGERPRINTS = [
    {"suffix": "github.io", "provider": "GitHub Pages", "rx": r"(?i)there isn't a github pages site here|404 there is not a github pages site here"},
    {"suffix": "herokuapp.com", "provider": "Heroku", "rx": r"(?i)no such app|there's nothing here, yet"},
    {"suffix": "herokudns.com", "provider": "Heroku", "rx": r"(?i)no such app|there's nothing here, yet"},
    {"suffix": "s3.amazonaws.com", "provider": "Amazon S3", "rx": r"(?i)nosuchbucket|the specified bucket does not exist"},
    {"suffix": "cloudfront.net", "provider": "Amazon CloudFront", "rx": r"(?i)error:\s*the request could not be satisfied"},
    {"suffix": "azurewebsites.net", "provider": "Azure App Service", "rx": r"(?i)error 404 - web app not found|doesn't exist"},
    {"suffix": "cloudapp.azure.com", "provider": "Azure", "rx": r"(?i)error 404 - web app not found|doesn't exist"},
    {"suffix": "wordpress.com", "provider": "WordPress.com", "rx": r"(?i)doesn.t exist|isn.t connected to a site"},
    {"suffix": "readthedocs.io", "provider": "Read the Docs", "rx": r"(?i)unknown to read the docs|no longer available"},
    {"suffix": "surge.sh", "provider": "Surge", "rx": r"(?i)project not found|404\s*-\s*project not found"},
    {"suffix": "bitbucket.io", "provider": "Bitbucket", "rx": r"(?i)repository not found"},
    {"suffix": "pantheonsite.io", "provider": "Pantheon", "rx": r"(?i)the gods are wise, but do not know of the site|404 unknown site"},
    {"suffix": "myshopify.com", "provider": "Shopify", "rx": r"(?i)sorry, this shop is currently unavailable"},
    {"suffix": "tumblr.com", "provider": "Tumblr", "rx": r"(?i)there's nothing here|whatever you were looking for doesn't live here"},
    {"suffix": "ghost.io", "provider": "Ghost", "rx": r"(?i)domain error|failed to resolve"},
    {"suffix": "netlify.app", "provider": "Netlify", "rx": r"(?i)page not found|not found - request id"},
    {"suffix": "fly.dev", "provider": "Fly.io", "rx": r"(?i)app not found|could not find app"},
    {"suffix": "vercel.app", "provider": "Vercel", "rx": r"(?i)deployment_not_found|the deployment could not be found"},
]

# Known vulnerable version ranges for components Sable can recognise from headers or HTML.
COMPONENT_CVES = [
    {"product": "apache", "label": "Apache HTTP Server", "rows": [
        {"at_least": "2.4.49", "below": "2.4.51", "severity": "critical", "fixed": "2.4.51",
         "cves": ["CVE-2021-41773", "CVE-2021-42013"],
         "summary": "Path traversal and remote code execution in Apache HTTP Server 2.4.49 and 2.4.50."},
    ]},
    {"product": "nginx", "label": "nginx", "rows": [
        {"at_least": "0.5.6", "below": "1.20.1", "severity": "high", "fixed": "1.20.1", "cves": ["CVE-2021-23017"],
         "summary": "Off-by-one in the nginx resolver can lead to worker process crash or memory overwrite (1.20.0 and earlier)."},
    ]},
    {"product": "jquery", "label": "jQuery", "rows": [
        {"below": "3.5.0", "severity": "medium", "fixed": "3.5.0", "cves": ["CVE-2020-11022", "CVE-2020-11023"],
         "summary": "Cross-site scripting in jQuery.htmlPrefilter / DOM manipulation methods (fixed in 3.5.0)."},
        {"below": "3.4.0", "severity": "medium", "fixed": "3.4.0", "cves": ["CVE-2019-11358"],
         "summary": "Prototype pollution in jQuery.extend(true, ...) (fixed in 3.4.0)."},
        {"below": "3.0.0", "severity": "medium", "fixed": "3.0.0", "cves": ["CVE-2015-9251"],
         "summary": "Cross-site scripting when cross-domain ajax requests are performed (fixed in 3.0.0)."},
    ]},
    {"product": "bootstrap", "label": "Bootstrap", "rows": [
        {"below": "3.4.1", "severity": "medium", "fixed": "3.4.1", "cves": ["CVE-2018-14040", "CVE-2018-14042", "CVE-2019-8331"],
         "summary": "Cross-site scripting in Bootstrap tooltip, collapse and affix plugins (fixed in 3.4.1)."},
        {"at_least": "4.0.0", "below": "4.3.1", "severity": "medium", "fixed": "4.3.1", "cves": ["CVE-2019-8331"],
         "summary": "Cross-site scripting in the Bootstrap tooltip plugin (fixed in 4.3.1)."},
    ]},
    {"product": "lodash", "label": "Lodash", "rows": [
        {"below": "4.17.21", "severity": "high", "fixed": "4.17.21", "cves": ["CVE-2021-23337", "CVE-2020-8203"],
         "summary": "Command injection in lodash.template and prototype pollution in zipObjectDeep (fixed in 4.17.21)."},
    ]},
    {"product": "wordpress", "label": "WordPress", "rows": [
        {"below": "5.8.3", "severity": "high", "fixed": "5.8.3", "cves": ["CVE-2022-21661", "CVE-2022-21664"],
         "summary": "SQL injection through WP_Query and stored cross-site scripting (fixed in WordPress 5.8.3)."},
    ]},
]

SECRET_PATTERNS = [
    {"id": "aws_access_key", "label": "AWS access key ID", "severity": "high", "confidence": "high",
     "rx": re.compile(r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b")},
    {"id": "github_token", "label": "GitHub token", "severity": "high", "confidence": "high",
     "rx": re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,})\b")},
    {"id": "slack_token", "label": "Slack token", "severity": "high", "confidence": "high",
     "rx": re.compile(r"\b(xox[abprs]-[A-Za-z0-9-]{10,})\b")},
    {"id": "slack_webhook", "label": "Slack webhook URL", "severity": "medium", "confidence": "high",
     "rx": re.compile(r"(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+)")},
    {"id": "stripe_secret", "label": "Stripe secret key", "severity": "critical", "confidence": "high",
     "rx": re.compile(r"\b(sk_live_[0-9a-zA-Z]{24,})\b")},
    {"id": "sendgrid_key", "label": "SendGrid API key", "severity": "high", "confidence": "high",
     "rx": re.compile(r"\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b")},
    {"id": "private_key", "label": "Private key block", "severity": "critical", "confidence": "high",
     "rx": re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----)")},
]
GENERIC_SECRET_RE = re.compile(
    r"""(?i)["']?([a-z0-9_]*(?:api[_-]?key|secret(?:[_-]?key)?|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd|private[_-]?key)[a-z0-9_]*)["']?\s*[:=]\s*["']([A-Za-z0-9_\-\.\+/=]{20,})["']""")
SECRET_PLACEHOLDER_RE = re.compile(r"(?i)(your[_-]|example|placeholder|changeme|change[_-]?me|xxxx|dummy|sample|test[_-]?key|process\.env|import\.meta|undefined|null|redacted|<[^>]+>|\$\{)")


def _mask(value: str) -> str:
    v = str(value or "")
    if len(v) <= 10:
        return v[:2] + "..." + v[-2:]
    return v[:4] + "..." + v[-3:]


def _snippet(text: str, index: int, radius: int = 70) -> str:
    start = max(0, index - radius)
    end = min(len(text), index + radius)
    return re.sub(r"\s+", " ", text[start:end]).strip()


# =====================================================================
# HTTP fetch layer
# =====================================================================
def _http_once(method: str, url: str, headers: dict | None = None, timeout: float = 8, max_bytes: int = 400_000) -> dict:
    """One blocking HTTP request with http.client. No auto-redirects, no cookies, small read cap."""
    u = urllib.parse.urlsplit(url)
    host, port = u.hostname, u.port or (443 if u.scheme == "https" else 80)
    path = (u.path or "/") + (("?" + u.query) if u.query else "")
    hdrs = {"User-Agent": USER_AGENT, "Accept": "*/*", "Accept-Encoding": "identity", "Connection": "close"}
    if headers:
        hdrs.update(headers)
    conn = None
    base = {"status": None, "headers": {}, "body": b"", "error": None, "url": url}
    try:
        if u.scheme == "https":
            conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ssl.create_default_context())
        elif u.scheme == "http":
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        else:
            return {**base, "error": "bad scheme"}
        conn.request(method, path, headers=hdrs)
        resp = conn.getresponse()
        body = resp.read(max_bytes) if method != "HEAD" else b""
        hmap = {}
        for k, v in resp.getheaders():
            hmap.setdefault(k.lower(), []).append(v)
        return {"status": resp.status, "headers": hmap, "body": body, "error": None, "url": url}
    except ssl.SSLCertVerificationError as exc:
        return {**base, "error": "tls-verify: " + truncate(str(exc), 140), "tls_error": "verify"}
    except ssl.SSLError as exc:
        return {**base, "error": "tls: " + truncate(str(exc), 140), "tls_error": "tls"}
    except (socket.timeout, TimeoutError):
        return {**base, "error": "timeout"}
    except ConnectionRefusedError:
        return {**base, "error": "connection refused"}
    except socket.gaierror:
        return {**base, "error": "dns error"}
    except Exception as exc:  # noqa: BLE001
        return {**base, "error": type(exc).__name__ + ": " + truncate(str(exc), 120)}
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass


class Fetcher:
    """Async facade: bounded concurrency, per-host pacing, request budget, GET cache, scope-checked redirects."""

    def __init__(self, opts: dict, allowed=None):
        self.concurrency = int(opts.get("concurrency") or DEFAULT_LIMITS["concurrency"])
        self.rps = float(opts.get("rps") or DEFAULT_LIMITS["rps"])
        self.timeout = float(opts.get("timeout") or DEFAULT_LIMITS["timeout"])
        self.max_requests = int(opts.get("max_requests") or DEFAULT_LIMITS["max_requests"])
        self.max_bytes = int(opts.get("max_bytes") or DEFAULT_LIMITS["max_bytes"])
        self.allowed = allowed or (lambda url: True)
        self.requests = 0
        self.external_requests = 0
        self.host_counts: dict = {}
        self.budget_exhausted = False
        self._sem = asyncio.Semaphore(self.concurrency)
        self._host_lock = asyncio.Lock()
        self._next_at: dict = {}
        self._cache: dict = {}

    async def request(self, method: str, url: str, headers: dict | None = None, use_cache: bool = True, follow: bool = False,
                      max_bytes: int | None = None, external: bool = False) -> dict:
        method = method.upper()
        use_cache = use_cache and method == "GET"
        cache_key = (method, url, (headers or {}).get("Origin", "")) if use_cache else None
        if cache_key and cache_key in self._cache:
            return self._cache[cache_key]
        if not external and self.requests >= self.max_requests:
            self.budget_exhausted = True
            return {"status": None, "headers": {}, "body": b"", "error": "budget", "url": url, "budget": True}
        current, hops = url, 0
        result = None
        while True:
            host = (urllib.parse.urlsplit(current).hostname or "").lower()
            interval = 1.0 / max(0.05, self.rps)
            async with self._host_lock:
                now = time.monotonic()
                nxt = self._next_at.get(host, 0.0)
                wait = max(0.0, nxt - now)
                self._next_at[host] = max(now, nxt) + interval
            if wait > 0:
                await asyncio.sleep(min(wait, 30.0))
            async with self._sem:
                if external:
                    self.external_requests += 1
                else:
                    self.requests += 1
                    self.host_counts[host] = self.host_counts.get(host, 0) + 1
                result = await asyncio.to_thread(_http_once, method, current, headers, self.timeout, max_bytes or self.max_bytes)
            if follow and result.get("status") in (301, 302, 303, 307, 308) and hops < 3:
                loc = hget(result, "location")
                if loc:
                    nxt_url = urllib.parse.urljoin(current, loc)
                    if self.allowed(nxt_url):
                        current = nxt_url
                        hops += 1
                        continue
                    result = {**result, "redirect_blocked": nxt_url}
            break
        if cache_key:
            self._cache[cache_key] = result
        return result


def hget(r: dict, name: str, default: str = "") -> str:
    vals = (r.get("headers") or {}).get(name.lower())
    return vals[0] if vals else default


def hgetall(r: dict, name: str) -> list:
    return list((r.get("headers") or {}).get(name.lower()) or [])


def rtext(r: dict, limit: int = 60_000) -> str:
    return (r.get("body") or b"")[:limit].decode("utf-8", "replace")


def is_html(r: dict) -> bool:
    ct = hget(r, "content-type").lower()
    if "html" in ct or "xhtml" in ct:
        return True
    if not ct:
        head = (r.get("body") or b"")[:300].lstrip().lower()
        return head.startswith(b"<!doctype html") or head.startswith(b"<html")
    return False


def ok(resp: dict) -> bool:
    return resp.get("error") is None and resp.get("status") is not None


class CheckCtx:
    def __init__(self, fetcher: Fetcher, program: dict, target: str, opts: dict):
        self.f = fetcher
        self.program = program
        self.target = target
        self.opts = opts
        parsed = parse_target(target)
        self.parsed = parsed or {"url": target, "scheme": "https", "host": "", "port": None, "path": "/", "query": ""}
        self.scheme = self.parsed["scheme"]
        self.host = self.parsed["host"]
        self.netloc = urllib.parse.urlsplit(self.parsed["url"]).netloc
        self.base = f"{self.scheme}://{self.netloc}"
        self.url = self.parsed["url"]

    async def get(self, path_or_url: str, headers: dict | None = None, follow: bool = True, use_cache: bool = True) -> dict:
        url = path_or_url if "://" in path_or_url else self.base + path_or_url
        return await self.f.request("GET", url, headers=headers, follow=follow, use_cache=use_cache)

    async def page(self) -> dict:
        return await self.get(self.url)


def _mk(c: CheckCtx, check_id: str, title: str, severity: str, category: str, evidence: str, detail: str, advice: str,
        confidence: str = "high", key: str = "", meta: dict | None = None, target: str | None = None, impact: str = "") -> dict:
    m = dict(meta or {})
    if impact and "impact" not in m:
        m["impact"] = impact
    return {"check_id": check_id, "title": title, "severity": severity, "category": category, "evidence": truncate(evidence, 560),
            "detail": detail, "advice": advice, "confidence": confidence, "key": key, "meta": m, "target": target or c.url}


# =====================================================================
# Pure analysers (unit-testable without a network)
# =====================================================================
def analyze_headers(resp: dict, scheme: str, url: str) -> list:
    if not ok(resp) or not is_html(resp) or not (200 <= int(resp.get("status") or 0) < 400):
        return []
    missing = []
    if not hget(resp, "content-security-policy"):
        missing.append("Content-Security-Policy")
    if scheme == "https" and not hget(resp, "strict-transport-security"):
        missing.append("Strict-Transport-Security")
    if "nosniff" not in hget(resp, "x-content-type-options").lower():
        missing.append("X-Content-Type-Options")
    if not hget(resp, "referrer-policy"):
        missing.append("Referrer-Policy")
    if not hget(resp, "permissions-policy"):
        missing.append("Permissions-Policy")
    if not missing:
        return []
    return [{
        "title": "Missing security headers", "severity": "low", "category": "Security headers (CWE-693)", "key": "missing-headers",
        "evidence": f"HTTP {resp['status']} for {url} - missing: {', '.join(missing)}",
        "detail": f"The page response does not set {len(missing)} security header(s): {', '.join(missing)}. Browsers then allow weaker default behaviour (inline script, MIME sniffing, framing and referrer leaks).",
        "advice": "Set the missing headers at the web server or application. Start with Content-Security-Policy, X-Content-Type-Options: nosniff, Referrer-Policy and HSTS (on HTTPS).",
        "confidence": "high", "steps": [f"Send GET {url} and read the response headers.", f"Observe that these headers are absent: {', '.join(missing)}."],
        "impact": "Missing browser security controls make cross-site scripting, clickjacking and content sniffing easier to exploit.",
    }]


def analyze_clickjacking(resp: dict, url: str) -> list:
    if not ok(resp) or not is_html(resp) or not (200 <= int(resp.get("status") or 0) < 400):
        return []
    xfo = hget(resp, "x-frame-options").strip().lower()
    csp = hget(resp, "content-security-policy").lower()
    xfo_ok = xfo in ("deny", "sameorigin")
    fa_ok = "frame-ancestors" in csp
    if xfo_ok or fa_ok:
        return []
    return [{
        "title": "Clickjacking: page can be framed by other sites", "severity": "low", "category": "Clickjacking (CWE-1021)", "key": "frame",
        "evidence": f"HTTP {resp['status']} for {url} - no X-Frame-Options and no CSP frame-ancestors",
        "detail": "The response has neither an X-Frame-Options header nor a Content-Security-Policy frame-ancestors rule, so the page can be loaded inside an attacker's frame.",
        "advice": "Send Content-Security-Policy: frame-ancestors 'none' (or 'self'), and X-Frame-Options: DENY for old browsers.",
        "confidence": "high", "steps": [f"Send GET {url}.", "Check the response headers for X-Frame-Options and CSP frame-ancestors: both are missing.",
                                          f"Load {url} in an iframe from another origin: the page renders inside the frame."],
        "impact": "An attacker can overlay the page with their own content and trick a signed-in user into clicking (clickjacking).",
    }]


def analyze_cookies(resp: dict, scheme: str, url: str) -> list:
    if not ok(resp):
        return []
    out = []
    for raw in hgetall(resp, "set-cookie"):
        parts = [p.strip() for p in raw.split(";") if p.strip()]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip()
        attrs = {p.split("=", 1)[0].strip().lower(): (p.split("=", 1)[1].strip() if "=" in p else "") for p in parts[1:]}
        low = name.lower()
        sensitive = bool(re.search(r"sess|sid|auth|token|login|jwt|remember|user|account|csrf", low))
        issues = []
        if scheme == "https" and "secure" not in attrs:
            issues.append("missing Secure")
        if "httponly" not in attrs and sensitive:
            issues.append("missing HttpOnly")
        if "samesite" not in attrs:
            issues.append("missing SameSite")
        elif str(attrs.get("samesite", "")).lower() == "none" and "secure" not in attrs:
            issues.append("SameSite=None without Secure")
        if not issues:
            continue
        out.append({
            "title": f"Cookie '{name}' has weak flags", "severity": "low", "category": "Cookie attributes (CWE-614)", "key": name,
            "evidence": f"Set-Cookie: {name}=<redacted>; {'; '.join(parts[1:]) or '(no attributes)'} - {', '.join(issues)}",
            "detail": f"The cookie '{name}' set by {url} has these problems: {', '.join(issues)}.",
            "advice": "Set Secure, HttpOnly (for session cookies) and SameSite=Lax or Strict on all sensitive cookies.",
            "confidence": "high", "steps": [f"Send GET {url}.", f"Read the Set-Cookie header for '{name}': {', '.join(issues)}."],
            "impact": "A cookie without these flags can be read by script (XSS), sent over plain HTTP, or attached to cross-site requests.",
        })
    return out


def analyze_cors(resp: dict, origin: str, url: str) -> list:
    if not ok(resp):
        return []
    acao = hget(resp, "access-control-allow-origin").strip()
    acac = hget(resp, "access-control-allow-credentials").strip().lower() == "true"
    if not acao:
        return []
    steps = [f"Send GET {url} with the header Origin: {origin}.", f"Response: Access-Control-Allow-Origin: {acao}" + ("; Access-Control-Allow-Credentials: true" if acac else "") + "."]
    if acao == origin:
        sev = "high" if acac else "medium"
        title = "CORS reflects any origin with credentials" if acac else "CORS reflects arbitrary origins"
        return [{
            "title": title, "severity": sev, "category": "CORS misconfiguration (CWE-942)", "key": "reflect",
            "evidence": f"Origin: {origin} -> Access-Control-Allow-Origin: {acao}" + ("; Access-Control-Allow-Credentials: true" if acac else ""),
            "detail": "The server copies the Origin header into Access-Control-Allow-Origin" + (" and allows credentials, so any website can read authenticated responses from this endpoint." if acac else ", so any website can read responses from this endpoint."),
            "advice": "Allow only an explicit list of trusted origins. Never reflect the Origin header for endpoints that return private data.",
            "confidence": "high", "steps": steps,
            "impact": "A malicious site can make a signed-in user's browser send requests here and read the responses (account data theft)." if acac else "Any website can read this endpoint's responses in a visitor's browser.",
        }]
    if acao == "*" and acac:
        return [{
            "title": "CORS wildcard origin with credentials allowed", "severity": "medium", "category": "CORS misconfiguration (CWE-942)", "key": "wildcard-cred",
            "evidence": "Access-Control-Allow-Origin: *; Access-Control-Allow-Credentials: true",
            "detail": "The endpoint returns a wildcard origin together with Access-Control-Allow-Credentials: true. Browsers block this combination today, but it is a misconfiguration that breaks or weakens cross-origin protection.",
            "advice": "Use an explicit origin allowlist and drop the wildcard.", "confidence": "high", "steps": steps,
            "impact": "Misconfigured CORS rules can expose authenticated responses to other sites.",
        }]
    return []


def evaluate_tls(host: str, probe: dict) -> list:
    """Turn a TLS probe result into findings (no network here)."""
    if not probe or not probe.get("ok"):
        return []
    out = []
    ver = str(probe.get("version") or "")
    if ver in ("SSLv3", "SSLv2"):
        out.append({"title": f"Obsolete TLS protocol ({ver}) on {host}", "severity": "high", "category": "Weak TLS (CWE-326)", "key": "proto-" + ver,
                    "evidence": f"{host}:{probe.get('port', 443)} negotiated {ver} ({probe.get('cipher', '')})",
                    "detail": f"The server still accepts {ver}, a protocol with known cryptographic flaws.",
                    "advice": "Disable SSLv3/TLS 1.0/TLS 1.1 and require TLS 1.2 or TLS 1.3.", "confidence": "high",
                    "steps": [f"Open a TLS connection to {host}:{probe.get('port', 443)}.", f"The handshake completes with {ver}."],
                    "impact": "An attacker on the network path can decrypt or tamper with traffic."})
    elif ver in ("TLSv1", "TLSv1.1"):
        out.append({"title": f"Weak TLS protocol ({ver}) on {host}", "severity": "medium", "category": "Weak TLS (CWE-326)", "key": "proto-" + ver,
                    "evidence": f"{host}:{probe.get('port', 443)} negotiated {ver} ({probe.get('cipher', '')})",
                    "detail": f"The server accepts the deprecated protocol {ver}.",
                    "advice": "Require TLS 1.2 or TLS 1.3.", "confidence": "high",
                    "steps": [f"Open a TLS connection to {host}:{probe.get('port', 443)}.", f"The handshake completes with {ver}."],
                    "impact": "Deprecated TLS versions have known weaknesses and fail modern compliance checks."})
    if probe.get("verified") is False:
        err = str(probe.get("verify_error") or "").lower()
        if "expired" in err:
            out.append({"title": f"TLS certificate has expired on {host}", "severity": "medium", "category": "TLS certificate (CWE-298)", "key": "cert-expired",
                        "evidence": f"{host}:{probe.get('port', 443)} certificate error: {truncate(probe.get('verify_error'), 160)}",
                        "detail": "The certificate presented by the server is not valid now.", "advice": "Renew and deploy a valid certificate.",
                        "confidence": "high", "steps": [f"Connect to https://{host}/ in a browser or with openssl s_client.", "The certificate is reported as expired."],
                        "impact": "Users see browser warnings and cannot trust that they reached the real site."})
        elif "hostname mismatch" in err or "mismatch" in err or "not valid for" in err or "ip address mismatch" in err:
            out.append({"title": f"TLS certificate does not match {host}", "severity": "medium", "category": "TLS certificate (CWE-297)", "key": "cert-host",
                        "evidence": f"{host}:{probe.get('port', 443)} certificate error: {truncate(probe.get('verify_error'), 160)}",
                        "detail": "The certificate is issued for a different name than the host you connected to.", "advice": "Install a certificate that lists this hostname.",
                        "confidence": "high", "steps": [f"Connect to https://{host}/.", "The certificate names do not match the host."],
                        "impact": "Users see warnings and attackers can intercept traffic with a certificate for another name."})
        elif "self-signed" in err or "self signed" in err or "unable to get local issuer" in err or "unable to verify the first certificate" in err:
            out.append({"title": f"TLS certificate is not trusted on {host}", "severity": "low", "category": "TLS certificate (CWE-295)", "key": "cert-untrusted",
                        "evidence": f"{host}:{probe.get('port', 443)} certificate error: {truncate(probe.get('verify_error'), 160)}",
                        "detail": "The certificate chain is self-signed or incomplete, so browsers and clients do not trust it.",
                        "advice": "Use a certificate from a public CA (for example Let's Encrypt) and send the full chain.", "confidence": "high",
                        "steps": [f"Connect to https://{host}/ with certificate verification on.", "The chain does not verify to a trusted CA."],
                        "impact": "Users see browser warnings and clients may reject the connection."})
    days = probe.get("days_left")
    if isinstance(days, (int, float)) and 0 <= days <= 14:
        out.append({"title": f"TLS certificate expires in {int(days)} day(s) on {host}", "severity": "low", "category": "TLS certificate (CWE-298)", "key": "cert-expiring",
                    "evidence": f"{host} certificate expires {probe.get('not_after') or 'soon'}",
                    "detail": "The certificate is close to expiry.", "advice": "Renew the certificate and automate renewal.", "confidence": "high",
                    "steps": [f"Inspect the certificate for {host}."], "impact": "If the certificate is not renewed, the site will show errors to every visitor."})
    return out


def validate_exposed(path: str, resp: dict) -> dict | None:
    """Return {severity, evidence, title, detail} when the response proves the sensitive file is really exposed."""
    if not ok(resp) or resp.get("status") != 200:
        return None
    body = resp.get("body") or b""
    if not body:
        return None
    ct = hget(resp, "content-type").lower()
    text = body[:20000].decode("utf-8", "replace")
    low = text[:600].lower()
    if path == "/.env":
        if "text/html" in ct or low.lstrip().startswith(("<!doctype", "<html")):
            return None
        lines = [ln for ln in text.splitlines() if re.match(r"^[A-Za-z_][A-Za-z0-9_]*\s*=\s*\S+", ln.strip())]
        if len(lines) < 2:
            return None
        keys = [ln.split("=", 1)[0].strip() for ln in lines][:8]
        danger = bool(re.search(r"(?i)aws_|secret|private_key|password|passwd|token|database_url|api_key", text))
        red = "\n".join(re.sub(r"^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*.*$", r"\1=<redacted>", ln.strip()) for ln in lines[:8])
        return {"severity": "critical" if danger else "high", "title": "Exposed .env configuration file",
                "evidence": f"GET {path} -> HTTP 200 ({len(body)} bytes), {len(lines)} key=value lines (redacted): {red}",
                "detail": f"The web server serves the application's .env file. It defines {len(lines)} setting(s) including {', '.join(keys[:6])}. Values are redacted here; the real file exposes them to anyone.",
                "advice": "Remove the file from the web root, block dotfiles in the web server config, and rotate every secret it contains."}
    if path == "/.git/HEAD":
        if re.match(r"^(ref:\s+refs/|[0-9a-f]{40}\b)", text.strip()):
            return {"severity": "medium", "title": "Exposed .git repository (HEAD readable)",
                    "evidence": f"GET {path} -> HTTP 200: {truncate(text.strip(), 120)}",
                    "detail": "The .git directory is served publicly. Attackers can download the repository (often including history and secrets).",
                    "advice": "Deny access to /.git/ in the web server and rebuild/redeploy without version-control metadata."}
        return None
    if path == "/.git/config":
        if "[core]" in text.lower() and "repositoryformatversion" in text.lower():
            safe = "\n".join(ln for ln in text.splitlines() if not re.search(r"(?i)password|token|user\s*=", ln))[:220]
            return {"severity": "medium", "title": "Exposed .git repository (config readable)",
                    "evidence": f"GET {path} -> HTTP 200:\n{safe}",
                    "detail": "The .git/config file is public. It confirms the site exposes its Git repository and may contain remote URLs or credentials.",
                    "advice": "Block /.git/ at the web server and redeploy without .git."}
        return None
    if path == "/.svn/entries":
        first = text.strip().splitlines()[0].strip() if text.strip() else ""
        if first in ("10", "11", "12", "dir") and len(body) < 5000:
            return {"severity": "medium", "title": "Exposed .svn metadata", "evidence": f"GET {path} -> HTTP 200 ({len(body)} bytes), starts with '{first}'",
                    "detail": "Subversion metadata is public and may allow source code disclosure.", "advice": "Block /.svn/ in the web server and redeploy from an export."}
        return None
    if path == "/.aws/credentials":
        if "[default]" in low or "aws_access_key_id" in low:
            return {"severity": "critical", "title": "Exposed AWS credentials file",
                    "evidence": f"GET {path} -> HTTP 200 ({len(body)} bytes): " + "\n".join(re.sub(r"=\s*\S+", "=<redacted>", ln.strip()) for ln in text.splitlines()[:5]),
                    "detail": "An AWS shared credentials file is served publicly.", "advice": "Remove the file, revoke the keys in AWS IAM immediately, and block dot-directories."}
        return None
    if path == "/.htpasswd":
        if re.search(r"(?m)^[A-Za-z0-9_.-]+:(\$2[aby]\$|\$apr1\$|\{SHA\}|[A-Za-z0-9./]{13}$)", text):
            return {"severity": "medium", "title": "Exposed .htpasswd file",
                    "evidence": f"GET {path} -> HTTP 200 ({len(body)} bytes): " + re.sub(r":\s*\S+", ":<redacted>", truncate(text.strip().splitlines()[0], 80)),
                    "detail": "Password hashes for HTTP basic authentication are public and can be cracked offline.",
                    "advice": "Move .htpasswd outside the web root, block dotfiles, and change the passwords."}
        return None
    if path == "/web.config":
        if "<configuration" in low and "<system.web" in low:
            return {"severity": "medium", "title": "Exposed web.config", "evidence": f"GET {path} -> HTTP 200 ({len(body)} bytes), contains <configuration> and <system.web>",
                    "detail": "The IIS application configuration is readable and may include connection strings or keys.", "advice": "Block .config files in IIS and rotate any secrets they contain."}
        return None
    if path.endswith(".zip"):
        if body[:4] == b"PK\x03\x04" and "text/html" not in ct:
            return {"severity": "high", "title": f"Exposed backup archive ({path})", "evidence": f"GET {path} -> HTTP 200, ZIP archive ({len(body)} bytes read)",
                    "detail": "A downloadable backup archive is publicly reachable.", "advice": "Remove the archive from the web root, block access to backup extensions, and check what it contained."}
        return None
    if path.endswith(".sql"):
        if "text/html" not in ct and re.search(r"(?i)\b(create table|insert into|drop table)\b", text):
            m = re.search(r"(?i)\bcreate table\b[^\n]{0,60}", text)
            return {"severity": "high", "title": f"Exposed database dump ({path})", "evidence": f"GET {path} -> HTTP 200 ({len(body)} bytes read): {m.group(0) if m else 'SQL dump'}",
                    "detail": "A database export is served publicly and can be downloaded in full.", "advice": "Remove the dump from the web root, block .sql files, and treat the data as breached."}
        return None
    if path == "/.DS_Store":
        if body[:4] == b"\x00\x00\x00\x01" and b"Bud1" in body[:16]:
            return {"severity": "low", "title": "Exposed .DS_Store file", "evidence": f"GET {path} -> HTTP 200, macOS .DS_Store ({len(body)} bytes)",
                    "detail": "A macOS folder index is public and can reveal file names on the server.", "advice": "Delete .DS_Store files and block dotfiles in the web server."}
        return None
    return None


def analyze_listing(path: str, resp: dict) -> dict | None:
    if not ok(resp) or resp.get("status") != 200 or not is_html(resp):
        return None
    text = rtext(resp, 12000)
    if not re.search(r"(?i)<title>\s*index of\s*/", text) and not re.search(r"(?i)<h1>\s*index of\s*/", text):
        return None
    if "parent directory" not in text.lower() and "<a href=" not in text.lower():
        return None
    title_m = re.search(r"(?i)<title>([^<]{1,120})</title>", text)
    names = re.findall(r'href="([^"?][^"]{1,80})"', text)
    sensitive = any(re.search(r"(?i)\.(sql|zip|bak|env|log|conf|config|old|tar|gz)$", n) for n in names)
    return {"severity": "medium" if sensitive else "low", "title": "Directory listing is enabled" + (f" ({path})" if path != "/" else ""),
            "evidence": f"GET {path} -> HTTP 200, {truncate((title_m.group(1) if title_m else 'Index of /'), 80)}; {len(names)} link(s)",
            "detail": "The server lists the contents of a directory instead of showing an index page. " + ("The listing includes archive, backup, log or config files." if sensitive else "File names and folders are exposed."),
            "advice": "Turn off directory listing (Apache: Options -Indexes; nginx: autoindex off) and remove files that should not be public."}


def analyze_default(path: str, resp: dict) -> dict | None:
    if not ok(resp) or resp.get("status") != 200:
        return None
    body = resp.get("body") or b""
    text = body[:30000].decode("utf-8", "replace")
    low = text.lower()
    ct = hget(resp, "content-type").lower()
    html = is_html(resp)
    if path == "/server-status" and ("apache server status" in low or "server version: apache" in low):
        return {"severity": "medium", "title": "Apache server-status page is public", "evidence": f"GET {path} -> HTTP 200: {truncate(text, 140)}",
                "detail": "The Apache mod_status page lists current requests, client IPs and server load.", "advice": "Restrict /server-status to localhost (Require local) or disable mod_status."}
    if path == "/server-info" and "apache server information" in low:
        return {"severity": "medium", "title": "Apache server-info page is public", "evidence": f"GET {path} -> HTTP 200: {truncate(text, 140)}",
                "detail": "The Apache mod_info page exposes server configuration and loaded modules.", "advice": "Remove mod_info or restrict /server-info to localhost."}
    if path == "/phpinfo.php" and "phpinfo()" in low and "php version" in low:
        return {"severity": "medium", "title": "phpinfo() page is public", "evidence": f"GET {path} -> HTTP 200: {truncate(text, 140)}",
                "detail": "A phpinfo() page leaks PHP version, extensions, paths and environment values.", "advice": "Delete phpinfo scripts from production."}
    if path == "/actuator":
        if "json" in ct:
            try:
                d = json.loads(text)
            except Exception:  # noqa: BLE001
                d = {}
            if isinstance(d, dict) and "_links" in d:
                links = ", ".join(list((d.get("_links") or {}).keys())[:12])
                return {"severity": "medium", "title": "Spring Boot Actuator endpoints are public", "evidence": f"GET {path} -> HTTP 200 JSON, links: {links}",
                        "detail": "The Spring Boot Actuator index is reachable without authentication and advertises management endpoints.", "advice": "Require authentication for Actuator and expose only health/info (management.endpoints.web.exposure.include)."}
        return None
    if path == "/actuator/env":
        if "json" in ct and '"propertysources"' in low.replace(" ", ""):
            return {"severity": "high", "title": "Spring Boot Actuator /env is public", "evidence": f"GET {path} -> HTTP 200 JSON with propertySources ({len(body)} bytes)",
                    "detail": "The Actuator environment endpoint can expose database URLs, API keys and other configuration values.", "advice": "Disable or protect /actuator/env immediately and rotate any exposed secrets."}
        return None
    if path == "/manager/html" and ("tomcat web application manager" in low or "apache tomcat" in low and "manager" in low):
        return {"severity": "medium", "title": "Tomcat Manager panel is public", "evidence": f"GET {path} -> HTTP 200: {truncate(text, 140)}",
                "detail": "The Apache Tomcat Manager login page is reachable from the internet. Weak credentials or an old Tomcat can lead to code execution.", "advice": "Restrict /manager/ to trusted IPs (RemoteAddrValve) or remove the manager app."}
    if path in ("/swagger-ui.html", "/swagger-ui/index.html") and ("swagger ui" in low or "swaggerui" in low):
        return {"severity": "low", "title": "Swagger UI is public", "evidence": f"GET {path} -> HTTP 200: {truncate(text, 140)}",
                "detail": "Interactive API documentation is public. It reveals endpoints and models that help an attacker.", "advice": "If the API is not meant to be public, restrict the docs to authenticated users or disable them in production."}
    if path == "/v2/api-docs":
        if "json" in ct:
            try:
                d = json.loads(text)
            except Exception:  # noqa: BLE001
                d = {}
            if isinstance(d, dict) and "swagger" in d and "paths" in d:
                return {"severity": "low", "title": "API specification is public (springfox /v2/api-docs)", "evidence": f"GET {path} -> HTTP 200 JSON, {len(d.get('paths') or {})} path(s), version {d.get('swagger')}",
                        "detail": "The API specification is public and lists every endpoint and parameter.", "advice": "Restrict API docs in production or disable springfox/swagger in the release profile."}
        return None
    if path == "/jenkins/" and ("dashboard [jenkins]" in low or "jenkins" in low and "login" in low and "sign in" in low):
        return {"severity": "medium", "title": "Jenkins dashboard is public", "evidence": f"GET {path} -> HTTP 200: {truncate(text, 140)}",
                "detail": "A Jenkins instance is reachable from the internet. Exposed Jenkins servers are a common route to remote code execution.", "advice": "Put Jenkins behind a VPN or IP allowlist, require authentication and keep it patched."}
    if path == "/debug/pprof/" and ("types of profiles available" in low or "goroutine" in low and "profile" in low):
        return {"severity": "medium", "title": "Go pprof debug endpoints are public", "evidence": f"GET {path} -> HTTP 200: {truncate(text, 140)}",
                "detail": "net/http/pprof is exposed and can leak memory contents and CPU profiles.", "advice": "Serve pprof on a separate localhost-only listener or remove the import in production."}
    return None


def _ver_tuple(v: str) -> tuple:
    nums = re.findall(r"\d+", str(v or ""))
    return tuple(int(x) for x in nums[:4]) if nums else (0,)


def _ver_lt(a: str, b: str) -> bool:
    ta, tb = _ver_tuple(a), _ver_tuple(b)
    n = max(len(ta), len(tb))
    ta += (0,) * (n - len(ta))
    tb += (0,) * (n - len(tb))
    return ta < tb


def _ver_ge(a: str, b: str) -> bool:
    return not _ver_lt(a, b)


def detect_components(url: str, resp: dict) -> list:
    """Find product/version pairs from response headers and HTML."""
    found = []
    server = hget(resp, "server")
    powered = hget(resp, "x-powered-by")
    text = rtext(resp, 200_000)
    for rx, product, source in (
        (r"(?i)\b(?:apache|httpd)/(\d+(?:\.\d+)+)", "apache", "Server: " + server),
        (r"(?i)\bnginx/(\d+(?:\.\d+)+)", "nginx", "Server: " + server),
        (r"(?i)\bopenresty/(\d+(?:\.\d+)+)", "nginx", "Server: " + server),
        (r"(?i)\bphp/(\d+(?:\.\d+)+)", "php", "X-Powered-By: " + powered),
    ):
        m = re.search(rx, server + " " + powered)
        if m:
            found.append({"product": product, "version": m.group(1), "evidence": source.strip()})
    if powered and "php" in powered.lower():
        m = re.search(r"(?i)php/(\d+(?:\.\d+)+)", powered)
        if m and not any(f["product"] == "php" for f in found):
            found.append({"product": "php", "version": m.group(1), "evidence": "X-Powered-By: " + powered})
    m = re.search(r"""(?i)<meta[^>]+name=["']generator["'][^>]+content=["']\s*wordpress\s+(\d+(?:\.\d+)+)""", text)
    if m:
        found.append({"product": "wordpress", "version": m.group(1), "evidence": "meta generator: WordPress " + m.group(1)})
    patterns = [
        (r"""(?i)jquery(?:[-./@]|%2f)(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js""", "jquery", "script URL"),
        (r"""(?i)jquery[^"'\s<>{0,80}?[?&]ver=(\d+\.\d+(?:\.\d+)?)""", "jquery", "script URL ?ver="),
        (r"""(?i)bootstrap(?:[-./@])(\d+\.\d+(?:\.\d+)?)(?:[/.]|(?:\.min)?\.(?:js|css))""", "bootstrap", "asset URL"),
        (r"""(?i)lodash(?:[-./@])(\d+\.\d+(?:\.\d+)?)(?:\.min)?\.js""", "lodash", "script URL"),
    ]
    for rx, product, note in patterns:
        for m in re.finditer(rx, text):
            ver = m.group(1)
            if any(f["product"] == product and f["version"] == ver for f in found):
                continue
            found.append({"product": product, "version": ver, "evidence": f"{note}: {truncate(m.group(0), 100)} ({product} {ver})"})
            break
    return found


def analyze_components(url: str, resp: dict, kev_cves: set | None = None) -> list:
    if not ok(resp):
        return []
    kev = {str(x).upper() for x in (kev_cves or set())}
    out = []
    for comp in detect_components(url, resp):
        for table in COMPONENT_CVES:
            if table["product"] != comp["product"]:
                continue
            matched_rows = []
            for row in table["rows"]:
                if _ver_lt(comp["version"], row["below"]) and (not row.get("at_least") or _ver_ge(comp["version"], row["at_least"])):
                    matched_rows.append(row)
            if not matched_rows:
                continue
            cves = []
            for row in matched_rows:
                for cve in row["cves"]:
                    if cve not in cves:
                        cves.append(cve)
            severity = min((r["severity"] for r in matched_rows), key=lambda s: SEV_ORDER.get(s, 9))
            fixed = sorted({r["fixed"] for r in matched_rows}, key=_ver_tuple)[-1]
            exploited = [c for c in cves if c.upper() in kev]
            summary = " ".join(dict.fromkeys(r["summary"] for r in matched_rows))
            extra = ""
            if exploited:
                extra = f" {', '.join(exploited)} is/are in CISA KEV (known exploited in the wild)."
                severity = "high" if severity in ("low", "medium") and len(exploited) >= 1 and severity == "medium" and "critical" not in severity else severity
            out.append({
                "title": f"Outdated {table['label']} {comp['version']} with known CVEs", "severity": severity,
                "category": "Vulnerable and outdated component (CWE-1104)", "key": f"{comp['product']}@{comp['version']}",
                "evidence": f"{comp['evidence']} - affects: {', '.join(cves)}" + (f" (KEV: {', '.join(exploited)})" if exploited else ""),
                "detail": f"{table['label']} {comp['version']} is outdated. {summary} Fixed in {fixed} or later.{extra}",
                "advice": f"Upgrade {table['label']} to {fixed} or newer and keep the version hidden where possible.",
                "confidence": "high" if comp["evidence"].startswith(("Server:", "meta generator")) else "review",
                "steps": [f"Send GET {url}.", f"Identify {table['label']} {comp['version']} from the response ({comp['evidence']}).",
                          f"Compare with the fixed version {fixed}: the detected version is older. Listed CVEs: {', '.join(cves)}."],
                "impact": "Known vulnerabilities in an outdated component can let an attacker run script in users' browsers or take over the server.",
                "cves": cves, "kev": exploited, "fixed": fixed, "product": table["label"], "version": comp["version"],
            })
    return out


def scan_secrets(text: str, source_url: str) -> list:
    """Find high-confidence secret formats (and high-entropy generic ones) in public JS or HTML."""
    out, seen = [], set()
    for pat in SECRET_PATTERNS:
        for m in pat["rx"].finditer(text):
            val = m.group(1)
            key = sha1_short(pat["id"], val)
            if key in seen:
                continue
            seen.add(key)
            out.append({"kind": pat["id"], "label": pat["label"], "severity": pat["severity"], "confidence": pat["confidence"],
                        "masked": _mask(val), "url": source_url, "snippet": _snippet(text, m.start(1))[:260]})
    for m in GENERIC_SECRET_RE.finditer(text):
        name, val = m.group(1), m.group(2)
        if SECRET_PLACEHOLDER_RE.search(val) or SECRET_PLACEHOLDER_RE.search(name):
            continue
        if len(set(val)) < 6 or shannon_entropy(val) < 3.6:
            continue
        key = sha1_short("generic", val)
        if key in seen:
            continue
        seen.add(key)
        out.append({"kind": "generic_secret", "label": f"Hard-coded value for '{name}'", "severity": "medium", "confidence": "review",
                    "masked": _mask(val), "url": source_url, "snippet": _snippet(text, m.start(2))[:260]})
    return out


def analyze_redirect(base_url: str, param: str, payload: str, resp: dict) -> dict | None:
    if not ok(resp) or resp.get("status") not in (301, 302, 303, 307, 308):
        return None
    loc = hget(resp, "location").strip()
    if not loc:
        return None
    target = urllib.parse.urlsplit(urllib.parse.urljoin(base_url, loc))
    if (target.hostname or "").lower() != "sable-probe.example":
        return None
    return {"severity": "medium", "title": f"Open redirect via the '{param}' parameter", "category": "Open redirect (CWE-601)", "key": param,
            "evidence": f"GET {base_url} -> HTTP {resp['status']} Location: {loc}",
            "detail": f"The '{param}' parameter controls the redirect target. The server sends the browser to any external domain, including sable-probe.example.",
            "advice": "Only allow relative paths or an explicit allowlist of redirect targets; reject values with a scheme or leading //.",
            "confidence": "high",
            "steps": [f"Send GET {base_url} (the '{param}' parameter set to an external URL).", f"The server answers HTTP {resp['status']} with Location: {loc}.",
                      "The browser follows the redirect away from the site."],
            "impact": "Attackers can use the trusted domain in phishing links or to steal OAuth tokens and session data."}


def analyze_injection(kind: str, base_url: str, param: str, payload: str, resp: dict) -> dict | None:
    if not ok(resp) or resp.get("status") != 200:
        return None
    text = rtext(resp, 120_000)
    if kind == "xss":
        idx = text.find(payload)
        if idx < 0:
            return None
        ct = hget(resp, "content-type").lower()
        if ct and not any(x in ct for x in ("html", "javascript", "text/plain")):
            return None
        return {"severity": "high", "title": f"Reflected cross-site scripting via the '{param}' parameter", "category": "Reflected XSS (CWE-79)", "key": param,
                "evidence": f"GET {base_url} -> HTTP 200; payload reflected unencoded: {_snippet(text, idx, 60)[:240]}",
                "detail": f"The value of '{param}' is placed in the HTML response without encoding. The probe used a harmless marker (no script runs in Sable).",
                "advice": "Encode output for the HTML context (context-aware escaping) and add a Content-Security-Policy.",
                "confidence": "review",
                "steps": [f"Send GET {base_url} with the '{param}' parameter set to the probe value shown in the evidence.",
                          "The value appears verbatim in the HTML response with unescaped angle brackets."],
                "impact": "An attacker can run script in a victim's browser in the site's origin (session theft, action on the user's behalf)."}
    if kind == "sqli":
        m = SQL_ERROR_RE.search(text)
        if not m:
            return None
        return {"severity": "high", "title": f"SQL injection error via the '{param}' parameter", "category": "SQL injection (CWE-89)", "key": param,
                "evidence": f"GET {base_url} -> HTTP 200; database error text: {_snippet(text, m.start(), 70)[:240]}",
                "detail": f"A single quote in '{param}' makes the server return a database error message. Sable sent one read-only request with a quote character; it did not extract any data.",
                "advice": "Use parameterised queries (prepared statements), validate input types, and hide database errors from responses.",
                "confidence": "review",
                "steps": [f"Send GET {base_url} with a single quote appended to the '{param}' value.", "The response contains a database error message (see evidence)."],
                "impact": "An attacker could read or change database contents."}
    return None


def match_takeover(host: str, cnames: list, resp: dict) -> dict | None:
    """Pure matcher: dangling CNAME to a known provider plus that provider's unclaimed-page text."""
    if not ok(resp) or resp.get("status") not in (200, 404):
        return None
    text = rtext(resp, 6000)
    for cname in cnames or []:
        c = str(cname).lower().rstrip(".")
        for fp in TAKEOVER_FINGERPRINTS:
            if c == fp["suffix"] or c.endswith("." + fp["suffix"]):
                m = re.search(fp["rx"], text)
                if m:
                    return {"severity": "high", "title": "Possible subdomain takeover: " + host, "category": "Subdomain takeover (CWE-350)", "key": fp["suffix"],
                            "evidence": f"CNAME {host} -> {cname}; GET / -> HTTP {resp.get('status')}: {truncate(text, 150)}",
                            "detail": f"{host} points (CNAME) to {fp['provider']}, but the provider does not have a matching resource. The page shows {fp['provider']}'s unclaimed-resource message, so anyone may be able to register the name and serve content on {host}.",
                            "advice": f"Remove the dangling CNAME or claim the {fp['provider']} resource. Check the provider's domain documentation.",
                            "confidence": "review",
                            "steps": [f"Resolve the CNAME for {host}: it points to {cname}.", f"Send GET https://{host}/: the response is {fp['provider']}'s unclaimed-resource page."],
                            "impact": "An attacker who claims the dangling resource can serve content or cookies on the trusted subdomain."}
    return None


# =====================================================================
# Checks (async; network only through the Fetcher)
# =====================================================================
async def check_headers(c: CheckCtx) -> list:
    r = await c.page()
    specs = analyze_headers(r, c.scheme, c.url)
    return [_mk(c, "headers", s["title"], s["severity"], s["category"], s["evidence"], s["detail"], s["advice"], s["confidence"], s["key"], s) for s in specs]


async def check_clickjacking(c: CheckCtx) -> list:
    r = await c.page()
    specs = analyze_clickjacking(r, c.url)
    return [_mk(c, "clickjacking", s["title"], s["severity"], s["category"], s["evidence"], s["detail"], s["advice"], s["confidence"], s["key"], s) for s in specs]


async def check_cookies(c: CheckCtx) -> list:
    r = await c.page()
    specs = analyze_cookies(r, c.scheme, c.url)
    return [_mk(c, "cookies", s["title"], s["severity"], s["category"], s["evidence"], s["detail"], s["advice"], s["confidence"], s["key"], s) for s in specs]


async def check_cors(c: CheckCtx) -> list:
    r = await c.get(c.url, headers={"Origin": PROBE_ORIGIN}, follow=False, use_cache=False)
    specs = analyze_cors(r, PROBE_ORIGIN, c.url)
    return [_mk(c, "cors", s["title"], s["severity"], s["category"], s["evidence"], s["detail"], s["advice"], s["confidence"], s["key"], s) for s in specs]


async def check_tls(c: CheckCtx) -> list:
    if c.scheme != "https" or not c.host:
        return []
    port = c.parsed.get("port") or 443
    probe = await asyncio.to_thread(tls_probe, c.host, port, c.opts.get("timeout", 8))
    specs = evaluate_tls(c.host, {**probe, "port": port})
    return [_mk(c, "tls", s["title"], s["severity"], s["category"], s["evidence"], s["detail"], s["advice"], s["confidence"], s["key"], s) for s in specs]


async def check_exposed(c: CheckCtx) -> list:
    out = []
    for path in EXPOSED_PATHS:
        r = await c.get(path, follow=False)
        if r.get("budget"):
            break
        res = validate_exposed(path, r)
        if not res:
            continue
        steps = [f"Send GET {c.base}{path}.", f"Server responds HTTP 200 with the file content (see evidence, values redacted)."]
        out.append(_mk(c, "exposed", res["title"], res["severity"], "Exposed sensitive file (CWE-538)", res["evidence"], res["detail"], res["advice"],
                       "high", path, {"steps": steps, "path": path}, target=c.base + path))
    return out


async def check_secrets(c: CheckCtx) -> list:
    page = await c.page()
    if not ok(page) or not is_html(page):
        return []
    page_text = rtext(page, 500_000)
    sources = [(c.url, page_text)]
    srcs = re.findall(r"""(?i)<script[^>]+src=["']([^"']+)["']""", page_text)
    seen_src, count = set(), 0
    for src in srcs:
        if count >= 8:
            break
        full = urllib.parse.urljoin(page.get("url") or c.url, src.strip())
        if "://" not in full or full.startswith("data:"):
            continue
        u = urllib.parse.urlsplit(full)
        if (u.hostname or "").lower() != c.host:
            continue
        clean = urllib.parse.urlunsplit((u.scheme, u.netloc, u.path, u.query, ""))
        if clean in seen_src:
            continue
        seen_src.add(clean)
        r = await c.f.request("GET", clean, follow=True)
        count += 1
        if ok(r) and r.get("status") == 200:
            sources.append((clean, rtext(r, 400_000)))
        if r.get("budget"):
            break
    out, seen_keys = [], set()
    for source_url, text in sources:
        for s in scan_secrets(text, source_url):
            k = s["kind"] + "|" + s["masked"] + "|" + source_url
            if k in seen_keys:
                continue
            seen_keys.add(k)
            title = f"Leaked {s['label']} in " + ("public JavaScript" if source_url != c.url else "page HTML")
            steps = [f"Open {source_url} (public, no login needed).", f"Search for '{s['label']}': the value is present ({s['masked']}).",
                     "The value is served to every visitor of the site."]
            out.append(_mk(c, "secrets", title, s["severity"], "Hard-coded secret in client code (CWE-798)", f"{s['masked']} found in {source_url}",
                           f"The public file {source_url} contains a hard-coded secret ({s['label']}). The value is shown masked here. Anyone can read it and use it.",
                           "Remove the secret from client-side code, move the call behind a server-side proxy, and rotate the key now.",
                           s["confidence"], s["kind"] + "|" + source_url, {"steps": steps, "url": source_url, "secret_kind": s["kind"]},
                           target=source_url))
    return out


async def check_redirect(c: CheckCtx) -> list:
    existing = dict(urllib.parse.parse_qsl(c.parsed.get("query") or "", keep_blank_values=True))
    params = list(existing.keys())[:6]
    for p in REDIRECT_PARAMS:
        if p not in params and len(params) < 12:
            params.append(p)
    base_path = urllib.parse.urlsplit(c.url).path or "/"
    out = []
    for param in params:
        for payload in ("https://sable-probe.example/", "//sable-probe.example/"):
            q = dict(existing)
            q[param] = payload
            url = f"{c.base}{base_path}?{urllib.parse.urlencode(q)}"
            r = await c.f.request("GET", url, follow=False)
            if r.get("budget"):
                return out
            res = analyze_redirect(url, param, payload, r)
            if res:
                steps = [f"Send GET {url}", f"The server responds HTTP {r['status']} with Location: {hget(r, 'location')}.", "The browser follows the redirect to the external site."]
                out.append(_mk(c, "redirect", res["title"], res["severity"], res["category"], res["evidence"], res["detail"], res["advice"], res["confidence"],
                               res["key"], {"steps": steps, "param": param, "payload": payload}, target=url))
                break
    return out


async def check_listing(c: CheckCtx) -> list:
    out = []
    for path in LISTING_PATHS:
        r = await c.get(path, follow=False)
        if r.get("budget"):
            break
        res = analyze_listing(path, r)
        if not res:
            continue
        steps = [f"Send GET {c.base}{path}.", "The response is an HTML page titled 'Index of ...' that lists files and folders."]
        out.append(_mk(c, "listing", res["title"], res["severity"], "Directory listing (CWE-548)", res["evidence"], res["detail"], res["advice"],
                       "high", path, {"steps": steps, "path": path}, target=c.base + path))
    return out


async def _dns_cnames(host: str, timeout: float = 6) -> list:
    """CNAME chain via Google Public DNS JSON (a DNS lookup, not a request to the target)."""
    chain = []
    name = host
    for _ in range(3):
        try:
            url = "https://dns.google/resolve?name=" + urllib.parse.quote(name) + "&type=CNAME"
            r = await asyncio.to_thread(_http_once, "GET", url, {"Accept": "application/dns-json"}, timeout, 60_000)
            if not ok(r) or r.get("status") != 200:
                break
            data = json.loads((r.get("body") or b"{}").decode("utf-8", "replace"))
            answers = [a for a in (data.get("Answer") or []) if a.get("type") == 5 and a.get("data")]
            if not answers:
                break
            nxt = str(answers[0]["data"]).rstrip(".")
            if nxt.lower() == name.lower():
                break
            chain.append(nxt)
            name = nxt
        except Exception:  # noqa: BLE001
            break
    return chain


async def check_takeover(c: CheckCtx) -> list:
    try:
        socket.inet_aton(c.host)
        return []  # IP address: not a subdomain
    except OSError:
        pass
    if ":" in c.host or c.host in ("localhost",):
        return []
    cnames = await _dns_cnames(c.host)
    if not cnames:
        return []
    if not any(any(cn.lower().rstrip(".").endswith(fp["suffix"]) for fp in TAKEOVER_FINGERPRINTS) for cn in cnames):
        return []
    r = await c.page()
    res = match_takeover(c.host, cnames, r)
    if not res:
        return []
    return [_mk(c, "takeover", res["title"], res["severity"], res["category"], res["evidence"], res["detail"], res["advice"], res["confidence"],
                res["key"], {"steps": res["steps"], "cnames": cnames})]


async def check_default(c: CheckCtx) -> list:
    out = []
    for path in DEFAULT_PATHS:
        r = await c.get(path, follow=False)
        if r.get("budget"):
            break
        res = analyze_default(path, r)
        if not res:
            continue
        steps = [f"Send GET {c.base}{path} (no authentication).", f"The server responds HTTP 200 with the page shown in the evidence."]
        cat = "Default page or panel exposed (CWE-1188)" if path in ("/server-status", "/server-info", "/phpinfo.php", "/manager/html", "/jenkins/", "/debug/pprof/") else \
            ("Exposed management endpoint (CWE-497)" if path.startswith("/actuator") else "Public API documentation (CWE-200)")
        out.append(_mk(c, "default", res["title"], res["severity"], cat, res["evidence"], res["detail"], res["advice"], "high", path,
                       {"steps": steps, "path": path}, target=c.base + path))
    return out


async def check_components(c: CheckCtx) -> list:
    r = await c.page()
    specs = analyze_components(c.url, r, c.opts.get("kev_cves") or set())
    return [_mk(c, "components", s["title"], s["severity"], s["category"], s["evidence"], s["detail"], s["advice"], s["confidence"], s["key"],
                {**s, "steps": s.get("steps") or [], "cves": s.get("cves"), "kev": s.get("kev")}) for s in specs]


async def check_injection(c: CheckCtx) -> list:
    existing = dict(urllib.parse.parse_qsl(c.parsed.get("query") or "", keep_blank_values=True))
    params = list(existing.keys())[:4] or list(INJECT_PARAMS)
    base_path = urllib.parse.urlsplit(c.url).path or "/"
    marker = "sable" + sha1_short(c.host, c.url, str(time.time()))[:5]
    out = []
    for param in params:
        # Reflected XSS probe: harmless marker with angle brackets, nothing executes in Sable.
        payload = f'{marker}"><sable{marker}>'
        q = dict(existing)
        q[param] = payload
        url = f"{c.base}{base_path}?{urllib.parse.urlencode(q)}"
        r = await c.f.request("GET", url, follow=True)
        if r.get("budget"):
            return out
        res = analyze_injection("xss", url, param, payload, r)
        if res:
            out.append(_mk(c, "injection", res["title"], res["severity"], res["category"], res["evidence"], res["detail"], res["advice"],
                           res["confidence"], "xss|" + param, {"steps": res["steps"], "param": param, "probe": "xss"}, target=url))
        # Error-based SQL injection probe: one quote, read-only.
        orig = existing.get(param, "")
        payload_q = (orig if re.fullmatch(r"\d{1,10}", orig or "") else "") + "'"
        q = dict(existing)
        q[param] = payload_q
        url_q = f"{c.base}{base_path}?{urllib.parse.urlencode(q)}"
        rq = await c.f.request("GET", url_q, follow=True)
        if rq.get("budget"):
            return out
        resq = analyze_injection("sqli", url_q, param, payload_q, rq)
        if resq:
            out.append(_mk(c, "injection", resq["title"], resq["severity"], resq["category"], resq["evidence"], resq["detail"], resq["advice"],
                           resq["confidence"], "sqli|" + param, {"steps": resq["steps"], "param": param, "probe": "sqli"}, target=url_q))
    return out


CHECKS = {
    "headers": check_headers, "clickjacking": check_clickjacking, "cookies": check_cookies, "cors": check_cors, "tls": check_tls,
    "exposed": check_exposed, "secrets": check_secrets, "redirect": check_redirect, "listing": check_listing, "takeover": check_takeover,
    "default": check_default, "components": check_components, "injection": check_injection,
}


def tls_probe(host: str, port: int = 443, timeout: float = 8) -> dict:
    """Two TLS handshakes (no HTTP): one unverified for the protocol, one verified for the certificate."""
    out = {"ok": False, "port": port, "version": None, "cipher": "", "verified": None, "verify_error": "", "days_left": None, "not_after": ""}
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                out["version"] = ss.version()
                out["cipher"] = (ss.cipher() or ("",))[0]
        out["ok"] = True
    except Exception as exc:  # noqa: BLE001
        out["error"] = truncate(str(exc), 120)
        return out
    try:
        vctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with vctx.wrap_socket(sock, server_hostname=host) as ss:
                out["verified"] = True
                cert = ss.getpeercert() or {}
                na = cert.get("notAfter")
                out["not_after"] = na or ""
                if na:
                    import datetime as _dt
                    try:
                        exp = _dt.datetime.strptime(na, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=_dt.timezone.utc)
                        out["days_left"] = (exp - _dt.datetime.now(_dt.timezone.utc)).total_seconds() / 86400.0
                    except ValueError:
                        pass
    except ssl.SSLCertVerificationError as exc:
        out["verified"] = False
        out["verify_error"] = truncate(getattr(exc, "verify_message", None) or str(exc), 160)
    except Exception as exc:  # noqa: BLE001
        out["verified"] = None
        out["verify_error"] = truncate(str(exc), 120)
    return out


# =====================================================================
# Runner
# =====================================================================
def normalize_opts(opts: dict | None) -> dict:
    o = dict(DEFAULT_LIMITS)
    src = opts if isinstance(opts, dict) else {}
    for k in ("concurrency", "max_requests", "timeout", "max_bytes", "max_targets"):
        if k in src and src[k] is not None:
            try:
                o[k] = int(src[k])
            except (TypeError, ValueError):
                pass
    if src.get("rps") is not None:
        try:
            o["rps"] = float(src["rps"])
        except (TypeError, ValueError):
            pass
    o["concurrency"] = max(1, min(HARD_LIMITS["concurrency"], o["concurrency"]))
    o["rps"] = max(0.2, min(HARD_LIMITS["rps"], float(o["rps"])))
    o["max_requests"] = max(5, min(HARD_LIMITS["max_requests"], o["max_requests"]))
    o["timeout"] = max(2, min(HARD_LIMITS["timeout"], o["timeout"]))
    o["max_targets"] = max(1, min(HARD_LIMITS["max_targets"], o["max_targets"]))
    o["max_bytes"] = max(50_000, min(3_000_000, o["max_bytes"]))
    return o


def _effective_rps(program: dict, opts: dict) -> float:
    rps = float(opts.get("rps") or DEFAULT_LIMITS["rps"])
    caps = []
    if program.get("policy_max_rps"):
        caps.append(float(program["policy_max_rps"]))
    if not program.get("rules_known") or not str(program.get("policy") or "").strip():
        caps.append(1.0)  # rules or policy text unknown: stay extra gentle and never guess a rate limit
    for cap in caps:
        rps = min(rps, cap)
    return max(0.2, rps)


def to_finding(program: dict, target: str, spec: dict) -> dict:
    tgt = spec.get("target") or target
    parsed = parse_target(tgt) or parse_target(target) or {}
    f = {
        "platform": program["platform"], "handle": program["handle"], "check_id": spec["check_id"], "title": spec["title"],
        "severity": spec.get("severity", "info"), "category": spec.get("category", ""), "target": tgt, "host": parsed.get("host", ""),
        "evidence": truncate(spec.get("evidence", ""), 600), "detail": spec.get("detail", ""), "advice": spec.get("advice", ""),
        "confidence": spec.get("confidence", "high"), "meta": spec.get("meta") or {}, "status": "open",
        "fingerprint": finding_fingerprint(program["platform"], program["handle"], spec["check_id"], tgt, spec.get("key") or spec["title"]),
    }
    f["draft_hackerone"] = build_draft(f, program, "hackerone")
    f["draft_bugcrowd"] = build_draft(f, program, "bugcrowd")
    return f


async def _run_check(check_id: str, program: dict, target: str, fetcher: Fetcher, opts: dict) -> dict:
    fn = CHECKS.get(check_id)
    if not fn:
        return {"check_id": check_id, "target": target, "specs": [], "error": "unknown check"}
    c = CheckCtx(fetcher, program, target, opts)
    try:
        specs = await asyncio.wait_for(fn(c), timeout=max(30.0, opts.get("timeout", 8) * 20))
        return {"check_id": check_id, "target": target, "specs": specs or [], "error": None}
    except asyncio.TimeoutError:
        return {"check_id": check_id, "target": target, "specs": [], "error": "check timed out"}
    except Exception as exc:  # noqa: BLE001
        return {"check_id": check_id, "target": target, "specs": [], "error": type(exc).__name__ + ": " + truncate(str(exc), 120)}


async def run_hunter(program: dict, targets: list, opts: dict | None = None, checks: list | None = None) -> dict:
    """Run every selected check on every in-scope target. Returns findings and run stats."""
    t0 = time.time()
    o = normalize_opts(opts)
    o["rps"] = _effective_rps(program, o)
    selected = [c for c in (checks or CHECK_IDS) if c in CHECKS] or list(CHECK_IDS)
    allowed = lambda url: scope_check(program, url)["allowed"]  # noqa: E731
    fetcher = Fetcher(o, allowed=allowed)
    clean_targets, refused = [], []
    for t in targets or []:
        chk = scope_check(program, t)
        if chk["allowed"]:
            if chk["target"] not in clean_targets:
                clean_targets.append(chk["target"])
        else:
            refused.append({"target": str(t)[:300], "reason": chk["reason"]})
    tasks = []
    for target in clean_targets:
        for cid in selected:
            tasks.append(_run_check(cid, program, target, fetcher, o))
    results = await asyncio.gather(*tasks) if tasks else []
    findings, errors, seen = [], [], set()
    for r in results:
        if r.get("error"):
            errors.append({"check": r["check_id"], "target": r["target"], "error": r["error"]})
        for spec in r.get("specs") or []:
            f = to_finding(program, r["target"], spec)
            if f["fingerprint"] in seen:
                continue
            seen.add(f["fingerprint"])
            findings.append(f)
    findings.sort(key=lambda f: SEV_ORDER.get(f["severity"], 9))
    return {"findings": findings, "requests": fetcher.requests, "external_requests": fetcher.external_requests, "targets": clean_targets,
            "checks": selected, "refused": refused, "errors": errors[:30], "notes": [], "budget_exhausted": fetcher.budget_exhausted,
            "elapsed": round(time.time() - t0, 2), "rps": o["rps"], "host_counts": fetcher.host_counts, "finished_at": now_iso()}


async def run_single_check(program: dict, target: str, check_id: str, opts: dict | None = None) -> dict:
    """Re-run one check against one target (used by one-click Verify)."""
    o = normalize_opts(opts)
    o["rps"] = _effective_rps(program, o)
    fetcher = Fetcher(o, allowed=lambda url: scope_check(program, url)["allowed"])
    r = await _run_check(check_id, program, target, fetcher, o)
    specs = r.get("specs") or []
    findings = [to_finding(program, target, s) for s in specs]
    return {"findings": findings, "requests": fetcher.requests, "error": r.get("error"), "elapsed": 0.0}


# =====================================================================
# Catalogue helpers (reuse the Advanced Detection rule set)
# =====================================================================
def check_catalog() -> list:
    """Check list for the UI, with the Advanced Detection rule titles each check reuses."""
    rules = {}
    try:
        for r in detections.load_rules().get("rules") or []:
            rules[r.get("id")] = r.get("title") or r.get("id")
    except Exception:  # noqa: BLE001
        rules = {}
    out = []
    for c in CHECK_META:
        linked = [{"id": rid, "title": rules.get(rid, rid)} for rid in c["rules"]]
        out.append({**c, "rule_titles": linked})
    return out


def rules_overlay() -> dict:
    """Map detection rule IDs to hunter checks, from the live 43-rule Advanced Detection set."""
    data = detections.load_rules()
    rules = data.get("rules") or []
    by_id = {r.get("id"): r for r in rules}
    mapped = {}
    for c in CHECK_META:
        for rid in c["rules"]:
            if rid in by_id:
                mapped[rid] = c["id"]
    return {"rules_total": len(rules), "web_app_rules": sorted(r.get("id") for r in rules if r.get("category") == "web_app"),
            "mapped": mapped, "excluded": EXCLUDED_RULES,
            "unmapped_web_app": sorted(r.get("id") for r in rules if r.get("category") == "web_app" and r.get("id") not in mapped)}
