"""Sable code scanner.

Three defensive checks in one pass over local source code:

* secrets - gitleaks-style token and password rules (evidence is always masked)
* code    - semgrep-style risky pattern rules (SQL injection, shell=True, eval, ...)
* deps    - known-vulnerable dependencies, looked up on OSV.dev by name + version

Pure standard library. Scanned code is never executed, imported, compiled or
uploaded. The only network request goes to https://api.osv.dev/v1/query and
contains a package name, a version and an ecosystem.
"""

from __future__ import annotations

import json
import math
import os
import re
import threading
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

_RULES_FILE = Path(__file__).resolve().parent / "rules" / "code_rules.json"

MAX_FILE_BYTES = 1_500_000          # skip source files larger than 1.5 MB
MAX_MANIFEST_BYTES = 20_000_000     # lock files can be big
MAX_FINDINGS_TEXT = 150
MAX_FINDINGS_PATH = 250
MAX_FINDINGS_DEPS = 80
MAX_PACKAGES = 50
MAX_LINES_PER_FILE = 60_000
CODE_RULE_LINE_LIMIT = 4_000        # skip minified lines for code rules
SECRET_RULE_LINE_LIMIT = 8_000
MAX_LINE_CHARS = 10_000

_OSV_URL = "https://api.osv.dev/v1/query"
_USER_AGENT = "Sable/1.0 (local security scanner)"

_SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "venv", ".venv", "env", "__pycache__",
    "dist", "build", "out", "target", "vendor", "coverage", ".next", ".nuxt",
    "site-packages", ".idea", ".vscode", ".tox", ".mypy_cache", ".pytest_cache",
}

# Files whose content is not useful for pattern scanning (generated / hashes only).
# package-lock.json and npm-shrinkwrap.json are still parsed for dependency checks.
_LOCK_SKIP_CONTENT = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml",
    "bun.lockb", "poetry.lock", "pipfile.lock", "cargo.lock", "go.sum",
}
_MANIFEST_NAMES = {"requirements.txt", "package.json", "package-lock.json", "npm-shrinkwrap.json"}

_PLACEHOLDER_WORDS = (
    "example", "changeme", "change_me", "change-me", "your_", "your-", "yourkey",
    "placeholder", "dummy", "test", "password", "secret", "xxxx", "****",
    "redacted", "<", "${", "{{", "os.environ", "getenv", "process.env", "env.",
    "null", "none", "true", "false", "insert_", "todo", "fixme", "sample",
    "mysecret", "abc123", "abcdefg", "12345678", "qwerty", "letmein", "default",
    "replace", "notreal", "fake",
)

_SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}

_RULES_LOCK = threading.Lock()
_RULES_CACHE = None


# --------------------------------------------------------------------------- #
# Rule loading
# --------------------------------------------------------------------------- #

def _compile_rule(rule):
    compiled = dict(rule)
    compiled["_re"] = re.compile(rule["regex"])
    if rule.get("context_regex"):
        compiled["_ctx"] = re.compile(rule["context_regex"])
    return compiled


def _load_rules():
    """Load and compile the rule file once. Returns secret / generic / code lists."""
    global _RULES_CACHE
    if _RULES_CACHE is not None:
        return _RULES_CACHE
    with _RULES_LOCK:
        if _RULES_CACHE is not None:
            return _RULES_CACHE
        with open(_RULES_FILE, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
        secret, generic = [], []
        for rule in raw.get("secret_rules", []):
            compiled = _compile_rule(rule)
            if rule.get("kind") == "generic_assignment" or rule.get("id") == "generic_secret_assignment":
                generic.append(compiled)
            else:
                secret.append(compiled)
        code = [_compile_rule(rule) for rule in raw.get("code_rules", [])]
        _RULES_CACHE = {"secret_rules": secret, "generic_rules": generic, "code_rules": code}
        return _RULES_CACHE


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #

def entropy(s):
    """Shannon entropy in bits per character."""
    if not s:
        return 0.0
    n = len(s)
    counts = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _mask(value):
    """Hide the middle of a secret. Never returns the full value."""
    value = str(value or "").strip()
    n = len(value)
    if n >= 12:
        return value[:4] + "…" + value[-4:]
    if n >= 6:
        return value[:2] + "…" + value[-2:]
    if n == 0:
        return "…"
    return "…"


def _is_placeholder(value):
    v = str(value or "").strip().strip("'\"").lower()
    if not v:
        return True
    for word in _PLACEHOLDER_WORDS:
        if word in v:
            return True
    if len(set(v)) < 4:
        return True
    return False


def _match_contains_placeholder(matched):
    """For code rules that compare against a quoted literal: skip placeholder literals."""
    literals = re.findall(r"['\"]([^'\"]{1,200})['\"]", matched)
    if not literals:
        return False
    return any(_is_placeholder(lit) for lit in literals)


_URL_CRED_RE = re.compile(r"(://)([^:/\s@]+):([^@/\s]+)@")


def _redact_url_credentials(text):
    return _URL_CRED_RE.sub(r"\1\2:***@", text)


def _clean_evidence(text, limit=200):
    text = re.sub(r"\s+", " ", str(text or "")).strip()
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return text


# --------------------------------------------------------------------------- #
# Secret evidence
# --------------------------------------------------------------------------- #

def _secret_evidence(rule, m):
    mode = rule.get("evidence_mode", "mask")
    vg = rule.get("value_group") or 0
    has_value_group = bool(vg) and (m.lastindex or 0) >= vg
    if mode == "url":
        return _clean_evidence(_redact_url_credentials(m.group(0)))
    if mode == "generic":
        value = m.group(vg) if has_value_group else m.group(0)
        evidence = _mask(value)
        kg = rule.get("key_group") or 0
        if kg and (m.lastindex or 0) >= kg:
            prefix = m.group(kg)
        else:
            prefix = m.group(0)[: max(0, m.start(vg) - m.start(0))] if has_value_group else ""
        prefix = prefix.strip().strip("'\"").strip().rstrip(":=").strip().strip("'\"").strip()
        if prefix:
            return _clean_evidence(f"{prefix} = \"{evidence}\"")
        return _clean_evidence(evidence)
    return _clean_evidence(_mask(m.group(0)))


def _secret_finding(rule, filename, lineno, evidence):
    why = rule.get("why") or (rule.get("title", "Secret") + " was found in the code.")
    detail = f"{why} Matched ({rule.get('id', 'secret')}): {evidence}"
    return {
        "severity": rule.get("severity", "medium"),
        "title": rule.get("title", "Hard-coded secret"),
        "detail": detail[:600],
        "advice": rule.get("advice", "Remove the secret from source and rotate it."),
        "mitre": None,
        "evidence": evidence[:200],
        "file": filename,
        "line": lineno,
        "category": "secret",
        "rule": rule.get("id", "secret"),
    }


def _code_finding(rule, filename, lineno, evidence):
    why = rule.get("why") or rule.get("description") or (rule.get("title", "Risky code") + " (review).")
    return {
        "severity": rule.get("severity", "medium"),
        "title": rule.get("title", "Risky code pattern"),
        "detail": str(why)[:600],
        "advice": rule.get("advice", "Review this code and fix it if the input can be controlled by someone else."),
        "mitre": None,
        "evidence": _clean_evidence(evidence)[:200],
        "file": filename,
        "line": lineno,
        "category": "code",
        "rule": rule.get("id", "code"),
    }


# --------------------------------------------------------------------------- #
# Line scanner
# --------------------------------------------------------------------------- #

def _scan_text_rules(text, filename, generic_code=False, max_findings=MAX_FINDINGS_TEXT, rules=None):
    """Scan text line by line. Returns (findings, notes)."""
    rules = rules or _load_rules()
    ext = os.path.splitext(str(filename).lower())[1]
    findings = []
    notes = []
    if not text:
        return findings, notes

    lines = text.splitlines()
    if len(lines) > MAX_LINES_PER_FILE:
        notes.append(f"{filename}: more than {MAX_LINES_PER_FILE:,} lines; only the first {MAX_LINES_PER_FILE:,} were scanned.")
        lines = lines[:MAX_LINES_PER_FILE]

    if generic_code:
        code_rules = rules["code_rules"]
    else:
        code_rules = [
            r for r in rules["code_rules"]
            if r.get("extensions") is None or ext in r.get("extensions", [])
        ]

    specific_secret_rules = rules["secret_rules"]
    generic_rules = rules["generic_rules"]
    capped = False
    long_code_lines = 0
    first_long_code_line = 0

    for lineno, raw_line in enumerate(lines, 1):
        line = raw_line.rstrip("\r\n")
        if not line.strip():
            continue
        if len(line) > MAX_LINE_CHARS:
            line = line[:MAX_LINE_CHARS]

        # --- specific secret rules -----------------------------------------
        line_had_specific = False
        for rule in specific_secret_rules:
            m = rule["_re"].search(line)
            if not m:
                continue
            ctx = rule.get("_ctx")
            if ctx is not None and not ctx.search(line):
                continue
            vg = rule.get("value_group") or 0
            if vg and (m.lastindex or 0) >= vg:
                value = m.group(vg)
            else:
                value = m.group(0)
            min_ent = rule.get("min_entropy")
            if min_ent and entropy(value) < float(min_ent):
                continue
            evidence = _secret_evidence(rule, m)
            findings.append(_secret_finding(rule, filename, lineno, evidence))
            line_had_specific = True
            if len(findings) >= max_findings:
                capped = True
                break
        if capped:
            break

        # --- generic assignment rule (skipped if this line already matched) -
        if not line_had_specific:
            for rule in generic_rules:
                m = rule["_re"].search(line)
                if not m:
                    continue
                vg = rule.get("value_group") or 0
                if not vg or (m.lastindex or 0) < vg:
                    continue
                value = m.group(vg)
                if len(value) < 8 or _is_placeholder(value):
                    continue
                if len(set(value.lower())) < 5:
                    continue
                min_ent = float(rule.get("min_entropy", 3.3) or 0.0)
                if entropy(value) < min_ent:
                    continue
                evidence = _secret_evidence(rule, m)
                findings.append(_secret_finding(rule, filename, lineno, evidence))
                if len(findings) >= max_findings:
                    capped = True
                    break
            if capped:
                break

        # --- risky code patterns -------------------------------------------
        if len(line) > CODE_RULE_LINE_LIMIT:
            long_code_lines += 1
            if not first_long_code_line:
                first_long_code_line = lineno
            continue
        for rule in code_rules:
            m = rule["_re"].search(line)
            if not m:
                continue
            ctx = rule.get("_ctx")
            if ctx is not None and not ctx.search(line):
                continue
            if rule.get("skip_if_placeholder") and _match_contains_placeholder(m.group(0)):
                continue
            evidence = line.strip()
            if rule.get("skip_if_placeholder"):
                evidence = re.sub(
                    r"(['\"])([^'\"]{4,})\1",
                    lambda mm: mm.group(1) + _mask(mm.group(2)) + mm.group(1),
                    evidence,
                )
            findings.append(_code_finding(rule, filename, lineno, evidence))
            if len(findings) >= max_findings:
                capped = True
                break
        if capped:
            break

    if capped:
        notes.append(f"{filename}: finding limit ({max_findings}) reached; remaining lines were not scanned.")
    if long_code_lines:
        notes.append(
            f"{filename}: {long_code_lines} very long line(s) (over {CODE_RULE_LINE_LIMIT:,} characters, first at line "
            f"{first_long_code_line}) were skipped for code-pattern rules (minified or bundled code)."
        )
    return findings, notes


# --------------------------------------------------------------------------- #
# File reading
# --------------------------------------------------------------------------- #

def _read_bytes_limited(fp, limit):
    with open(fp, "rb") as fh:
        return fh.read(limit + 1), fh.read(1)


def _decode_bytes(data):
    """Decode text bytes. Returns None for binary content. Handles UTF-16 BOMs."""
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        try:
            return data.decode("utf-16", errors="replace")
        except Exception:
            return None
    if b"\x00" in data[:4096]:
        return None
    return data.decode("utf-8", errors="replace")


def _read_text_file(fp, max_bytes=MAX_FILE_BYTES):
    """Return (text, reason). text is None when the file was skipped for `reason`."""
    try:
        size = os.path.getsize(fp)
    except OSError as exc:
        return None, f"cannot read size ({exc.__class__.__name__})"
    if size > max_bytes:
        return None, f"larger than {max_bytes // 1000:,} KB"
    try:
        with open(fp, "rb") as fh:
            data = fh.read(max_bytes + 1)
    except OSError as exc:
        return None, f"cannot read file ({exc.__class__.__name__})"
    if len(data) > max_bytes:
        return None, f"larger than {max_bytes // 1000:,} KB"
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        try:
            return data.decode("utf-16", errors="replace"), None
        except Exception:
            return None, "could not decode UTF-16 text"
    if b"\x00" in data[:4096]:
        return None, "binary file"
    return data.decode("utf-8", errors="replace"), None


# --------------------------------------------------------------------------- #
# Dependency parsing + OSV lookup
# --------------------------------------------------------------------------- #

_PYPI_VERSION_RE = re.compile(r"^[A-Za-z0-9][0-9A-Za-z.!+\-_]*$")
_NPM_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.\-+]+)?$")
_REQ_NAME_SPLIT_RE = re.compile(r"[\[<>=!~@\s;]")


def _norm_pypi(name):
    return re.sub(r"[-_.]+", "-", name.strip()).lower()


def _parse_requirements(text, manifest, out):
    skipped = 0
    for lineno, raw in enumerate(str(text).splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("-", "git+", "hg+", "svn+", "bzr+", "http:", "https:", "file:", ".", "/")):
            skipped += 1
            continue
        line = line.split("#", 1)[0].strip()
        line = line.split(";", 1)[0].strip()
        if "==" not in line:
            skipped += 1
            continue
        name_part, _, ver = line.partition("==")
        name = _REQ_NAME_SPLIT_RE.split(name_part.strip(), 1)[0].strip()
        ver = ver.strip().split()[0] if ver.strip() else ""
        ver = ver.lstrip("=").strip()
        if not name or not ver or not _PYPI_VERSION_RE.match(ver):
            skipped += 1
            continue
        out.append({
            "name": _norm_pypi(name),
            "version": ver,
            "ecosystem": "PyPI",
            "manifest": manifest,
            "line": lineno,
            "approximate": False,
        })
    return skipped


def _parse_package_json(text, manifest, out, notes):
    skipped = 0
    approximate = 0
    try:
        data = json.loads(text)
    except Exception:
        notes.append(f"{manifest}: not valid JSON; skipped.")
        return 0
    if not isinstance(data, dict):
        notes.append(f"{manifest}: unexpected JSON shape; skipped.")
        return 0
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            if not isinstance(name, str) or not isinstance(spec, str):
                skipped += 1
                continue
            raw_spec = spec.strip()
            approx = False
            base = raw_spec
            if base[:1] in ("^", "~"):
                base = base[1:].strip()
                approx = True
            if _NPM_VERSION_RE.match(base):
                if approx:
                    approximate += 1
                out.append({
                    "name": name.strip(),
                    "version": base,
                    "ecosystem": "npm",
                    "manifest": manifest,
                    "line": 0,
                    "approximate": approx,
                })
            else:
                skipped += 1
    if approximate:
        notes.append(
            f"{manifest}: {approximate} npm range(s) starting with ^ or ~ were checked as their base version; "
            "results are approximate. Use package-lock.json for exact versions."
        )
    return skipped


def _parse_package_lock(text, manifest, out, notes):
    skipped = 0
    try:
        data = json.loads(text)
    except Exception:
        notes.append(f"{manifest}: not valid JSON; skipped.")
        return 0
    if not isinstance(data, dict):
        return 0
    count_before = len(out)
    packages = data.get("packages")
    if isinstance(packages, dict):
        for key, val in packages.items():
            if not key or not isinstance(val, dict):
                continue
            if val.get("link"):
                continue
            version = val.get("version")
            if not version or not isinstance(version, str):
                continue
            name = val.get("name")
            if not isinstance(name, str) or not name:
                name = str(key).split("node_modules/")[-1]
            if not name or not _NPM_VERSION_RE.match(version.strip()):
                skipped += 1
                continue
            out.append({
                "name": name.strip(),
                "version": version.strip(),
                "ecosystem": "npm",
                "manifest": manifest,
                "line": 0,
                "approximate": False,
            })
    else:
        deps = data.get("dependencies")
        if isinstance(deps, dict):
            for name, val in deps.items():
                if isinstance(val, dict) and isinstance(val.get("version"), str) and _NPM_VERSION_RE.match(val["version"].strip()):
                    out.append({
                        "name": str(name).strip(),
                        "version": val["version"].strip(),
                        "ecosystem": "npm",
                        "manifest": manifest,
                        "line": 0,
                        "approximate": False,
                    })
                else:
                    skipped += 1
    if len(out) == count_before:
        notes.append(f"{manifest}: no package versions could be parsed.")
    return skipped


def _osv_query(payload):
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        _OSV_URL,
        data=body,
        headers={"Content-Type": "application/json", "User-Agent": _USER_AGENT},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        raw = resp.read(4_000_000)
    return json.loads(raw.decode("utf-8", errors="replace"))


def _map_osv_severity_word(word):
    w = str(word or "").strip().upper()
    return {
        "CRITICAL": "critical",
        "HIGH": "high",
        "MODERATE": "medium",
        "MEDIUM": "medium",
        "LOW": "low",
    }.get(w)


def _osv_severity(vuln):
    db = vuln.get("database_specific")
    if isinstance(db, dict):
        sev = _map_osv_severity_word(db.get("severity"))
        if sev:
            return sev
    eco = vuln.get("ecosystem_specific")
    if isinstance(eco, dict):
        sev = _map_osv_severity_word(eco.get("severity"))
        if sev:
            return sev
    best = None
    for entry in vuln.get("severity") or []:
        if not isinstance(entry, dict):
            continue
        score = str(entry.get("score") or "")
        if any(tag in score for tag in ("/C:H", "/I:H", "/A:H")):
            best = "high" if best != "critical" else best
        elif any(tag in score for tag in ("/C:L", "/I:L", "/A:L")) and best is None:
            best = "low"
    return best or "medium"


def _osv_fixed(vuln):
    for affected in vuln.get("affected") or []:
        if not isinstance(affected, dict):
            continue
        for rng in affected.get("ranges") or []:
            if not isinstance(rng, dict):
                continue
            for event in rng.get("events") or []:
                if isinstance(event, dict) and event.get("fixed"):
                    return str(event["fixed"])
    return None


def _truncate(text, limit):
    text = " ".join(str(text or "").split())
    if len(text) > limit:
        return text[: limit - 1] + "…"
    return text


def scan_dependencies(manifests, osv_cache=None):
    """Check pinned dependency versions against OSV.dev.

    manifests: dict of manifest label/path -> text content
    osv_cache: optional mutable dict (JSON-serialisable values) for reuse across calls
    """
    notes = []
    errors = []
    packages_found = []
    skipped = 0
    manifest_files = sorted(manifests.keys()) if isinstance(manifests, dict) else []

    if not isinstance(manifests, dict) or not manifests:
        return {
            "checked": 0, "skipped": 0, "manifest_files": [], "packages": [],
            "findings": [], "errors": [], "notes": ["No dependency manifest files were found."],
        }

    for manifest in manifest_files:
        text = manifests.get(manifest)
        if text is None:
            continue
        text = str(text)
        low = str(manifest).replace("\\", "/").rsplit("/", 1)[-1].lower()
        try:
            if low == "requirements.txt":
                skipped += _parse_requirements(text, manifest, packages_found)
            elif low == "package.json":
                skipped += _parse_package_json(text, manifest, packages_found, notes)
            elif low in ("package-lock.json", "npm-shrinkwrap.json"):
                skipped += _parse_package_lock(text, manifest, packages_found, notes)
        except Exception as exc:  # never let one manifest break the scan
            errors.append(f"{manifest}: could not be parsed ({exc.__class__.__name__})")

    # Deduplicate (ecosystem, name, version). Prefer exact lock-file entries over ranges.
    dedup = {}
    for pkg in packages_found:
        key = (pkg["ecosystem"], pkg["name"].lower(), pkg["version"])
        existing = dedup.get(key)
        if existing is None:
            dedup[key] = pkg
        elif existing.get("approximate") and not pkg.get("approximate"):
            dedup[key] = pkg

    all_pkgs = sorted(dedup.values(), key=lambda p: (p["ecosystem"], p["name"].lower(), p["version"]))
    if len(all_pkgs) > MAX_PACKAGES:
        notes.append(
            f"{len(all_pkgs)} unique packages found; only the first {MAX_PACKAGES} were checked against OSV.dev."
        )
        skipped += len(all_pkgs) - MAX_PACKAGES
        all_pkgs = all_pkgs[:MAX_PACKAGES]

    if not all_pkgs:
        notes.append("No pinned package versions were found (unpinned ranges such as >= or '*' are skipped).")
        return {
            "checked": 0, "skipped": skipped, "manifest_files": manifest_files, "packages": [],
            "findings": [], "errors": errors, "notes": notes,
        }

    cache_available = isinstance(osv_cache, dict)

    def _work(pkg):
        cache_key = f"{pkg['ecosystem']}:{pkg['name']}@{pkg['version']}"
        if cache_available and isinstance(osv_cache.get(cache_key), dict) and "vulns" in osv_cache[cache_key]:
            return pkg, osv_cache[cache_key], None, True
        payload = {"package": {"name": pkg["name"], "ecosystem": pkg["ecosystem"]}, "version": pkg["version"]}
        try:
            data = _osv_query(payload)
        except urllib.error.HTTPError as exc:
            return pkg, None, f"HTTP {exc.code}", False
        except urllib.error.URLError as exc:
            return pkg, None, f"network error: {exc.reason}", False
        except Exception as exc:
            return pkg, None, f"{exc.__class__.__name__}: {exc}", False
        if not isinstance(data, dict):
            return pkg, None, "unexpected OSV response", False
        if cache_available:
            try:
                osv_cache[cache_key] = data
            except Exception:
                pass
        return pkg, data, None, False

    results = []
    workers = min(6, len(all_pkgs))
    try:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(_work, all_pkgs))
    except Exception as exc:  # thread pool failure: fall back to sequential
        errors.append(f"parallel OSV lookup failed ({exc.__class__.__name__}); tried one by one")
        results = [_work(pkg) for pkg in all_pkgs]

    findings = []
    packages_out = []
    cache_hits = 0
    capped = False

    for pkg, data, err, cache_hit in results:
        if cache_hit:
            cache_hits += 1
        entry = {
            "name": pkg["name"],
            "version": pkg["version"],
            "ecosystem": pkg["ecosystem"],
            "ids": [],
            "vuln_count": 0,
            "severity": None,
        }
        if err is not None:
            errors.append(f"OSV lookup failed for {pkg['name']} {pkg['version']}: {err}")
            entry["status"] = "error"
            packages_out.append(entry)
            continue

        vulns = data.get("vulns") or []
        seen_cves = set()
        highest_rank = 0
        for vuln in vulns:
            if not isinstance(vuln, dict):
                continue
            vid = str(vuln.get("id") or "OSV-?")
            cve_aliases = [a for a in (vuln.get("aliases") or []) if isinstance(a, str) and a.startswith("CVE-")]
            if cve_aliases and all(a in seen_cves for a in cve_aliases):
                continue  # same issue already reported under another advisory ID
            seen_cves.update(cve_aliases)

            sev = _osv_severity(vuln)
            fixed = _osv_fixed(vuln)
            summary = _truncate(vuln.get("summary") or _truncate(vuln.get("details") or "Known vulnerability", 160), 160)

            entry["ids"].append(vid)
            rank = _SEVERITY_RANK.get(sev, 2)
            if rank > highest_rank:
                highest_rank = rank
                entry["severity"] = sev

            if len(findings) >= MAX_FINDINGS_DEPS:
                capped = True
                continue

            base_title = f"{pkg['name']} {pkg['version']}: {vid} {summary}"
            title = _truncate(base_title, 110)
            detail = f"{summary} (advisory {vid})."
            if fixed:
                detail += f" Fixed in version {fixed}."
                advice = f"Upgrade {pkg['name']} to {fixed} or later, then re-scan."
            else:
                detail += " No fixed version is listed in the advisory."
                advice = f"No fixed version is listed. Check the advisory at https://osv.dev/vulnerability/{vid} and consider replacing {pkg['name']}."
            if pkg.get("approximate"):
                detail += " Version was taken from a ^ or ~ range; verify the installed version."

            findings.append({
                "severity": sev,
                "title": title,
                "detail": _truncate(detail, 600),
                "advice": advice,
                "mitre": None,
                "evidence": _clean_evidence(f"{pkg['name']}@{pkg['version']} -> {vid}"),
                "file": pkg["manifest"],
                "line": int(pkg.get("line") or 0),
                "category": "dependency",
                "rule": "osv_dependency",
                "package": pkg["name"],
                "version": pkg["version"],
                "ecosystem": pkg["ecosystem"],
                "vuln_id": vid,
                "url": f"https://osv.dev/vulnerability/{vid}",
                "fixed": fixed,
            })

        entry["vuln_count"] = len(entry["ids"])
        entry["status"] = "vulnerable" if entry["ids"] else "clean"
        packages_out.append(entry)

    if capped:
        notes.append(f"Dependency findings were capped at {MAX_FINDINGS_DEPS}; more advisories exist.")
    if cache_hits:
        notes.append(f"{cache_hits} of {len(all_pkgs)} OSV lookups came from the local cache.")
    notes.append("OSV.dev received package names, versions, and ecosystems only; no source code was uploaded.")

    return {
        "checked": len(packages_out),
        "skipped": skipped,
        "manifest_files": manifest_files,
        "packages": packages_out,
        "findings": findings,
        "errors": errors,
        "notes": notes,
    }


# --------------------------------------------------------------------------- #
# Public scan functions
# --------------------------------------------------------------------------- #

def scan_text(text, filename="snippet.txt", dependency_manifests=None, osv_cache=None):
    """Scan a text snippet (and optional manifest texts) without touching disk.

    For a .txt or extension-less filename, code rules for every language are applied
    (useful for pasted snippets).
    """
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode("utf-8", errors="replace")
    if not isinstance(text, str):
        return {"error": "text must be a string"}
    filename = str(filename or "snippet.txt")
    ext = os.path.splitext(filename.lower())[1]
    generic_code = ext in ("", ".txt")
    rules = _load_rules()
    findings, notes = _scan_text_rules(
        text, filename, generic_code=generic_code, max_findings=MAX_FINDINGS_TEXT, rules=rules
    )
    deps = None
    if dependency_manifests:
        deps = scan_dependencies(dependency_manifests, osv_cache=osv_cache)
        findings.extend(deps.get("findings", []))
    return {
        "target": filename,
        "scanned_files": 1,
        "findings": findings,
        "dependencies": deps,
        "notes": notes,
    }


def _scan_single_file(fp, display_name, check_deps, osv_cache, rules):
    """Scan one explicitly chosen file. Returns (findings, manifests, scanned, skipped, notes)."""
    findings = []
    notes = []
    manifests = {}
    name_low = fp.name.lower()
    is_manifest = name_low in _MANIFEST_NAMES
    skipped = 0

    if is_manifest and check_deps:
        try:
            size = fp.stat().st_size
        except OSError as exc:
            return [], {}, 0, 1, [f"{display_name}: cannot read file ({exc.__class__.__name__})."]
        if size <= MAX_MANIFEST_BYTES:
            try:
                manifests[display_name] = fp.read_text(encoding="utf-8", errors="replace")
            except OSError as exc:
                notes.append(f"{display_name}: manifest could not be read ({exc.__class__.__name__}).")
        else:
            notes.append(f"{display_name}: manifest is larger than {MAX_MANIFEST_BYTES // 1_000_000} MB and was skipped.")
        if name_low in ("package-lock.json", "npm-shrinkwrap.json"):
            return findings, manifests, 1, skipped, notes  # never pattern-scan lock files

    text, reason = _read_text_file(fp, max_bytes=MAX_FILE_BYTES)
    if text is None:
        if is_manifest and name_low in manifests:
            return findings, manifests, 1, skipped, notes
        return [], manifests, 0, 1, [f"{display_name}: skipped ({reason})."]

    found, scan_notes = _scan_text_rules(
        text, display_name, generic_code=False, max_findings=MAX_FINDINGS_PATH, rules=rules
    )
    findings.extend(found)
    notes.extend(scan_notes)
    return findings, manifests, 1, skipped, notes


def scan_path(path, check_deps=True, osv_cache=None, max_files=3000):
    """Scan a local file or folder. Only reads files; never executes or uploads them."""
    try:
        p = Path(os.path.expanduser(str(path))).resolve()
    except Exception as exc:
        return {"error": f"Invalid path: {exc}"}
    if not p.exists():
        return {"error": f"Path not found: {path}"}
    try:
        max_files = max(1, min(int(max_files), 20_000))
    except Exception:
        max_files = 3000

    rules = _load_rules()
    findings = []
    notes = []
    manifests = {}
    scanned = 0
    skipped = 0
    truncated = False

    # ---- single file ------------------------------------------------------
    if p.is_file():
        display = p.name
        f, m, sc, sk, n = _scan_single_file(p, display, check_deps, osv_cache, rules)
        findings.extend(f)
        manifests.update(m)
        scanned += sc
        skipped += sk
        notes.extend(n)
        target = str(p)
    else:
        target = str(p)
        stop = False
        for cur, dirs, files in os.walk(p):
            dirs[:] = sorted(d for d in dirs if d not in _SKIP_DIRS and not d.startswith("."))
            for fn in sorted(files):
                if scanned >= max_files:
                    truncated = True
                    stop = True
                    break
                if len(findings) >= MAX_FINDINGS_PATH:
                    notes.append(f"Finding limit ({MAX_FINDINGS_PATH}) reached; scan stopped early.")
                    stop = True
                    break
                fp = Path(cur) / fn
                try:
                    rel = fp.relative_to(p).as_posix()
                except ValueError:
                    rel = fn
                low = fn.lower()

                # manifests are read even when large, and lock files are parsed but not pattern-scanned
                if low in _MANIFEST_NAMES and check_deps:
                    if low in ("package-lock.json", "npm-shrinkwrap.json"):
                        try:
                            if fp.stat().st_size <= MAX_MANIFEST_BYTES:
                                manifests[rel] = fp.read_text(encoding="utf-8", errors="replace")
                            else:
                                notes.append(f"{rel}: manifest is larger than {MAX_MANIFEST_BYTES // 1_000_000} MB and was skipped.")
                        except OSError:
                            notes.append(f"{rel}: manifest could not be read.")
                        continue  # never pattern-scan lock files

                if low in _LOCK_SKIP_CONTENT or low.endswith((".min.js", ".min.css", ".map", ".lock")):
                    skipped += 1
                    continue

                if low in _MANIFEST_NAMES and check_deps:
                    try:
                        if fp.stat().st_size <= MAX_MANIFEST_BYTES:
                            manifests[rel] = fp.read_text(encoding="utf-8", errors="replace")
                    except OSError:
                        pass

                try:
                    if not fp.is_file() or fp.is_symlink():
                        skipped += 1
                        continue
                except OSError:
                    skipped += 1
                    continue

                text, reason = _read_text_file(fp, max_bytes=MAX_FILE_BYTES)
                if text is None:
                    skipped += 1
                    continue

                scanned += 1
                remaining = MAX_FINDINGS_PATH - len(findings)
                found, scan_notes = _scan_text_rules(
                    text, rel, generic_code=False, max_findings=max(1, remaining), rules=rules
                )
                findings.extend(found)
                notes.extend(scan_notes)
            if stop:
                break

        if truncated:
            notes.append(f"File limit reached: only the first {max_files:,} files were scanned.")

    dependencies = None
    if check_deps and manifests:
        dependencies = scan_dependencies(manifests, osv_cache=osv_cache)
        findings.extend(dependencies.get("findings", []))
        for dep_note in dependencies.get("notes", []):
            # carry the notes that change how results should be read up to the top level
            if "approximate" in dep_note.lower() or "only the first" in dep_note.lower():
                notes.append(dep_note)
        for dep_err in dependencies.get("errors", []):
            notes.append(dep_err)

    # keep notes readable: dedupe, preserve order, cap length
    seen_notes = set()
    uniq_notes = []
    for note in notes:
        if note not in seen_notes:
            seen_notes.add(note)
            uniq_notes.append(note)
    if len(uniq_notes) > 40:
        uniq_notes = uniq_notes[:40] + [f"… and {len(uniq_notes) - 40} more notes."]

    return {
        "target": target,
        "scanned_files": scanned,
        "skipped_files": skipped,
        "truncated": truncated,
        "findings": findings,
        "dependencies": dependencies,
        "notes": uniq_notes,
    }


if __name__ == "__main__":  # tiny convenience CLI: python -m sable.codescan <path>
    import sys
    if len(sys.argv) < 2:
        print("usage: python -m sable.codescan <path>")
        raise SystemExit(2)
    res = scan_path(sys.argv[1])
    print(json.dumps(res, indent=2, ensure_ascii=False))
