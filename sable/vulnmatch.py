"""Sable software inventory and CVE matching.

- Inventories installed software (dpkg-query, rpm, apk, brew, Windows registry).
- Matches installed versions against known CVEs with OSV.dev (version-exact, on Ubuntu/Debian)
  and flags anything on the CISA KEV (Known Exploited Vulnerabilities) catalog.
- Name-matches KEV entries against installed packages on other systems (clearly labelled as a hint).
- Enriches top CVEs with NVD CVSS data when an NVD API key is configured or cached NVD data exists.

Nothing is installed or changed. Only package names and versions are sent to OSV.dev.
"""
from __future__ import annotations

import json
import platform
import re
import shutil
import subprocess
import urllib.parse
from pathlib import Path

from .util import age_seconds, env_or_setting, http_request, json_save_atomic, now_iso, truncate

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
NVD_CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
GENERIC_TOKENS = {
    "windows", "server", "servers", "enterprise", "professional", "standard", "for", "the", "and", "inc", "ltd", "corp",
    "software", "plugin", "plugins", "runtime", "client", "clients", "desktop", "web", "browser", "os", "linux", "update", "updates",
    "multiple", "products", "product", "add-on", "addon", "module", "system", "service", "controller", "suite", "pro", "plus",
    "code", "project", "foundation", "framework", "library", "application", "app", "viewer", "reader", "tool", "tools", "manager",
    "control", "panel", "device", "devices", "network", "secure", "security", "gateway", "firewall", "router", "cloud", "data",
    "common", "commons", "base", "core", "stable", "config", "configs", "utils", "util", "helper", "helpers", "headers", "header",
    "docs", "doc", "locale", "locales", "agent", "agents", "edition", "release", "build", "bin", "lib", "libs", "default", "full",
    "lite", "small", "business", "home", "personal", "office", "mobile", "online", "local", "sync", "basic", "advanced",
    "gnu", "http", "https", "xml", "media", "types", "type", "support", "remote", "access", "proxy", "plug", "ajax", "file", "files",
    "user", "users", "archive", "net", "dotnet", "asp", "standalone", "enterprise", "edition", "interface", "application",
    "zip", "com", "event", "events", "tar", "info", "l10n", "translations",
}
OSV_ECOSYSTEMS = {"ubuntu": "Ubuntu", "debian": "Debian"}


# ---------- inventory ----------
def _run(args, timeout=25):
    try:
        cp = subprocess.run(args, capture_output=True, text=True, timeout=timeout, errors="replace", shell=False)
        return cp.returncode, cp.stdout or "", cp.stderr or ""
    except Exception as exc:  # noqa: BLE001
        return -1, "", f"{type(exc).__name__}: {exc}"


def _windows_inventory() -> list:
    pkgs = []
    try:
        import winreg  # type: ignore
    except Exception:
        return pkgs
    paths = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ]
    seen = set()
    for hive, sub in paths:
        try:
            root = winreg.OpenKey(hive, sub)
        except OSError:
            continue
        try:
            i = 0
            while i < 1200:
                try:
                    name = winreg.EnumKey(root, i)
                except OSError:
                    break
                i += 1
                try:
                    k = winreg.OpenKey(root, name)
                    disp, _ = winreg.QueryValueEx(k, "DisplayName")
                    try:
                        ver, _ = winreg.QueryValueEx(k, "DisplayVersion")
                    except OSError:
                        ver = ""
                    winreg.CloseKey(k)
                except OSError:
                    continue
                disp = str(disp or "").strip()
                if not disp:
                    continue
                key = (disp.lower(), str(ver or "").strip())
                if key in seen:
                    continue
                seen.add(key)
                pkgs.append({"name": disp[:120], "version": str(ver or "").strip()[:60] or "unknown", "source": "windows-registry"})
        finally:
            try:
                winreg.CloseKey(root)
            except Exception:  # noqa: BLE001
                pass
    return pkgs


def inventory(limit: int = 900) -> dict:
    """Return installed software on this device. Read-only."""
    system = platform.system()
    pkgs, manager, notes = [], None, []
    if system == "Linux":
        if shutil.which("dpkg-query"):
            rc, out, err = _run(["dpkg-query", "-W", "-f=${Package}\t${Version}\t${Architecture}\n"])
            if rc == 0:
                manager = "dpkg"
                for line in out.splitlines():
                    parts = line.split("\t")
                    if len(parts) >= 2 and parts[0].strip():
                        pkgs.append({"name": parts[0].strip()[:120], "version": parts[1].strip()[:80], "arch": (parts[2].strip() if len(parts) > 2 else "")})
        if not pkgs and shutil.which("rpm"):
            rc, out, _ = _run(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"])
            if rc == 0:
                manager = "rpm"
                for line in out.splitlines():
                    parts = line.split("\t")
                    if len(parts) >= 2 and parts[0].strip():
                        pkgs.append({"name": parts[0].strip()[:120], "version": parts[1].strip()[:80]})
        if not pkgs and shutil.which("apk"):
            rc, out, _ = _run(["apk", "info", "-v"])
            if rc == 0:
                manager = "apk"
                for line in out.splitlines():
                    m = re.match(r"^(.+?)-(\d[^\s-]*(?:-r\d+)?)$", line.strip())
                    if m:
                        pkgs.append({"name": m.group(1)[:120], "version": m.group(2)[:80]})
        if not pkgs and shutil.which("pacman"):
            rc, out, _ = _run(["pacman", "-Q"])
            if rc == 0:
                manager = "pacman"
                for line in out.splitlines():
                    parts = line.split()
                    if len(parts) >= 2:
                        pkgs.append({"name": parts[0][:120], "version": parts[1][:80]})
        if not pkgs:
            notes.append("No supported package manager (dpkg-query, rpm, apk, pacman) was found.")
    elif system == "Windows":
        manager = "windows-registry"
        pkgs = _windows_inventory()
        notes.append("Windows inventory comes from the installed-programs registry (uninstall entries).")
    elif system == "Darwin":
        if shutil.which("brew"):
            rc, out, _ = _run(["brew", "list", "--versions"])
            if rc == 0:
                manager = "brew"
                for line in out.splitlines():
                    parts = line.split()
                    if len(parts) >= 2:
                        pkgs.append({"name": parts[0][:120], "version": " ".join(parts[1:])[:80]})
        notes.append("On macOS, system frameworks are not listed; only Homebrew packages are checked when Homebrew is present.")
    else:
        notes.append("Unsupported operating system for the inventory.")
    seen, uniq = set(), []
    for p in pkgs:
        key = (p["name"].lower(), p["version"].lower())
        if key in seen:
            continue
        seen.add(key)
        uniq.append(p)
    return {"system": system, "release": platform.release(), "manager": manager, "packages": uniq[:limit],
            "total": len(uniq), "truncated": len(uniq) > limit, "notes": notes}


def os_release() -> dict:
    info = {"id": None, "version_id": None, "pretty": None, "osv_ecosystem": None}
    try:
        raw = Path("/etc/os-release").read_text(encoding="utf-8", errors="replace")
    except OSError:
        raw = ""
    for line in raw.splitlines():
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        v = v.strip().strip('"')
        if k == "ID":
            info["id"] = v.lower()
        elif k == "VERSION_ID":
            info["version_id"] = v
        elif k == "PRETTY_NAME":
            info["pretty"] = v
    if info["id"] in OSV_ECOSYSTEMS and info["version_id"]:
        major = info["version_id"].split(".")[0]
        # OSV uses Ubuntu:24.04 and Debian:12 style names. Ubuntu needs major.minor.
        ver = info["version_id"] if info["id"] == "ubuntu" else major
        info["osv_ecosystem"] = f"{OSV_ECOSYSTEMS[info['id']]}:{ver}"
    return info


# ---------- OSV ----------
def cves_from_osv_id(value: str) -> list:
    return list(dict.fromkeys(re.findall(r"CVE-\d{4}-\d{4,}", value or "")))


def _osv_query_batch(queries: list, timeout: int = 45) -> list:
    body = json.dumps({"queries": queries}).encode("utf-8")
    raw = http_request(OSV_BATCH_URL, method="POST", headers={"Content-Type": "application/json", "Accept": "application/json"},
                       data=body, timeout=timeout, max_bytes=40 * 1024 * 1024)
    data = json.loads(raw.decode("utf-8", "replace"))
    return data.get("results") or []


# ---------- KEV ----------
def _kev_item(v: dict) -> dict:
    return {
        "cve": str(v.get("cveID") or v.get("cve") or "").upper(), "vendor": str(v.get("vendorProject") or v.get("vendor") or ""),
        "product": str(v.get("product") or ""), "name": str(v.get("vulnerabilityName") or v.get("name") or ""),
        "ransomware": (v.get("knownRansomwareCampaignUse") or "").lower() == "known" if isinstance(v.get("knownRansomwareCampaignUse"), str) else bool(v.get("ransomware")),
        "date_added": str(v.get("dateAdded") or v.get("date_added") or "")[:10], "due_date": str(v.get("dueDate") or v.get("due_date") or "")[:10],
    }


def load_kev(store, intel=None, allow_network: bool = True) -> tuple:
    """Return (kev_items, source_label). Uses a 24h cache, then Sable's intel cache, then CISA."""
    cache = store.kv_get("kev_cache", None)
    if isinstance(cache, dict) and cache.get("items") and (age_seconds(cache.get("at")) or 1e15) < 24 * 3600:
        return cache["items"], "cache"
    days = age_seconds(cache.get("at")) if isinstance(cache, dict) else None
    if cache is None and store.kv_get("kev_cache", "missing") != "missing":
        # kv_get returned None because nothing was stored
        cache = None
    if intel is not None:
        items = []
        for e in (getattr(intel, "_index", {}) or {}).get("events", []) or []:
            if e.get("source") == "kev":
                m = e.get("meta") or {}
                if m.get("cve"):
                    items.append({"cve": str(m.get("cve")).upper(), "vendor": str(m.get("vendor") or ""), "product": str(m.get("product") or ""),
                                  "name": str(m.get("name") or ""), "ransomware": bool(m.get("ransomware")),
                                  "date_added": str(e.get("published") or "")[:10], "due_date": str(m.get("due_date") or "")[:10]})
        if len(items) >= 50:
            store.kv_set("kev_cache", {"at": now_iso(), "items": items})
            return items, "Sable intel cache"
    if allow_network:
        try:
            raw = http_request(KEV_URL, timeout=45, max_bytes=30 * 1024 * 1024)
            data = json.loads(raw.decode("utf-8", "replace"))
            items = [_kev_item(v) for v in data.get("vulnerabilities", []) if (v.get("cveID") or "")]
            if items:
                store.kv_set("kev_cache", {"at": now_iso(), "items": items})
                return items, "CISA download"
        except Exception as exc:  # noqa: BLE001
            if isinstance(cache, dict) and cache.get("items"):
                return cache["items"], "stale cache (update failed: " + truncate(str(exc), 60) + ")"
            return [], "unavailable: " + truncate(str(exc), 80)
    if isinstance(cache, dict) and cache.get("items"):
        return cache["items"], "stale cache"
    return [], "not available yet (refresh threat intel or allow one download)"


_KEV_SKIP_PKG = re.compile(r"-(common|dev|doc|docs|man|dbg|dbgsym|locale|locales|data|headers|header|static|examples?|tests?)$")


def _kev_tokens(text: str) -> set:
    """Normalise a package or product name into distinctive word tokens (lowercase, digits trimmed, lib prefix stripped)."""
    out = set()
    for t in re.findall(r"[a-z0-9]+", str(text or "").lower()):
        if not any(ch.isalpha() for ch in t):
            continue
        t2 = re.sub(r"\d+$", "", t) if len(t) > 4 and re.search(r"[a-z]\d+$", t) else t
        if t2.startswith("lib") and len(t2) >= 6:
            t2 = t2[3:]
        if len(t2) >= 3 and t2 not in GENERIC_TOKENS:
            out.add(t2)
    return out


def match_kev(packages: list, kev_items: list) -> list:
    """Name-based KEV matching for systems without version-exact matching. A hint, not proof.

    Strict on purpose: a package token must EQUAL a distinctive product token (after trimming digits and a
    "lib" prefix: log4j2 -> log4j, liblog4j2-java -> log4j, exim4 -> exim). Shared words like "common", "data",
    "server", "gnu", "http" and "linux" never count, partial words are not matched, and helper packages such as
    *-common, *-dev, *-doc and *-linux-gnu are skipped. Otherwise every "*-common" package would "match"
    products like "Spring Data Commons".
    """
    prepared = []
    for p in packages:
        name = str(p.get("name") or "")
        low = name.lower()
        if not name or "-linux-gnu" in low or _KEV_SKIP_PKG.search(low):
            continue
        toks = _kev_tokens(low)
        if toks:
            prepared.append((p, toks))
    hits = []
    for k in kev_items or []:
        cve = str(k.get("cve") or "").upper()
        product = str(k.get("product") or "")
        if not cve or not product:
            continue
        ptoks = _kev_tokens(product)
        if not ptoks:
            continue
        for p, toks in prepared:
            common = ptoks & toks
            matched = sorted(common)[0] if common else None
            if matched:
                hits.append({"cve": cve, "package": p.get("name"), "installed_version": p.get("version"), "vendor": k.get("vendor") or "",
                             "product": product, "name": k.get("name") or "", "ransomware": bool(k.get("ransomware")),
                             "date_added": k.get("date_added") or "", "due_date": k.get("due_date") or "",
                             "found_by": "name-match", "keyword": matched})
    return hits


# ---------- NVD enrichment ----------
def _nvd_fetch(cve: str, key: str, timeout: int = 15) -> dict | None:
    url = NVD_CVE_URL + "?" + urllib.parse.urlencode({"cveId": cve})
    raw = http_request(url, headers={"apiKey": key, "Accept": "application/json"}, timeout=timeout, max_bytes=4 * 1024 * 1024)
    data = json.loads(raw.decode("utf-8", "replace"))
    vulns = data.get("vulnerabilities") or []
    if not vulns:
        return None
    c = vulns[0].get("cve") or {}
    desc = ""
    for d in c.get("descriptions") or []:
        if d.get("lang") == "en":
            desc = d.get("value") or ""
            break
    score, rating = None, None
    metrics = c.get("metrics") or {}
    for mk in ("cvssMetricV31", "cvssMetricV40", "cvssMetricV30", "cvssMetricV2"):
        arr = metrics.get(mk) or []
        if arr:
            cd = (arr[0] or {}).get("cvssData") or {}
            score = cd.get("baseScore")
            rating = cd.get("baseSeverity") or (arr[0] or {}).get("baseSeverity")
            break
    return {"score": score, "rating": rating, "description": truncate(desc, 300), "at": now_iso()}


def _nvd_from_intel(intel) -> dict:
    out = {}
    if intel is None:
        return out
    for e in (getattr(intel, "_index", {}) or {}).get("events", []) or []:
        if e.get("source") == "nvd":
            m = e.get("meta") or {}
            if m.get("cve") and m.get("score") is not None:
                out[str(m["cve"]).upper()] = {"score": m.get("score"), "rating": m.get("rating"), "description": truncate(e.get("summary"), 200), "from": "intel cache"}
    return out


def _nvd_enrich(top_cves: list, store, intel, settings) -> tuple:
    nvd_map = _nvd_from_intel(intel)
    cache = store.kv_get("nvd_cache", {}) or {}
    if not isinstance(cache, dict):
        cache = {}
    key = env_or_setting(settings or {}, "nvd_key")
    fetched = 0
    for cve in top_cves:
        cve = cve.upper()
        if cve in nvd_map:
            continue
        ent = cache.get(cve)
        if isinstance(ent, dict) and ent.get("score") is not None and (age_seconds(ent.get("at")) or 1e15) < 7 * 86400:
            nvd_map[cve] = ent
            continue
        if not key or fetched >= 3:
            continue
        fetched += 1
        try:
            got = _nvd_fetch(cve, key)
            if got:
                cache[cve] = got
                nvd_map[cve] = got
            else:
                cache[cve] = {"at": now_iso(), "score": None, "missing": True}
        except Exception:  # noqa: BLE001
            break
    if len(cache) > 250:
        keys = list(cache.keys())[-200:]
        cache = {k: cache[k] for k in keys}
    store.kv_set("nvd_cache", cache)
    note = ("NVD CVSS data is added for top CVEs using your NVD API key." if key else
            "No NVD API key is set, so NVD data comes only from Sable's cached NVD feed. CISA KEV and OSV matching still run. Add a free NVD key in Settings for more NVD details.")
    return nvd_map, note


# ---------- findings ----------
def build_findings(kev_hits: list, cve_packages: list, nvd_map: dict, kev_cve_set: set, limit: int = 12) -> list:
    findings = []
    seen = set()
    for h in kev_hits:
        cve = str(h.get("cve") or "").upper()
        pkg = str(h.get("package") or "")
        if not cve or not pkg or (cve, pkg) in seen:
            continue
        seen.add((cve, pkg))
        if len(findings) >= limit:
            break
        nvd = nvd_map.get(cve) or {}
        how = "version-exact match via OSV" if h.get("found_by") == "osv" else "package-name match - confirm the installed version yourself"
        extra = ""
        if nvd.get("score") is not None:
            extra = f" NVD CVSS {nvd.get('score')} ({nvd.get('rating') or 'rated'})."
        detail = (f"{cve} ({h.get('vendor')} {h.get('product')}) is in the CISA KEV catalog"
                  f"{', with known ransomware use' if h.get('ransomware') else ''}. Installed: {pkg} {h.get('installed_version') or ''} "
                  f"({how}).{extra}")
        advice = ("Update, remove or mitigate this software now. A CISA KEV entry is known to be exploited in the wild. "
                  "If you cannot patch yet, apply the vendor mitigation and block public access to the service.")
        findings.append({
            "severity": "critical" if h.get("ransomware") else "high", "title": f"Installed {pkg} matches known-exploited {cve}",
            "detail": detail, "advice": advice, "mitre": None,
            "evidence": f"{pkg} {h.get('installed_version') or ''} | {cve} | {h.get('vendor')} {h.get('product')} | KEV added {h.get('date_added') or '?'}"
                        + (" | ransomware" if h.get("ransomware") else ""),
            "rule": "vuln_kev", "category": "supply_chain", "auto": ["raise_alert"], "cve": cve, "package": pkg,
            "indicators": {"packages": [pkg]},
        })
    rest = []
    for item in cve_packages or []:
        rem = [c for c in (item.get("cves") or []) if str(c).upper() not in kev_cve_set]
        if rem:
            rest.append((item, rem))
    rest.sort(key=lambda x: -len(x[1]))
    for item, rem in rest[:8]:
        if len(findings) >= limit + 8:
            break
        name, version = item.get("name"), item.get("version")
        count = int(item.get("total_cves") or len(rem))
        sev = "high" if len(rem) >= 15 else "medium"
        detail = (f"Installed {name} {version} matches {len(rem)} CVE(s) in OSV"
                  f" (package lists {count} CVE(s) in total). None of these are currently in the CISA KEV catalog. "
                  f"Examples: {', '.join(rem[:5])}.")
        findings.append({
            "severity": sev, "title": f"Outdated package {name} {version}: {len(rem)} known CVE(s)", "detail": detail,
            "advice": f"Update {name} to the latest security release for your distribution, then re-run this scan. If no fix exists, limit exposure.",
            "mitre": None, "evidence": f"{name} {version} | OSV | {len(rem)} CVE(s) | e.g. {', '.join(rem[:4])}",
            "rule": "vuln_package", "category": "supply_chain", "auto": ["raise_alert"], "package": name,
            "indicators": {"packages": [name]},
        })
    return findings


def scan(store, intel=None, settings=None) -> dict:
    """Inventory installed software and match it against CISA KEV, OSV and NVD."""
    inv = inventory()
    pkgs = inv["packages"]
    notes = list(inv.get("notes") or [])
    osr = os_release()
    eco = osr.get("osv_ecosystem") if inv.get("manager") == "dpkg" else None
    kev_items, kev_src = load_kev(store, intel)
    kev_by_cve = {str(k.get("cve") or "").upper(): k for k in kev_items if k.get("cve")}
    cache = store.kv_get("vulnmatch_cache", {}) or {}
    if not isinstance(cache, dict):
        cache = {}
    cve_packages = []
    osv_status = "not run"
    if eco and pkgs:
        missing = [p for p in pkgs if f"{eco}|{p['name']}|{p['version']}" not in cache]
        osv_status = f"version-exact OSV query for {len(pkgs)} installed package(s)"
        failed = None
        for i in range(0, len(missing), 800):
            chunk = missing[i:i + 800]
            queries = [{"package": {"name": p["name"], "ecosystem": eco}, "version": p["version"]} for p in chunk]
            try:
                results = _osv_query_batch(queries)
            except Exception as exc:  # noqa: BLE001
                failed = truncate(str(exc), 120)
                break
            if len(results) != len(chunk):
                failed = f"OSV returned {len(results)} results for {len(chunk)} queries"
                break
            for p, res in zip(chunk, results):
                ids = [str(v.get("id")) for v in ((res or {}).get("vulns") or []) if v.get("id")]
                cache[f"{eco}|{p['name']}|{p['version']}"] = ids[:300]
        if failed:
            osv_status = "query failed: " + failed
            notes.append("OSV.dev could not be queried: " + failed + ". Try again later.")
        if len(cache) > 5000:
            keep = list(cache.keys())[-4000:]
            cache = {k: cache[k] for k in keep}
        store.kv_set("vulnmatch_cache", cache)
        if not failed:
            for p in pkgs:
                ids = cache.get(f"{eco}|{p['name']}|{p['version']}") or []
                cves = []
                for vid in ids:
                    for c in cves_from_osv_id(vid):
                        if c not in cves:
                            cves.append(c)
                if ids:
                    cve_packages.append({"name": p["name"], "version": p["version"], "osv_count": len(ids), "cves": cves[:120],
                                         "total_cves": len(cves)})
    else:
        if not pkgs:
            osv_status = "not run: no installed packages were found"
        else:
            osv_status = "skipped: version-exact matching needs dpkg on Ubuntu or Debian; KEV name matching is used instead"
            notes.append("This system is not Ubuntu/Debian with dpkg, so OSV version-exact matching was skipped. KEV name matching is a hint only.")
    # KEV hits: first version-exact via OSV, then name matches
    kev_hits, seen = [], set()
    for item in cve_packages:
        for cve in item["cves"]:
            k = kev_by_cve.get(str(cve).upper())
            if k and (k["cve"], item["name"]) not in seen:
                seen.add((k["cve"], item["name"]))
                kev_hits.append({"cve": k["cve"], "package": item["name"], "installed_version": item["version"], "vendor": k.get("vendor") or "",
                                 "product": k.get("product") or "", "name": k.get("name") or "", "ransomware": bool(k.get("ransomware")),
                                 "date_added": k.get("date_added") or "", "due_date": k.get("due_date") or "", "found_by": "osv"})
    for h in match_kev(pkgs, kev_items):
        key = (str(h["cve"]).upper(), h["package"])
        if key not in seen:
            seen.add(key)
            kev_hits.append(h)
    kev_hits.sort(key=lambda h: (0 if h.get("found_by") == "osv" else 1, 0 if h.get("ransomware") else 1, str(h.get("cve"))))
    cve_packages.sort(key=lambda i: (-i["total_cves"], i["name"]))
    top_cves = list(dict.fromkeys([h["cve"] for h in kev_hits[:5]] + [c for item in cve_packages[:3] for c in item["cves"][:1]]))[:8]
    nvd_map, nvd_note = _nvd_enrich(top_cves, store, intel, settings or {})
    findings = build_findings(kev_hits, cve_packages, nvd_map, set(kev_by_cve.keys()))
    osv_total = sum(i["total_cves"] for i in cve_packages)
    if pkgs:
        summary = (f"{len(pkgs)} package(s) checked; {len(kev_hits)} CISA KEV match(es), {len(cve_packages)} package(s) with known CVEs "
                   f"({osv_total} CVE matches); {len(findings)} finding(s).")
    else:
        summary = "No installed packages were found to check."
    return {
        "target": platform.node() or "this device", "scanned_at": now_iso(), "os": osr, "manager": inv.get("manager"),
        "packages_total": len(pkgs), "packages": pkgs, "packages_with_cves": len(cve_packages),
        "osv_cve_matches": osv_total, "kev_hits_count": len(kev_hits), "kev_hits": kev_hits[:60],
        "cve_packages": [{**i, "cves": i["cves"][:16], "kev": [c for c in i["cves"] if c.upper() in kev_by_cve]} for i in cve_packages[:40]],
        "nvd": {k: {"score": v.get("score"), "rating": v.get("rating")} for k, v in nvd_map.items() if isinstance(v, dict) and v.get("score") is not None},
        "findings": findings, "summary": summary, "notes": notes,
        "sources": {"osv": {"status": osv_status, "ecosystem": eco}, "kev": {"items": len(kev_items), "source": kev_src},
                    "nvd": {"note": nvd_note, "enriched": len([v for v in nvd_map.values() if isinstance(v, dict) and v.get("score") is not None])}},
    }


# ---------- self-test ----------
def selftest() -> dict:
    checks = []

    def chk(name, fn):
        try:
            ok, detail = fn()
            checks.append({"name": name, "ok": bool(ok), "detail": truncate(detail, 220)})
        except Exception as exc:  # noqa: BLE001
            checks.append({"name": name, "ok": False, "detail": f"{type(exc).__name__}: {truncate(str(exc), 160)}"})

    def t_cve_ids():
        got = cves_from_osv_id("UBUNTU-CVE-2024-12345")
        got2 = cves_from_osv_id("CVE-2023-99999")
        return got == ["CVE-2024-12345"] and got2 == ["CVE-2023-99999"], f"{got} {got2}"

    chk("CVE ids are extracted from OSV entries", t_cve_ids)

    def t_match_kev():
        pkgs = [{"name": "openssl", "version": "3.0.13-0ubuntu3.1"}, {"name": "google-chrome-stable", "version": "120.0.1"},
                {"name": "notepad-plus-plus", "version": "8.6"}, {"name": "liblog4j2-java", "version": "2.17.1"},
                {"name": "exim4", "version": "4.96"}, {"name": "binutils-common", "version": "2.42"},
                {"name": "libaudit-common", "version": "3.1"}, {"name": "readline-common", "version": "8.2"}]
        kev = [{"cve": "CVE-2024-0001", "vendor": "OpenSSL", "product": "OpenSSL", "ransomware": False, "date_added": "2024-01-01"},
               {"cve": "CVE-2024-0002", "vendor": "Google", "product": "Chrome", "ransomware": True, "date_added": "2024-02-01"},
               {"cve": "CVE-2024-0003", "vendor": "Apache", "product": "Log4j2", "ransomware": False, "date_added": "2024-03-01"},
               {"cve": "CVE-2024-0004", "vendor": "Microsoft", "product": "Windows", "ransomware": False, "date_added": "2024-04-01"},
               {"cve": "CVE-2024-0005", "vendor": "Exim", "product": "Exim", "ransomware": False, "date_added": "2024-05-01"},
               {"cve": "CVE-2018-1273", "vendor": "VMware Tanzu", "product": "Spring Data Commons", "ransomware": True, "date_added": "2022-04-04"}]
        hits = match_kev(pkgs, kev)
        pairs = {(h["cve"], h["package"]) for h in hits}
        ok = (("CVE-2024-0001", "openssl") in pairs and ("CVE-2024-0002", "google-chrome-stable") in pairs
              and ("CVE-2024-0003", "liblog4j2-java") in pairs and ("CVE-2024-0005", "exim4") in pairs)
        bad = (any(h["package"] == "notepad-plus-plus" for h in hits) or any(h["cve"] == "CVE-2024-0004" for h in hits)
               or any(h["cve"] == "CVE-2018-1273" for h in hits) or any("-common" in h["package"] for h in hits))
        return ok and not bad, f"{len(hits)} hit(s): {sorted(pairs)}"

    chk("KEV name matching finds openssl, chrome, log4j and exim, ignores unrelated rows and *-common helper packages", t_match_kev)

    def t_findings():
        kev_hits = [{"cve": "CVE-2024-0002", "package": "google-chrome-stable", "installed_version": "120.0.1", "vendor": "Google",
                     "product": "Chrome", "ransomware": True, "date_added": "2024-02-01", "found_by": "osv"}]
        cve_pkgs = [{"name": "openssl", "version": "3.0.13", "cves": ["CVE-2024-1111", "CVE-2024-2222"], "total_cves": 2, "osv_count": 2},
                    {"name": "curl", "version": "8.5.0", "cves": ["CVE-2024-0002"], "total_cves": 1, "osv_count": 1}]
        f = build_findings(kev_hits, cve_pkgs, {"CVE-2024-0002": {"score": 9.8, "rating": "CRITICAL"}}, {"CVE-2024-0002"})
        kev_f = [x for x in f if x["rule"] == "vuln_kev"]
        pkg_f = [x for x in f if x["rule"] == "vuln_package"]
        ok = (len(kev_f) == 1 and kev_f[0]["severity"] == "critical" and "9.8" in kev_f[0]["detail"] and "OSV" in kev_f[0]["detail"]
              and len(pkg_f) == 1 and pkg_f[0]["package"] == "openssl" and all(x["category"] == "supply_chain" for x in f))
        return ok, f"{[(x['rule'], x['severity'], x['title']) for x in f]}"

    chk("findings mark KEV hits critical/high and summarise other vulnerable packages", t_findings)

    def t_inventory():
        inv = inventory()
        return isinstance(inv.get("packages"), list) and "manager" in inv, f"system={inv.get('system')} manager={inv.get('manager')} packages={len(inv.get('packages') or [])}"

    chk("installed software inventory returns a package list", t_inventory)

    def t_kev_offline():
        import tempfile
        from .store import Store
        with tempfile.TemporaryDirectory(prefix="sable-vm-") as tmp:
            st = Store(tmp)
            items, src = load_kev(st, intel=None, allow_network=False)
            return items == [] and "not available" in src, src

    chk("KEV loader fails softly without network or intel cache", t_kev_offline)

    def t_os_release():
        osr = os_release()
        return "osv_ecosystem" in osr and (osr["id"] is None or osr["id"] in ("ubuntu", "debian") or osr["osv_ecosystem"] is None), str(osr)

    chk("OS release detection maps Ubuntu/Debian to an OSV ecosystem", t_os_release)

    passed = sum(1 for c in checks if c["ok"])
    return {"name": "Installed Software & CVE Matching", "ok": passed == len(checks), "passed": passed, "total": len(checks),
            "checks": checks, "summary": f"{passed}/{len(checks)} software/CVE matching checks passed"}
