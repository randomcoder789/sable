"""Sable advanced detection engine - rules-based threat detection over logs and JSON events.

Rules live in sable/rules/detection_rules.json. Attack and benign samples live in
sable/rules/detection_samples.json and are used by selftest().

Supported rule kinds:
  pattern   - one or more regex patterns (optionally a count threshold, time window,
              group-by fields, distinct-field threshold, or a numeric value threshold)
  travel    - impossible travel between countries for one user (uses countries.json)
  sequence  - N failures for the same user followed by a success (credential attacks)

The engine is passive: it only reads the text you give it and never touches a network.
"""
from __future__ import annotations

import ipaddress
import json
import math
import re
from collections import defaultdict
from datetime import datetime
from pathlib import Path

from .util import SEV_ORDER, SEV_RANK, now_iso, parse_iso, sha1_short, truncate

RULES_DIR = Path(__file__).resolve().parent / "rules"
RULES_FILE = RULES_DIR / "detection_rules.json"
SAMPLES_FILE = RULES_DIR / "detection_samples.json"
COUNTRIES_FILE = RULES_DIR / "countries.json"

MAX_RECORDS = 20000

FIELD_ALIASES = {
    "ip": "src_ip", "client_ip": "src_ip", "remote_ip": "src_ip", "source_ip": "src_ip", "sourceip": "src_ip",
    "srcip": "src_ip", "clientip": "src_ip", "remoteip": "src_ip",
    "account": "user", "username": "user", "user_name": "user", "login": "user", "principal": "user",
    "target_user": "user", "account_name": "user",
    "time": "ts", "timestamp": "ts", "@timestamp": "ts", "event_time": "ts", "datetime": "ts",
    "sent_bytes": "bytes_out", "egress_bytes": "bytes_out", "bytes_sent": "bytes_out", "outbound_bytes": "bytes_out",
    "row_count": "rows", "rows_returned": "rows", "records": "rows", "records_returned": "rows",
    "file": "path", "filename": "path", "file_path": "path", "filepath": "path",
    "country_code": "country", "countrycode": "country", "geo_country": "country", "geoip_country": "country",
    "hostname": "host", "computer": "host", "computer_name": "host",
}

_KV_RE = re.compile(r"""([A-Za-z_@][\w.@-]*)=("([^"]*)"|'([^']*)'|([^\s,;]+))""")
_IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_PATH_RE = re.compile(r"""(?:[A-Za-z]:\\[^\s"']+|/(?:[\w.@-]+/)*[\w.@-]+)""")

_RULES_CACHE = None
_SAMPLES_CACHE = None
_COUNTRIES_CACHE = None


# ---------- loading ----------
def load_rules(force: bool = False) -> dict:
    global _RULES_CACHE
    if _RULES_CACHE is None or force:
        with open(RULES_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
        for rule in data.get("rules", []):
            rule["_res"] = [re.compile(p, re.I) for p in rule.get("patterns", [])]
            rule["_fail_res"] = [re.compile(p, re.I) for p in rule.get("fail_patterns", [])]
            rule["_ok_res"] = [re.compile(p, re.I) for p in rule.get("success_patterns", [])]
        _RULES_CACHE = data
    return _RULES_CACHE


def load_samples(force: bool = False) -> list:
    global _SAMPLES_CACHE
    if _SAMPLES_CACHE is None or force:
        with open(SAMPLES_FILE, "r", encoding="utf-8") as f:
            _SAMPLES_CACHE = json.load(f).get("samples", [])
    return _SAMPLES_CACHE


def _countries() -> dict:
    global _COUNTRIES_CACHE
    if _COUNTRIES_CACHE is None:
        try:
            with open(COUNTRIES_FILE, "r", encoding="utf-8") as f:
                _COUNTRIES_CACHE = json.load(f)
        except Exception:
            _COUNTRIES_CACHE = {}
    return _COUNTRIES_CACHE


def rules_public() -> list:
    """Rules without compiled regexes, for the UI."""
    out = []
    for r in load_rules().get("rules", []):
        out.append({k: v for k, v in r.items() if not k.startswith("_")})
    return out


def categories() -> dict:
    return load_rules().get("categories", {})


def get_sample(sample_id: str):
    for s in load_samples():
        if s.get("id") == sample_id:
            return s
    return None


# ---------- parsing ----------
def _to_num(v):
    if isinstance(v, bool) or v is None:
        return None
    if isinstance(v, (int, float)):
        return float(v)
    s = str(v).strip().replace(",", "").replace("_", "")
    m = re.match(r"^(-?\d+(?:\.\d+)?)\s*([kmgt]?b?)?$", s, re.I)
    if not m:
        return None
    try:
        n = float(m.group(1))
    except ValueError:
        return None
    unit = (m.group(2) or "").lower()
    mult = {"": 1.0, "b": 1.0, "k": 1e3, "kb": 1e3, "m": 1e6, "mb": 1e6, "g": 1e9, "gb": 1e9, "t": 1e12, "tb": 1e12}.get(unit)
    return n * mult if mult else None


def _norm_key(k: str) -> str:
    k = str(k or "").strip().lower()
    for ch in ("-", " "):
        k = k.replace(ch, "_")
    return FIELD_ALIASES.get(k, k)


def _flatten(d: dict, out: dict, depth: int = 0):
    for k, v in (d or {}).items():
        nk = _norm_key(k)
        if isinstance(v, dict) and depth < 2:
            if nk not in out:
                out[nk] = v
            _flatten(v, out, depth + 1)
        elif isinstance(v, dict):
            nk2 = nk + "_id" if "id" in v else nk
            out[nk] = v.get("id") if v.get("id") is not None else v
            _flatten(v, out, depth + 1)
            if isinstance(v.get("name"), str) and nk + "_name" not in out:
                out[nk + "_name"] = v["name"]
        elif nk not in out or out.get(nk) in (None, ""):
            out[nk] = v
        # keep original key for lookups that do not use an alias
        if k != nk and k not in out:
            out[k] = v


def _kv_fields(line: str) -> dict:
    fields = {}
    for m in _KV_RE.finditer(line):
        key = _norm_key(m.group(1))
        raw_val = m.group(3) if m.group(3) is not None else (m.group(4) if m.group(4) is not None else m.group(5))
        if raw_val is None:
            continue
        num = _to_num(raw_val)
        if num is not None and re.fullmatch(r"-?\d+(?:\.\d+)?", str(raw_val).strip()):
            fields[key] = int(num) if num.is_integer() and abs(num) < 1e15 else num
        else:
            fields[key] = raw_val
    return fields


def _text_record(line: str, idx: int) -> dict:
    fields = _kv_fields(line)
    text = line
    if fields:
        text = line + " " + " ".join(f"{k}={v}" for k, v in fields.items())
    return {"i": idx, "raw": line, "text": text, "f": fields, "ts": parse_iso(fields.get("ts")), "json": False}


def _json_record(obj: dict, idx: int) -> dict:
    fields = {}
    _flatten(obj, fields)
    raw = json.dumps(obj, ensure_ascii=False, default=str)
    pairs = " ".join(f"{k}={v}" for k, v in fields.items() if isinstance(v, (str, int, float, bool)))
    return {"i": idx, "raw": raw, "text": raw + " " + pairs, "f": fields, "ts": parse_iso(fields.get("ts")), "json": True}


def parse_records(text: str):
    """Parse JSON array/object, NDJSON or plain log lines into records. Returns (records, fmt)."""
    text = text or ""
    stripped = text.strip()
    parsed = None
    fmt = "text"
    if stripped[:1] in "[{":
        try:
            parsed = json.loads(stripped)
        except Exception:
            parsed = None
    if isinstance(parsed, dict) and isinstance(parsed.get("events"), list):
        parsed = parsed["events"]
    if isinstance(parsed, list) and parsed and all(isinstance(x, dict) for x in parsed):
        return [_json_record(x, i) for i, x in enumerate(parsed[:MAX_RECORDS])], "json"
    records = []
    seen_json = seen_text = False
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        obj = None
        if s.startswith("{") and s.endswith("}"):
            try:
                obj = json.loads(s)
            except Exception:
                obj = None
        if isinstance(obj, dict):
            records.append(_json_record(obj, len(records)))
            seen_json = True
        else:
            records.append(_text_record(s, len(records)))
            seen_text = True
        if len(records) >= MAX_RECORDS:
            break
    if seen_json and seen_text:
        fmt = "mixed"
    elif seen_json:
        fmt = "ndjson"
    return records, fmt


# ---------- helpers ----------
def _haversine(lat1, lon1, lat2, lon2) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = math.radians(lat2 - lat1)
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(min(1.0, math.sqrt(a)))


def _group_key(rule: dict, rec: dict) -> str:
    parts = []
    for k in rule.get("group_by") or []:
        v = rec["f"].get(k)
        if v in (None, ""):
            v = rec["f"].get(FIELD_ALIASES.get(k, k))
        parts.append(str(v).strip().lower() if v not in (None, "") else "-")
    return "|".join(parts) if parts else "_"


def _is_useful_key(key: str) -> bool:
    return bool(key) and key not in ("_", "-") and key.strip("-|") != ""


def _valid_ip(s: str):
    s = str(s or "").strip()
    if not s:
        return None
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return None
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        return None
    return str(ip)


def _indicators(recs) -> dict:
    ips, users, paths, hosts, pids = [], [], [], [], []
    for rec in recs:
        f = rec.get("f") or {}
        for k in ("src_ip", "dst_ip", "ip", "remote_ip"):
            ip = _valid_ip(f.get(k)) if isinstance(f.get(k), (str, int, float)) else None
            if ip and ip not in ips:
                ips.append(ip)
        if not any(_valid_ip(f.get(k)) for k in ("src_ip", "dst_ip")):
            for m in _IPV4_RE.finditer(rec.get("raw") or ""):
                ip = _valid_ip(m.group(0))
                if ip and ip not in ips and len(ips) < 8:
                    ips.append(ip)
        for k in ("user", "account", "username"):
            v = f.get(k)
            if isinstance(v, str) and v.strip() and v.strip() not in users and len(v) < 80:
                users.append(v.strip())
        for k in ("path", "file", "filename"):
            v = f.get(k)
            if isinstance(v, str) and v.strip() and v not in paths and len(paths) < 6:
                paths.append(v.strip()[:300])
        if not paths:
            m = _PATH_RE.search(rec.get("raw") or "")
            if m and len(paths) < 6:
                paths.append(m.group(0)[:300])
        hv = f.get("host")
        if isinstance(hv, str) and hv.strip() and hv not in hosts:
            hosts.append(hv.strip()[:80])
        pv = f.get("pid") or f.get("process_id")
        if pv is not None:
            try:
                p = int(float(pv))
                if p > 0 and p not in pids:
                    pids.append(p)
            except (TypeError, ValueError):
                pass
    return {"ips": ips[:8], "users": users[:6], "paths": paths[:6], "hosts": hosts[:6], "pids": pids[:6]}


def _fmt_detail(base: str, extra: str) -> str:
    base = (base or "").strip()
    if not base:
        return extra
    if not base.endswith((".", "!", "?")):
        base += "."
    return (base + " " + extra).strip()


# ---------- rule kinds ----------
def _pattern_hits(rule: dict, records: list):
    hits = []  # (rec, matched_text)
    value_field = rule.get("value_field")
    value_min = rule.get("value_min")
    for rec in records:
        matched = None
        for rx in rule["_res"]:
            m = rx.search(rec["text"])
            if m:
                matched = m.group(0)
                break
        if matched is None:
            continue
        if value_field and value_min is not None:
            v = _to_num(rec["f"].get(value_field))
            if v is None or v < float(value_min):
                continue
        hits.append((rec, matched))
    return hits


def _window_select(items, need: int, window_minutes):
    """Return the subset of items inside a sliding window if any reaches `need`, else None."""
    timed = [(r["ts"], i) for i, (r, _m) in enumerate(items) if r.get("ts")]
    if len(timed) < need:
        return None
    timed.sort(key=lambda t: t[0])
    win = float(window_minutes) * 60.0
    left = 0
    for right in range(len(timed)):
        while (timed[right][0] - timed[left][0]).total_seconds() > win:
            left += 1
        if right - left + 1 >= need:
            idxs = {i for _t, i in timed[left: right + 1]}
            return [items[i] for i in sorted(idxs)]
    return None


def _fire_pattern(rule: dict, hits: list, cats: dict) -> list:
    groups = defaultdict(list)
    for rec, matched in hits:
        groups[_group_key(rule, rec)].append((rec, matched))
    fired = []
    need = int(rule.get("count") or 0)
    window = rule.get("window_minutes")
    distinct_field = rule.get("distinct_field")
    distinct_count = int(rule.get("distinct_count") or 0)
    for key, items in groups.items():
        chosen = items
        if need:
            picked = None
            if window and len(items) > need:
                picked = _window_select(items, need, window)
                if picked is None:
                    continue
                chosen = picked
            elif len(items) < need:
                continue
            elif window:
                picked = _window_select(items, need, window)
                if picked is not None:
                    chosen = picked
        distinct_vals = set()
        if distinct_field:
            for rec, _m in chosen:
                v = rec["f"].get(distinct_field)
                if v not in (None, ""):
                    distinct_vals.add(str(v).strip().lower())
            if distinct_count and len(distinct_vals) < distinct_count:
                continue
        recs = [r for r, _m in chosen]
        ind = _indicators(recs)
        pieces = []
        if need:
            pieces.append(f"{len(chosen)} matching event(s)" + (f"; {len(distinct_vals)} distinct {distinct_field}" if distinct_field and distinct_vals else ""))
        if rule.get("value_field") and rule.get("value_min") is not None:
            vals = [_to_num(r["f"].get(rule["value_field"])) for r in recs]
            vals = [v for v in vals if v is not None]
            if vals:
                pieces.append(f"{rule['value_field']}={max(vals):,.0f}")
        evidence = [truncate(r["raw"], 220) for r in recs[:3]]
        if rule.get("auto") and isinstance(rule["auto"], list):
            pass
        detail_extra = "; ".join(pieces)
        if max(len(r["raw"]) for r in recs) <= 0:
            detail_extra = detail_extra
        fired.append({
            "key": key if _is_useful_key(key) else "",
            "detail": _fmt_detail(rule.get("detail", ""), (detail_extra + ".") if detail_extra and not detail_extra.endswith(".") else detail_extra),
            "evidence": evidence,
            "hits": len(items),
            "indicators": ind,
        })
    return fired


def _country_point(rec: dict):
    f = rec["f"]
    cc = f.get("country")
    lat, lon = _to_num(f.get("lat")), _to_num(f.get("lon"))
    if lat is None or lon is None:
        if not cc:
            return None
        c = _countries().get(str(cc).strip().upper())
        if not c or c.get("lat") is None or c.get("lon") is None:
            return None
        lat, lon = float(c["lat"]), float(c["lon"])
    if not cc:
        return None
    return str(cc).strip().upper(), lat, lon


def _fire_travel(rule: dict, records: list) -> list:
    max_h = float(rule.get("max_hours", 6))
    min_km = float(rule.get("min_km", 3000))
    by_user = defaultdict(list)
    for rec in records:
        if not rec.get("ts"):
            continue
        user = rec["f"].get(rule.get("user_field", "user"))
        if not user:
            continue
        pt = _country_point(rec)
        if not pt:
            continue
        cc, lat, lon = pt
        by_user[str(user)].append((rec["ts"], cc, lat, lon, rec))
    fired = []
    for user, pts in by_user.items():
        pts.sort(key=lambda p: p[0])
        found = None
        for i in range(len(pts)):
            for j in range(i + 1, len(pts)):
                dt_h = (pts[j][0] - pts[i][0]).total_seconds() / 3600.0
                if dt_h > max_h:
                    break
                if pts[i][1] == pts[j][1]:
                    continue
                km = _haversine(pts[i][2], pts[i][3], pts[j][2], pts[j][3])
                if km >= min_km:
                    found = (pts[i], pts[j], dt_h, km)
                    break
            if found:
                break
        if not found:
            continue
        a, b, dt_h, km = found
        recs = [a[4], b[4]]
        desc = f"User {user}: login from {a[1]} then {b[1]} within {dt_h:.1f} h ({km:,.0f} km apart - faster than air travel)."
        fired.append({
            "key": user,
            "detail": _fmt_detail(rule.get("detail", ""), desc),
            "evidence": [truncate(a[4]["raw"], 220), truncate(b[4]["raw"], 220)],
            "hits": 2,
            "indicators": _indicators(recs),
        })
    return fired


def _fire_sequence(rule: dict, records: list) -> list:
    need = int(rule.get("count") or 5)
    window = float(rule.get("window_minutes") or 15) * 60.0
    distinct_field = rule.get("distinct_field")
    distinct_count = int(rule.get("distinct_count") or 0)
    fails = defaultdict(list)  # key -> [(ts, rec)]
    successes = defaultdict(list)
    fired = []
    for rec in records:
        matched_fail = any(rx.search(rec["text"]) for rx in rule["_fail_res"])
        if matched_fail:
            key = _group_key(rule, rec)
            if _is_useful_key(key):
                fails[key].append(rec)
            continue
        matched_ok = False
        for rx in rule["_ok_res"]:
            if rx.search(rec["text"]):
                matched_ok = True
                break
        if matched_ok:
            key = _group_key(rule, rec)
            if _is_useful_key(key):
                successes[key].append(rec)
    for key, ok_recs in successes.items():
        fl = fails.get(key) or []
        if not fl:
            continue
        for ok_rec in ok_recs:
            if ok_rec.get("ts"):
                cand = [r for r in fl if r.get("ts") and 0 <= (ok_rec["ts"] - r["ts"]).total_seconds() <= window]
            else:
                cand = fl
            if len(cand) < need:
                continue
            vals = set()
            if distinct_field:
                for r in cand:
                    v = r["f"].get(distinct_field)
                    if v not in (None, ""):
                        vals.add(str(v).strip().lower())
                if distinct_count and len(vals) < distinct_count:
                    continue
            recs = cand[-4:] + [ok_rec]
            ind = _indicators(recs)
            failures = len(cand)
            extra = f"User {key.split('|')[0]}: {failures} failed login(s) followed by a successful login"
            if vals:
                extra += f" from {', '.join(sorted(vals)[:3])}"
            extra += "."
            fired.append({
                "key": key, "detail": _fmt_detail(rule.get("detail", ""), extra),
                "evidence": [truncate(r["raw"], 220) for r in cand[-2:]] + [truncate(ok_rec["raw"], 220)],
                "hits": failures + 1, "indicators": ind,
            })
            break
    return fired


def _build_finding(rule: dict, cats: dict, fired_item: dict, kind_note: str = "") -> dict:
    cat = rule.get("category", "other")
    cmeta = cats.get(cat, {})
    hay = (fired_item.get("key") or "").lower()
    auto = rule.get("auto") or cmeta.get("auto") or ["raise_alert"]
    return {
        "rule": rule["id"], "title": rule["title"], "severity": rule.get("severity", "medium"),
        "category": cat, "category_label": cmeta.get("label", cat),
        "detail": fired_item["detail"] or rule.get("detail", ""),
        "advice": rule.get("advice") or cmeta.get("advice", ""),
        "mitre": rule.get("mitre"), "evidence": " | ".join(fired_item.get("evidence") or [])[:900],
        "auto": list(auto), "hits": int(fired_item.get("hits") or 1),
        "group": fired_item.get("key") or "", "indicators": fired_item.get("indicators") or {},
        "rule_description": rule.get("description", ""), "kind": rule.get("kind", "pattern"),
    }


def _dedupe(findings: list) -> list:
    out, seen = [], set()
    for f in findings:
        key = (f["rule"], sha1_short(f.get("evidence", ""), f.get("group", "")))
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def analyze(text: str, filename: str = "") -> dict:
    """Run every detection rule over the input. Returns findings sorted by severity."""
    data = load_rules()
    cats = data.get("categories", {})
    records, fmt = parse_records(text)
    findings = []
    if records:
        for rule in data.get("rules", []):
            kind = rule.get("kind", "pattern")
            try:
                if kind == "travel":
                    fired = _fire_travel(rule, records)
                elif kind == "sequence":
                    fired = _fire_sequence(rule, records)
                else:
                    hits = _pattern_hits(rule, records)
                    fired = _fire_pattern(rule, hits, cats) if hits else []
            except Exception:  # noqa: BLE001 - one bad rule must not break the scan
                continue
            for item in fired:
                findings.append(_build_finding(rule, cats, item))
    findings = _dedupe(findings)
    findings.sort(key=lambda f: (-SEV_RANK.get(f.get("severity"), 0), -int(f.get("hits") or 0), f.get("title", "")))
    cat_hits = {}
    for f in findings:
        c = cat_hits.setdefault(f["category"], {"id": f["category"], "label": f["category_label"], "count": 0, "max_severity": "info"})
        c["count"] += 1
        if SEV_RANK.get(f["severity"], 0) > SEV_RANK.get(c["max_severity"], 0):
            c["max_severity"] = f["severity"]
    categories_hit = sorted(cat_hits.values(), key=lambda c: (-SEV_RANK.get(c["max_severity"], 0), -c["count"]))
    matched = sorted({f["rule"] for f in findings})
    if findings:
        top = [f["title"] for f in findings[:3]]
        summary = f"{len(findings)} finding(s) across {len(categories_hit)} category(ies): " + "; ".join(top)
    else:
        summary = "No detection rules matched."
    notes = ["Detection rules are heuristics on the text you provide. Check each finding against the full log before you act."]
    if len(records) >= MAX_RECORDS:
        notes.append(f"Only the first {MAX_RECORDS:,} records were analysed.")
    if not records:
        notes.append("No log lines or events were found in the input.")
    return {
        "source": filename or "pasted text", "checked_at": now_iso(), "format": fmt,
        "records": len(records), "rules_total": len(data.get("rules", [])),
        "findings": findings, "matched_rules": matched,
        "categories_hit": categories_hit, "summary": summary, "notes": notes,
    }


def analyze_sample(sample_id: str) -> dict:
    s = get_sample(sample_id)
    if not s:
        return {"error": "Sample not found: " + str(sample_id)}
    res = analyze(s["content"], filename=s.get("name") or sample_id)
    res["sample"] = {"id": s["id"], "name": s.get("name"), "description": s.get("description"), "attack": bool(s.get("attack")),
                     "expected_rules": s.get("expected_rules") or []}
    got = {f["rule"] for f in res["findings"]}
    exp = set(s.get("expected_rules") or [])
    res["sample"]["passed"] = exp.issubset(got) if s.get("attack") else len(got) == 0
    return res


def selftest() -> dict:
    samples = load_samples()
    results = []
    passed = 0
    for s in samples:
        res = analyze(s["content"], filename=s.get("name") or s["id"])
        got = {f["rule"] for f in res["findings"]}
        exp = set(s.get("expected_rules") or [])
        if s.get("attack"):
            ok = bool(exp) and exp.issubset(got) and res["findings"]
        else:
            ok = len(got) == 0
        results.append({"id": s["id"], "name": s.get("name") or s["id"], "attack": bool(s.get("attack")), "ok": ok,
                        "expected": sorted(exp), "got": sorted(got), "summary": res["summary"],
                        "unexpected": sorted(got - exp) if s.get("attack") else sorted(got)})
        if ok:
            passed += 1
    attacks = [r for r in results if r["attack"]]
    benign = [r for r in results if not r["attack"]]
    a_ok = sum(1 for r in attacks if r["ok"])
    b_ok = sum(1 for r in benign if r["ok"])
    return {
        "name": "Advanced Detection", "ok": passed == len(results) and len(results) > 0, "passed": passed, "total": len(results),
        "rules": len(load_rules().get("rules", [])), "attacks_ok": a_ok, "attacks": len(attacks),
        "benign_ok": b_ok, "benign": len(benign),
        "summary": f"{a_ok}/{len(attacks)} attack samples caught, {b_ok}/{len(benign)} benign samples clean ({passed}/{len(results)} total)",
        "results": results,
    }
