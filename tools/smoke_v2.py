#!/usr/bin/env python3
"""API smoke test for Sable 2.3: starts its own server on 127.0.0.1:3111 with a temp data dir, a local deep-hunt lab and a mock OpenRouter, then exits.

Usage: python3 tools/smoke_v2.py
"""
import io, json, os, shutil, subprocess, sys, threading, time, urllib.request, urllib.error, zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
from sable import deep_hunt, keystore, swarm, vulnmatch  # noqa: E402

OR_KEY = "sk-or-v1-smoketestkey"
PORT = 3111
DATA = "/tmp/sable_v2_data"
BASE = f"http://127.0.0.1:{PORT}"
LOGFILE = "/tmp/sable_v2_smoke_server.log"
results = []


def check(name, cond, detail=""):
    results.append((name, bool(cond), detail))
    print(("PASS " if cond else "FAIL ") + name + ((" :: " + str(detail)) if detail and not cond else ""))


def req(method, path, body=None, raw=False, timeout=90):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(BASE + path, data=data, method=method, headers={"Content-Type": "application/json"} if data else {})
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            b = resp.read()
            if raw:
                return resp.status, dict(resp.headers), b
            j = json.loads(b.decode() or "{}")
            return j["data"] if isinstance(j, dict) and "data" in j and "ok" in j else j
    except urllib.error.HTTPError as e:
        b = e.read()
        if raw:
            return e.code, dict(e.headers), b
        try:
            j = json.loads(b.decode())
            if isinstance(j, dict) and "data" in j and "ok" in j:
                j = j["data"]
                if isinstance(j, dict):
                    j.setdefault("_status", e.code)
            elif isinstance(j, dict):
                j.setdefault("_status", e.code)
            return j
        except Exception:
            return {"_status": e.code, "_body": b[:300].decode("utf-8", "replace")}


def main():
    shutil.rmtree(DATA, ignore_errors=True)
    for k in keystore.KEYS:
        keystore.delete_secret(DATA, k)
    mock_h, mock_state = swarm.mock_openrouter_handler()
    mock_state["key"] = OR_KEY
    mock = ThreadingHTTPServer(("127.0.0.1", 0), mock_h)
    mock.daemon_threads = True
    threading.Thread(target=mock.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
    mock_base = "http://127.0.0.1:%d" % mock.server_address[1]
    env = dict(os.environ, SABLE_NO_FIREWALL="1", SABLE_OPENROUTER_BASE=mock_base + "/v1")
    for k in ("SABLE_OPENROUTER_KEY", "OPENROUTER_API_KEY", "SABLE_OPENROUTER_MODEL"):
        env.pop(k, None)
    log = open(LOGFILE, "w")
    proc = subprocess.Popen([sys.executable, "app.py", "--host", "127.0.0.1", "--port", str(PORT), "--data-dir", DATA, "--no-browser"],
                            cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT)
    try:
        ready = False
        for _ in range(80):
            try:
                st = req("GET", "/api/status", timeout=3)
                if isinstance(st, dict) and st.get("version"):
                    ready = True
                    break
            except Exception:
                pass
            time.sleep(0.5)
        if not ready:
            print("SERVER DID NOT START")
            print(open(LOGFILE).read()[-2000:])
            return 1

        st = req("GET", "/api/status")
        check("status version 2.3.0", st.get("version") == "2.3.0", st.get("version"))
        check("status mode is server in CLI mode", st.get("mode") == "server", st.get("mode"))

        # ---- detection ----
        r = req("GET", "/api/detect/rules")
        rules = r.get("rules", [])
        samples = r.get("samples", [])
        check("detect rules >= 43", len(rules) >= 43, len(rules))
        check("detect rules version 2.3.0", r.get("version") == "2.3.0", r.get("version"))
        check("detect has no canary/honeypot categories", not ({"canary", "honeypot"} & {x.get("category") for x in rules}), sorted({x.get("category") for x in rules}))
        atk = next((s for s in samples if s["attack"]), None)
        ben = next((s for s in samples if not s["attack"]), None)
        check("samples attack+benign present", bool(atk and ben), (len(samples),))
        a = req("POST", "/api/detect/analyze", {"sample": atk["id"]})
        check("attack sample fires expected rules", a.get("findings") and a["sample"]["passed"], (atk["id"], a.get("matched_rules"), a.get("error")))
        b = req("POST", "/api/detect/analyze", {"sample": ben["id"]})
        check("benign sample clean", b.get("findings") == [] and b["sample"]["passed"], (ben["id"], [f.get("rule") for f in b.get("findings", [])], b.get("error")))
        p = req("POST", "/api/detect/analyze", {"text": 'ts=2026-12-20T10:00:00Z user=analyst src_ip=45.33.32.10 msg="SELECT * FROM customers" rows=250000 bytes_out=900000000', "filename": "paste.log"})
        check("pasted kv log parsed", p.get("records", 0) >= 1 and len(p.get("findings", [])) >= 1, (p.get("records"), p.get("error"), p.get("findings")))
        dself = req("POST", "/api/detect/selftest", {})
        check("detection selftest ok", dself.get("ok") and dself.get("total", 0) >= 50, dself.get("summary") or dself.get("failed"))

        # ---- AI shield ----
        sc = req("POST", "/api/ai/scam", {"text": "Everyday Rewards: Your 2,480 points expire today! Claim your $250 Woolworths eGift card now - just pay the $1.95 release fee: hxxp://everyday-rewards-claim.example/verify"})
        check("scam check flags fake rewards", sc.get("verdict") == "likely_scam" and (sc.get("recorded") or {}).get("alert_id"), (sc.get("verdict"), sc.get("score"), sc.get("summary"), sc.get("error")))
        scb = req("POST", "/api/ai/scam", {"text": "Everyday Rewards: Thanks for shopping at Woolworths. Your points balance is 2,480. Scan your card next time."})
        check("scam check benign low", scb.get("verdict") == "low" and not (scb.get("recorded") or {}).get("alert_id"), (scb.get("verdict"), scb.get("score"), scb.get("error")))
        tl = req("POST", "/api/ai/tools", {"calls": [{"tool": "run_command", "args": {"command": "rm -rf / --no-preserve-root"}}]})
        check("tool guard blocks rm -rf", tl.get("verdict") == "block" and (tl.get("recorded") or {}).get("alert_id"), (tl.get("verdict"), tl.get("score"), tl.get("error")))
        tlb = req("POST", "/api/ai/tools", {"calls": [{"tool": "read_file", "args": {"path": "/home/matt/project/README.md"}}]})
        check("tool guard allows read_file", tlb.get("verdict") == "allow", (tlb.get("verdict"), tlb.get("score"), tlb.get("error")))
        ts = req("POST", "/api/ai/tools/selftest", {})
        check("tool guard selftest ok", ts.get("ok"), ts.get("summary"))
        ph = req("POST", "/api/phishing/check", {"text": "Woolworths Everyday Rewards: your points expire today. Verify your account now at http://woolworths-rewards-verify.top/login and confirm your password."})
        check("phishing AU brand + scam integration", (ph.get("score") or 0) >= 55 and "Everyday Rewards" in json.dumps(ph), (ph.get("score"), ph.get("verdict"), ph.get("error")))

        # ---- auto-response & evidence (Active Defence was removed in 2.1.0) ----
        ov = req("GET", "/api/response/overview")
        check("response overview keys", all(k in ov for k in ("chain", "chain_head", "chain_recent", "blocklist", "quarantine", "locked_accounts", "auto_rules", "auto_catalog", "auto_log")), list(ov))
        check("overview has no honeypot/canary/safety keys", not ({"honeypot", "canaries", "safety"} & set(ov)), [k for k in ov if k in ("honeypot", "canaries", "safety")])
        d404 = req("GET", "/api/defence/overview")
        c404, _, _ = req("GET", "/canary/abc", raw=True)
        check("removed Active Defence routes return 404", d404.get("_status") == 404 and c404 == 404, (d404.get("_status"), c404))
        cat = {c["type"] for c in ov.get("auto_catalog", [])}
        check("auto catalog has 6 alert types", cat == {"data_theft", "ransomware", "credential", "web_app", "insider", "supply_chain"}, cat)
        ar = req("POST", "/api/autoresponse/save", {"type": "credential", "enabled": True, "enforce": True, "actions": ["raise_alert"]})
        check("auto rule save", (ar.get("rule") or {}).get("enabled") and ar["rule"].get("enforce"), ar)
        a2 = req("POST", "/api/detect/analyze", {"sample": "atk_password_spray"})
        ov2 = req("GET", "/api/response/overview")
        logent = [x for x in (ov2.get("auto_log") or []) if x.get("type") == "credential"]
        check("auto-response enforce ran and logged", len(logent) >= 1 and logent[0].get("status") == "done", (logent[:2], a2.get("error"), (a2.get("findings") or [{}])[0].get("rule")))
        off = req("POST", "/api/autoresponse/save", {"type": "credential", "enabled": False, "enforce": False, "actions": ["raise_alert"]})
        check("auto rule off", (off.get("rule") or {}).get("enabled") is False, off)
        note = req("POST", "/api/response/evidence/note", {"text": "Smoke test note: reviewed the credential alert."})
        ver = req("GET", "/api/response/evidence/verify")
        check("evidence note + verify ok", (note.get("verify") or {}).get("ok") and (ver.get("verify") or {}).get("ok") and (note.get("entry") or {}).get("type") == "note", (note, ver))
        bl = req("POST", "/api/response/block", {"ip": "45.33.32.10", "reason": "smoke test"})
        check("block IP (blocklist, firewall skipped)", (bl.get("entry") or {}).get("ip") == "45.33.32.10" and bl["entry"].get("firewall", {}).get("applied") is False and any(x.get("ip") == "45.33.32.10" for x in bl.get("blocklist") or []), bl)
        lb = req("POST", "/api/response/block", {"ip": "127.0.0.1"})
        check("loopback block refused", lb.get("ok") is False and bool(lb.get("error")) and lb.get("_status") == 400, lb)
        ub = req("POST", "/api/response/unblock", {"ip": "45.33.32.10"})
        check("unblock IP", ub.get("removed") == "45.33.32.10" and not any(x.get("ip") == "45.33.32.10" for x in ub.get("blocklist") or []), ub)
        s_, h_, z = req("GET", "/api/response/evidence/bundle", raw=True)
        names = []
        try:
            zf = zipfile.ZipFile(io.BytesIO(z))
            names = zf.namelist()
            okzip = "README.txt" in names and "summary.json" in names and "evidence/chain.jsonl" in names and "evidence/verify.json" in names
            readme = zf.read("README.txt").decode("utf-8", "replace").lower()
            okzip = okzip and "honeypot" not in readme and "canary" not in readme and "honeypot" not in " ".join(names)
        except Exception:
            okzip = False
        check("evidence bundle ZIP valid", s_ == 200 and z[:2] == b"PK" and okzip, (s_, names[:10]))
        rd = req("POST", "/api/australia/report-draft", {"victim_name": "Matt", "state": "VIC", "incident_type": "Data leak", "notes": "Smoke test notes."})
        check("report draft text", len(rd.get("text") or "") > 200 and "ReportCyber" in (rd.get("text") or "") and "honeypot" not in (rd.get("text") or "").lower() and "canary" not in (rd.get("text") or "").lower(), (rd.get("chars"), rd.get("error"), (rd.get("text") or "")[:120]))

        # ---- agent ----
        ags = req("GET", "/api/agent/status")
        check("agent status", "state" in ags and "briefings" in ags, list(ags))
        watchfile = os.path.join(DATA, "watch_test.log")
        with open(watchfile, "w") as fh:
            for i in range(16):
                fh.write('ts=2026-12-20T10:%02d:%02dZ src_ip=45.33.32.74 method=POST path=/api/auth/login status=401 user=admin msg="login rejected"\n' % (i // 4, (i % 4) * 15))
        w = req("POST", "/api/agent/watch", {"enabled": True, "paths": [watchfile]})
        check("agent watch enabled", (w.get("state") or {}).get("enabled") and watchfile in (w.get("state") or {}).get("paths", []), w)
        run = req("POST", "/api/agent/run", {"use_llm": False})
        bf = run.get("briefing") or {}
        check("agent run offline briefing with triage", bf.get("mode") == "offline" and len(bf.get("triage") or []) >= 1 and bool(bf.get("headline")) and len(bf.get("text") or "") > 100, (bf.get("headline"), bf.get("mode"), bf.get("llm_note"), run.get("error")))
        check("agent watch found new findings in watched log", any((x.get("new_findings") or 0) > 0 for x in bf.get("watch", [])), bf.get("watch"))
        run2 = req("POST", "/api/agent/run", {"use_llm": True})
        check("agent run with local AI falls back offline (no model here)", isinstance(run2.get("briefing"), dict) and run2["briefing"].get("mode") in ("offline", "local_ai"), (run2.get("error"), (run2.get("briefing") or {}).get("llm_note")))
        w2 = req("POST", "/api/agent/watch", {"enabled": False, "paths": [watchfile]})
        check("agent watch disabled", (w2.get("state") or {}).get("enabled") is False, w2)

        # ---- software ----
        inv = req("GET", "/api/software/inventory")
        check("software inventory lists packages", (inv.get("packages_total") or len(inv.get("packages") or [])) > 10, (inv.get("packages_total"), inv.get("manager"), inv.get("error")))
        sw = req("POST", "/api/software/scan", {}, timeout=120)
        check("software scan returns structured result", "packages_total" in sw and "kev_hits_count" in sw and (sw.get("sources") or {}).get("kev", {}).get("items", 0) > 100, (sw.get("summary"), sw.get("error"), (sw.get("sources") or {}).get("kev")))
        print("   software scan:", sw.get("summary"), "| osv:", (sw.get("sources") or {}).get("osv"), "| nvd:", (sw.get("sources") or {}).get("nvd"))
        kev_hits = sw.get("kev_hits") or []
        n_pkgs = sw.get("packages_total") or 0
        # Fixed sample so the helper-package rules do not depend on which browsers and tools this machine has installed
        # (CI runners ship Chromium, Chrome, Firefox and Edge, which legitimately name-match many KEV entries).
        fixture = vulnmatch.match_kev(
            [{"name": "binutils-common", "version": "1"}, {"name": "readline-common", "version": "1"}, {"name": "libc6-linux-gnu", "version": "1"},
             {"name": "linux-image-generic", "version": "1"}, {"name": "openssl", "version": "1"}, {"name": "google-chrome-stable", "version": "1"}],
            [{"cve": "CVE-2018-1273", "vendor": "VMware Tanzu", "product": "Spring Data Commons", "ransomware": True},
             {"cve": "CVE-2024-0001", "vendor": "OpenSSL", "product": "OpenSSL", "ransomware": False},
             {"cve": "CVE-2024-0002", "vendor": "Google", "product": "Chrome", "ransomware": True},
             {"cve": "CVE-2024-0004", "vendor": "Microsoft", "product": "Windows", "ransomware": False}])
        check("KEV name matching ignores *-common helpers (no Spring Data Commons false positives)",
              all(not str(h.get("package") or "").endswith("-common") and "Spring Data Commons" not in (h.get("product") or "") and "-linux-gnu" not in str(h.get("package") or "") for h in kev_hits)
              and sorted((h["cve"], h["package"]) for h in fixture) == [("CVE-2024-0001", "openssl"), ("CVE-2024-0002", "google-chrome-stable")]
              and (sw.get("kev_hits_count") or 0) <= max(40, n_pkgs), (sw.get("kev_hits_count"), n_pkgs, sorted((h["cve"], h["package"]) for h in fixture), [(h.get("package"), h.get("product")) for h in kev_hits[:6]]))

        # ---- bug bounty: scope guard, confirmation, hunter on a local test server, verify, drafts ----
        class LabHandler(BaseHTTPRequestHandler):
            server_version = "Apache/2.4.49"
            sys_version = "(Unix)"

            def log_message(self, *a):
                return

            def _send(self, code, body, ctype="text/html; charset=utf-8", extra=None):
                data = body.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                for k, v in (extra or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                try:
                    self.wfile.write(data)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def do_GET(self):
                p = urlsplit(self.path).path
                if p == "/":
                    self._send(200, '<html><head><title>Lab</title><script src="/app.js"></script></head><body><h1>Lab</h1></body></html>', extra={"Set-Cookie": "sessionid=abc123def456; Path=/"})
                elif p == "/app.js":
                    self._send(200, 'var cfg = { apiKey: "AKIAIOSFODNN7EXAMPLE" }; // demo bundle\n', "application/javascript")
                elif p == "/.env":
                    self._send(200, "APP_ENV=production\nDB_PASSWORD=supersecret123\n", "text/plain")
                elif p == "/uploads/":
                    self._send(200, '<html><head><title>Index of /uploads</title></head><body><h1>Index of /uploads</h1><a href="../">Parent Directory</a><a href="dump.sql">dump.sql</a></body></html>')
                else:
                    self._send(404, "<html><head><title>Not Found</title></head><body><h1>Not Found</h1></body></html>")

        lab = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
        lab.daemon_threads = True
        threading.Thread(target=lab.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
        lab_base = "http://127.0.0.1:%d/" % lab.server_address[1]
        try:
            ov = req("GET", "/api/bounty/overview")
            check("bounty overview: 13 checks, 2 platforms, 43+ rules linked", len(ov.get("checks") or []) == 13 and {p["id"] for p in ov.get("platforms") or []} == {"hackerone", "bugcrowd"} and (ov.get("rules_overlay") or {}).get("rules_total", 0) >= 43 and "never submits" in (ov.get("draft_note") or "").lower(), (len(ov.get("checks") or []), ov.get("error")))
            imp = req("POST", "/api/bounty/import", {"program": {"platform": "custom", "handle": "smoke-lab", "name": "Smoke Lab", "in_scope": [lab_base], "out_of_scope": ["https://out.example.net"], "policy": "Automated scanning is allowed at 5 requests per second."}})
            check("bounty import scope", imp.get("loaded") is True and (imp.get("counts") or {}).get("in_scope") == 1 and any(b.get("code") == "confirm" for b in imp.get("blockers") or []), (imp.get("error"), imp.get("counts"), imp.get("blockers")))
            early = req("POST", "/api/bounty/scan", {"platform": "custom", "handle": "smoke-lab", "targets": [lab_base], "checks": ["headers"]})
            check("bounty scan blocked before confirmation (409)", early.get("_status") == 409 and "confirm" in (early.get("error") or "").lower(), early)
            okc = req("POST", "/api/bounty/confirm", {"platform": "custom", "handle": "smoke-lab", "confirm": True})
            check("bounty one-time confirmation stored", bool(okc.get("confirmed_at")) and not [b for b in okc.get("blockers") or [] if b.get("code") == "confirm"], okc.get("error"))
            sc_bad = req("POST", "/api/bounty/scope-check", {"platform": "custom", "handle": "smoke-lab", "target": "https://out.example.net/x"})
            sc_no = req("POST", "/api/bounty/scope-check", {"platform": "custom", "handle": "smoke-lab", "target": "https://evil.example.org/"})
            sc_ok = req("POST", "/api/bounty/scope-check", {"platform": "custom", "handle": "smoke-lab", "target": lab_base + "login"})
            check("bounty scope-check allows in-scope, refuses excluded and unlisted with reasons", sc_ok.get("allowed") is True and sc_bad.get("allowed") is False and "Out of scope" in (sc_bad.get("reason") or "") and sc_no.get("allowed") is False and "Not in scope" in (sc_no.get("reason") or ""), (sc_ok.get("allowed"), sc_bad.get("reason"), sc_no.get("reason")))
            scan = req("POST", "/api/bounty/scan", {"platform": "custom", "handle": "smoke-lab", "targets": [lab_base], "checks": ["headers", "cookies", "exposed", "secrets", "listing"], "opts": {"rps": 5, "concurrency": 4, "max_requests": 130, "timeout": 6}}, timeout=120)
            got = {f["check_id"] for f in scan.get("findings") or []}
            check("bounty scan finds seeded bugs on the local lab", {"headers", "cookies", "exposed", "secrets"}.issubset(got) and scan.get("refused") == [] and 0 < scan.get("requests", 0) <= 130, (scan.get("message"), sorted(got), scan.get("error")))
            fnd = scan.get("findings") or []
            fid = next((f["id"] for f in fnd if f["check_id"] == "exposed"), None) or (fnd[0]["id"] if fnd else 0)
            det = req("GET", "/api/bounty/finding/%d" % fid)
            check("bounty finding detail has HackerOne + Bugcrowd drafts and never-submit note", "## Steps To Reproduce" in (det.get("draft_hackerone") or "") and "Priority:** P" in (det.get("draft_bugcrowd") or "") and "never submits" in (det.get("draft_note") or "").lower(), det.get("error"))
            dr = req("POST", "/api/bounty/finding/%d/draft" % fid, {"format": "bugcrowd"})
            check("bounty draft endpoint returns Bugcrowd format only", "### Steps to Reproduce" in (dr.get("draft") or "") and "Draft only" in (dr.get("draft") or "") and dr.get("submitted") is False and dr.get("format") == "bugcrowd", (dr.get("error"), dr.get("format")))
            ver = req("POST", "/api/bounty/finding/%d/verify" % fid, {})
            check("bounty one-click verify reproduces the finding", ver.get("ok") is True and (ver.get("finding") or {}).get("status") == "verified", (ver.get("note"), ver.get("error")))
            stt = req("POST", "/api/bounty/finding/%d/status" % fid, {"status": "reported"})
            check("bounty finding status update", stt.get("status") == "reported", stt.get("error"))
            fl = req("GET", "/api/bounty/findings?status=active")
            check("bounty findings list + status counts", fl.get("total", 0) >= 3 and (fl.get("counts") or {}).get("by_status", {}).get("reported", 0) >= 1, (fl.get("total"), fl.get("counts")))
            ref = req("POST", "/api/bounty/scan", {"platform": "custom", "handle": "smoke-lab", "targets": ["https://evil.example.org/"], "checks": ["headers"]})
            check("bounty scan with only out-of-scope targets refused (403)", ref.get("_status") == 403 and "scope guard" in (ref.get("error") or "").lower(), ref)
            ban = req("POST", "/api/bounty/import", {"program": {"platform": "custom", "handle": "smoke-banned", "name": "Smoke Banned", "in_scope": [lab_base], "policy": "Automated scanning is not allowed on this program."}})
            req("POST", "/api/bounty/confirm", {"platform": "custom", "handle": "smoke-banned", "confirm": True})
            bscan = req("POST", "/api/bounty/scan", {"platform": "custom", "handle": "smoke-banned", "targets": [lab_base], "checks": ["headers"]})
            check("bounty automated-scanning ban blocks scans (409)", ban.get("automated_allowed") is False and bscan.get("_status") == 409, (ban.get("automated_allowed"), bscan.get("_status"), bscan.get("error")))
            sch = req("POST", "/api/bounty/schedule", {"platform": "custom", "handle": "smoke-lab", "minutes": 60})
            sch0 = req("POST", "/api/bounty/schedule", {"platform": "custom", "handle": "smoke-lab", "minutes": 0})
            check("bounty schedule save and clear", sch.get("auto_minutes") == 60 and sch0.get("auto_minutes") == 0, (sch.get("error"), sch.get("auto_minutes")))
            progs = req("GET", "/api/bounty/programs?platform=custom")
            check("bounty programs list has imported programs", progs.get("total", 0) >= 2 and any(p.get("handle") == "smoke-lab" for p in progs.get("items") or []), progs.get("total"))
            cs = req("GET", "/api/bounty/crowdstream", timeout=40)
            check("bounty crowdstream endpoint responds", isinstance(cs, dict) and ("items" in cs or cs.get("_status") in (502, 503)), cs.get("_status") or len(cs.get("items") or []))
            setb = ((req("GET", "/api/settings").get("settings") or {}).get("bounty") or {})
            check("bounty account settings present and masked", all(k in setb for k in ("hackerone_user", "hackerone_token", "bugcrowd_token", "bugcrowd_region")), list(setb))
        finally:
            lab.shutdown()
            lab.server_close()

        # ---- deep hunt + OpenRouter agent swarm (local deep lab + mock OpenRouter) ----
        dlab = ThreadingHTTPServer(("127.0.0.1", 0), deep_hunt.lab_handler())
        dlab.daemon_threads = True
        threading.Thread(target=dlab.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
        dbase = "http://127.0.0.1:%d/" % dlab.server_address[1]
        try:
            dprog = {"platform": "custom", "handle": "smoke-deep", "name": "Smoke Deep Lab",
                     "in_scope": [{"asset": dbase, "asset_type": "URL"}],
                     "policy": "Local Sable test lab. Automated scanning is allowed at 5 requests per second. Only this test server is in scope."}
            dimp = req("POST", "/api/bounty/import", {"program": dprog})
            check("deep lab import keeps the confirmation gate", dimp.get("loaded") is True and any(b.get("code") == "confirm" for b in dimp.get("blockers") or []), (dimp.get("error"), dimp.get("blockers")))
            p409 = req("POST", "/api/bounty/plan", {"platform": "custom", "handle": "smoke-deep"})
            s409 = req("POST", "/api/bounty/deep-scan", {"platform": "custom", "handle": "smoke-deep", "targets": [dbase], "classes": ["access"]})
            check("deep plan and deep hunt blocked before confirmation (409)", p409.get("_status") == 409 and "confirm" in (p409.get("error") or "").lower() and s409.get("_status") == 409, (p409.get("_status"), s409.get("_status"), s409.get("error")))
            dconf = req("POST", "/api/bounty/confirm", {"platform": "custom", "handle": "smoke-deep", "confirm": True})
            check("deep lab one-time confirmation stored", bool(dconf.get("confirmed_at")), dconf.get("error"))
            dplan = req("POST", "/api/bounty/plan", {"platform": "custom", "handle": "smoke-deep"}, timeout=60)
            dm = dplan.get("model") or {}; dp = dplan.get("plan") or {}
            check("deep planner builds the target model first (app, roles, objects, endpoints, API schema, auth, cloud, AI)",
                  bool(dm.get("apps")) and bool(dm.get("roles")) and bool(dm.get("objects")) and (dm.get("endpoints_count") or 0) >= 8
                  and bool((dm.get("api_schema") or {}).get("found"))
                  and "scheme" in (dm.get("auth") or {}) and bool((dm.get("auth") or {}).get("login_urls") or (dm.get("auth") or {}).get("scheme") not in (None, "", "unknown"))
                  and bool((dm.get("cloud") or {}).get("hosts") or (dm.get("cloud") or {}).get("signed_urls") or (dm.get("cloud") or {}).get("jwts")) and bool((dm.get("ai") or {}).get("found"))
                  and dp.get("total", 0) >= 15 and len(dp.get("by_class") or {}) >= 4,
                  (dm.get("endpoints_count"), dm.get("roles"), dm.get("api_schema"), dm.get("auth"), dm.get("cloud"), dm.get("ai"), dp.get("total"), dplan.get("error")))
            b409 = req("POST", "/api/bounty/deep-scan", {"platform": "custom", "handle": "smoke-banned", "targets": [dbase], "classes": ["access"]})
            check("deep hunt respects the automated-scanning ban (409)", b409.get("_status") == 409 and "automated" in (b409.get("error") or "").lower(), (b409.get("_status"), b409.get("error")))
            dscan = req("POST", "/api/bounty/deep-scan", {"platform": "custom", "handle": "smoke-deep", "targets": [dbase, "https://out-of-scope.example.net/"], "opts": {"rps": 5, "concurrency": 4, "max_requests": 240, "timeout": 6}}, timeout=200)
            df = dscan.get("findings") or []; dcov = dscan.get("coverage") or {}; dref = dscan.get("refused") or []
            dby = {}
            for x in df:
                dby[x.get("flaw_class")] = dby.get(x.get("flaw_class"), 0) + 1
            check("deep hunt covers access, logic, API/cloud, AI/LLM and chains with real findings", len(df) >= 18 and all(dby.get(k, 0) >= 1 for k in ("access", "logic", "api_cloud", "ai_llm", "chain")) and dby.get("chain", 0) >= 3, (len(df), dby, dscan.get("error")))
            check("deep hunt: every finding has a chain, tester holds, expected vs actual, impact, why, confidence and score",
                  all((x.get("chain") or []) and len(x["chain"]) == x.get("chain_steps") and x.get("tester_holds") and x.get("expected") and x.get("actual") and x.get("impact") and x.get("why") and x.get("confidence") and x.get("impact_score") is not None
                      and all(s.get("request") for s in x["chain"]) for x in df),
                  [(x.get("title"), x.get("chain_steps"), x.get("confidence")) for x in df[:3]])
            check("deep hunt covers the planner map and refuses out-of-scope targets", dcov.get("complete") is True and dcov.get("total", 0) >= 15 and dcov.get("covered") == dcov.get("total") and 0 < dscan.get("requests", 0) <= 240 and any("out-of-scope.example.net" in (r.get("target") or "") for r in dref) and "scope guard" in (dscan.get("message") or "").lower(),
                  (dcov.get("covered"), dcov.get("total"), dscan.get("requests"), dref[:2], (dscan.get("message") or "")[:120]))
            dfi = next((x for x in df if x.get("flaw_class") == "chain"), None) or df[0]
            fid_deep = dfi["id"]
            ddet = req("GET", "/api/bounty/finding/%d" % fid_deep)
            dh1 = ddet.get("draft_hackerone") or ""; dbc = ddet.get("draft_bugcrowd") or ""
            dmeta = ddet.get("meta") or {}
            check("deep finding drafts carry the reproduction chain, expected vs actual and why (HackerOne + Bugcrowd)",
                  "## Reproduction Chain" in dh1 and "## Expected vs Actual" in dh1 and "## Why this matters" in dh1 and "### Reproduction Chain" in dbc and "### Expected vs Actual" in dbc and "Draft only" in dh1 and len(dmeta.get("chain") or []) >= 1 and "never submits" in (ddet.get("draft_note") or "").lower(),
                  (ddet.get("error"), dh1[:120]))
            dver = req("POST", "/api/bounty/finding/%d/verify" % fid_deep, {}, timeout=60)
            check("deep finding one-click verify reproduces the chain with fresh requests", dver.get("ok") is True and (dver.get("finding") or {}).get("status") == "verified" and (dver.get("requests") or 0) >= 1, (dver.get("note"), dver.get("requests"), dver.get("error")))

            # ---- OpenRouter settings + models + swarm ----
            so = req("GET", "/api/swarm/overview")
            check("swarm overview: 9 agent roles, schedule options, idle", [a.get("id") for a in so.get("agents") or []] == ["planner", "recon", "access", "logic", "chain", "api_cloud", "ai_llm", "verifier", "report"] and len(so.get("schedule_options") or []) >= 4 and (so.get("status") or {}).get("status") == "idle",
                  ([a.get("id") for a in so.get("agents") or []], (so.get("status") or {}).get("status"), so.get("error")))
            sg0 = req("GET", "/api/settings")
            or0 = (sg0.get("settings") or {}).get("openrouter") or {}
            check("OpenRouter settings start unset (local mock base, no key)", or0.get("key", {}).get("configured") is False and or0.get("base") == "custom" and or0.get("model") == "", or0)
            mb = req("POST", "/api/settings", {"openrouter_key": "not-a-key"})
            check("OpenRouter key must start with sk-or- (400)", mb.get("_status") == 400 and "sk-or-" in (mb.get("error") or ""), (mb.get("_status"), mb.get("error")))
            mc = req("GET", "/api/swarm/models?cached=1")
            check("model list is empty before the first load (cached only)", mc.get("models") == [] and mc.get("free_count") == 0 and mc.get("cached") is True, (mc.get("models"), mc.get("note"), mc.get("error")))
            ml = req("GET", "/api/swarm/models?force=1", timeout=30)
            mls = ml.get("models") or []
            check("model list loads from OpenRouter: free models first, paid models listed too", len(mls) == 3 and ml.get("free_count") == 2 and ml.get("paid_count") == 1 and mls[0].get("free") is True and mls[1].get("free") is True and mls[2].get("free") is False and str(ml.get("auto_model") or "").startswith("mock/free"),
                  ([m.get("id") for m in mls], ml.get("auto_model"), ml.get("error")))
            ms = req("POST", "/api/settings", {"openrouter_key": OR_KEY, "openrouter_model": ""})
            sg1 = req("GET", "/api/settings")
            or1 = (sg1.get("settings") or {}).get("openrouter") or {}; kg = or1.get("key") or {}
            blob = json.dumps(ms) + json.dumps(sg1) + json.dumps(req("GET", "/api/status")) + json.dumps(req("GET", "/api/swarm/overview")) + json.dumps(ml)
            check("OpenRouter key saved locally, masked everywhere, never echoed in full", "openrouter_key" in (ms.get("openrouter_changed") or []) and "only sent to OpenRouter" in (ms.get("note") or "") and kg.get("configured") is True and kg.get("saved") is True and kg.get("from_env") is False and OR_KEY not in blob and bool(kg.get("masked")) and kg.get("masked") != OR_KEY and or1.get("model") == "" and or1.get("model_locked") is False,
                  (ms.get("note"), kg, ms.get("error")))
            ss = req("POST", "/api/swarm/schedule", {"platform": "custom", "handle": "smoke-deep", "minutes": 60})
            check("swarm schedule saved with a next run time", (ss.get("schedule") or {}).get("minutes") == 60 and (ss.get("schedule") or {}).get("enabled") is True and ((ss.get("schedule") or {}).get("next_at") or 0) > time.time(), (ss.get("schedule"), ss.get("error")))
            ss0 = req("POST", "/api/swarm/schedule", {"platform": "custom", "handle": "smoke-deep", "minutes": 0})
            check("swarm schedule cleared", (ss0.get("schedule") or {}).get("enabled") is False and (ss0.get("schedule") or {}).get("minutes") == 0, (ss0.get("schedule"), ss0.get("error")))
            sw0 = req("POST", "/api/swarm/start", {"platform": "custom", "handle": "smoke-deep"})
            check("swarm starts with the auto-picked free OpenRouter model", sw0.get("status") == "running" and sw0.get("llm_enabled") is True and str(sw0.get("model") or "").startswith("mock/free"), (sw0.get("status"), sw0.get("model"), sw0.get("llm_note"), sw0.get("error")))
            sst = {}
            deadline = time.time() + 160
            while time.time() < deadline:
                sst = req("GET", "/api/swarm/status")
                if sst.get("status") in ("done", "stopped", "error"):
                    break
                time.sleep(1.0)
            srun = sst.get("plan") or {}; sf = sst.get("findings") or []; sboard = sst.get("board") or {}; sllm = sst.get("llm") or {}; sag = sst.get("agents") or {}
            sby = {}
            for x in sf:
                sby[x.get("flaw_class")] = sby.get(x.get("flaw_class"), 0) + 1
            check("swarm stops on coverage of the planner map, not a raw count", sst.get("status") == "done" and "coverage complete" in (sst.get("stop_reason") or "").lower() and srun.get("total", 0) > 0 and srun.get("covered") == srun.get("total") and srun.get("complete") is True,
                  (sst.get("status"), sst.get("stop_reason"), srun.get("covered"), srun.get("total"), sst.get("error")))
            check("swarm ran on OpenRouter: LLM calls, free model only, 429 rate limits retried with backoff", sst.get("llm_enabled") is True and sst.get("llm_used", 0) >= 20 and sllm.get("rate_limits") == 2 and sllm.get("retries", 0) >= 2 and mock_state["rate_limited"] == 2 and mock_state["chats"] >= 20 and bool(mock_state["models"]) and all(str(m).startswith("mock/free") for m in mock_state["models"]),
                  (sst.get("llm_enabled"), sst.get("llm_used"), sllm, mock_state["rate_limited"], sorted(set(mock_state["models"]))))
            check("swarm planner: LLM areas added, out-of-scope area refused and never tried", srun.get("llm_areas", 0) >= 1 and srun.get("refused_areas", 0) >= 1 and not any("out-of-scope.example.net" in json.dumps(x) for x in (sboard.get("tried") or []) + (sboard.get("leads") or []) + (sboard.get("queue") or []) + (srun.get("items") or [])),
                  (srun.get("llm_areas"), srun.get("refused_areas"), len(sboard.get("tried") or [])))
            check("swarm produced verified findings across all five flaw classes with chains", len(sf) >= 15 and sby.get("chain", 0) >= 2 and all(sby.get(k, 0) >= 1 for k in ("access", "logic", "api_cloud", "ai_llm", "chain")), (len(sf), sby))
            lead_keys = [(x.get("flaw_class"), x.get("endpoint"), x.get("kind") or "") for x in (sboard.get("leads") or [])]
            check("swarm coordination: tried memory, dedupe, lead handoff, all roles active, within budget",
                  len(sboard.get("tried") or []) >= srun.get("covered", 0) and len(set(lead_keys)) == len(lead_keys) and any(x.get("status") == "chained" for x in (sboard.get("leads") or [])) and any(x.get("status") == "verified" for x in (sboard.get("leads") or []))
                  and all((sag.get(a) or {}).get("done", 0) >= 1 for a in ("planner", "recon", "access", "logic", "chain", "api_cloud", "ai_llm", "verifier", "report"))
                  and 0 < sst.get("requests", 0) <= sst.get("budget", 0) and len(sst.get("log") or []) >= 5,
                  (len(sboard.get("tried") or []), srun.get("covered"), len(lead_keys) - len(set(lead_keys)), [x.get("status") for x in sboard.get("leads") or []][:6], {a: (sag.get(a) or {}).get("done") for a in sag}, sst.get("requests"), sst.get("budget")))
            sf1 = next((x for x in sf if x.get("finding_id")), None)
            sdet = req("GET", "/api/bounty/finding/%d" % sf1["finding_id"]) if sf1 else {}
            smeta = sdet.get("meta") or {}
            sdh = sdet.get("draft_hackerone") or ""; sdb = sdet.get("draft_bugcrowd") or ""
            check("swarm finding saved as verified with verifier note and HackerOne + Bugcrowd drafts (draft only)",
                  sdet.get("status") == "verified" and smeta.get("verified_by") == "swarm verifier" and "## Reproduction Chain" in sdh and "### Reproduction Chain" in sdb and "Draft only" in sdh and "never submits" in (sdet.get("draft_note") or "").lower(),
                  (sdet.get("status"), smeta.get("verified_by"), sdh[:90], sdet.get("error")))
            s_statuses = [req("GET", "/api/bounty/finding/%d" % x["finding_id"]).get("status") for x in sf if x.get("finding_id")]
            check("nothing was submitted automatically: every swarm finding stays open or verified", len(sf) >= 1 and len(s_statuses) == len(sf) and all(v in ("open", "verified") for v in s_statuses) and all(x.get("verified") is True for x in sf), (len(s_statuses), len(sf), sorted({str(v) for v in s_statuses})))
            sw2 = req("POST", "/api/swarm/start", {"platform": "custom", "handle": "smoke-deep"})
            time.sleep(0.6)
            sp = req("POST", "/api/swarm/pause", {})
            paused_ok = sp.get("status") == "paused"
            for _ in range(40):
                s_ = req("GET", "/api/swarm/status")
                if s_.get("status") == "paused":
                    paused_ok = True; break
                if s_.get("status") in ("done", "stopped", "error"):
                    break
                time.sleep(0.25)
            sr = req("POST", "/api/swarm/resume", {})
            time.sleep(0.4)
            s_after = (req("GET", "/api/swarm/status") or {}).get("status")
            sstop = req("POST", "/api/swarm/stop", {})
            stopped_ok = False
            s_end = {}
            for _ in range(80):
                s_end = req("GET", "/api/swarm/status")
                if s_end.get("status") == "stopped":
                    stopped_ok = True; break
                if s_end.get("status") in ("done", "error"):
                    break
                time.sleep(0.25)
            check("swarm pause, resume and stop work; a stopped run ends with a reason", sw2.get("status") == "running" and paused_ok and sr.get("status") == "running" and s_after in ("running", "done") and sstop.get("_status") is None and stopped_ok and bool(s_end.get("stop_reason")),
                  (sw2.get("status"), paused_ok, sr.get("status"), s_after, sstop.get("status"), sstop.get("error"), stopped_ok, s_end.get("status"), s_end.get("stop_reason")))
        finally:
            dlab.shutdown()
            dlab.server_close()

        # ---- static assets: Flux UI shell, versioned prefix, traversal guard, no strike-back copy ----
        code_i, _, body_i = req("GET", "/", raw=True)
        html = body_i.decode("utf-8", "replace")
        check("index.html uses Flux theme shell", code_i == 200 and 'data-theme="midnight-blue"' in html and "/a6/styles.css" in html and 'id="theme-pick"' in html and "/a6/core.js" in html, code_i)
        check("index.html has Bug Bounty nav + scripts (hunter, swarm)", 'data-page="bounty"' in html and "/a6/bounty.js" in html and "/a6/swarm.js" in html, "nav")
        check("index.html has six Flux themes", all(t in html for t in ("midnight-blue", "forest-night", "ocean-deep", "monochrome", "nord-frost", "terminal-green")), "theme options")
        check("index.html nav has no Active Defence", 'data-page="defence"' not in html and "active defence" not in html.lower(), "nav")
        code_js, _, body_js = req("GET", "/a6/more.js", raw=True)
        check("versioned asset prefix serves JS", code_js == 200 and b"hardFixHTML" in body_js, code_js)
        code_t1, _, _ = req("GET", "/a6/../sable/server.py", raw=True)
        code_t2, _, _ = req("GET", "/a6/..%2f..%2fapp.py", raw=True)
        check("static handler refuses path traversal", code_t1 == 404 and code_t2 == 404, (code_t1, code_t2))
        shell_bits = ""
        assets_ok = True
        for name in ("core.js", "dash.js", "defend.js", "ai.js", "au.js", "more.js", "tools.js", "map.js", "bounty.js", "swarm.js", "styles.css", "v2.css"):
            c, _, bd = req("GET", "/a6/" + name, raw=True)
            if c != 200:
                assets_ok = False
            shell_bits += bd.decode("utf-8", "replace").lower()
        check("all /a6/ UI assets load (incl. bounty.js and swarm.js)", assets_ok, "assets")
        check("Bug Bounty UI has hunter, findings, drafts and scope guard controls", all(x in shell_bits for x in ("bug bounty", "run scan", "check scope", "copy draft", "never submits", "crowdstream", "import program")), "bounty ui")
        check("Deep hunt and OpenRouter swarm UI present", all(x in shell_bits for x in ("deep hunt", "map target", "reproduction chain", "tester holds", "agent swarm", "start swarm", "planner map coverage", "lead board", "openrouter (agent swarm)", "load models")), "deep/swarm ui")
        banned = ["active defence", "striking back", "strike back", "counter-hacking", "honeypot", "canary", "attack the hacker", "attack back"]
        hits = [w for w in banned if w in (html + " " + shell_bits).lower()]
        check("served UI has no strike-back copy", not hits, hits)
        check("UI has Auto-response and Evidence tabs", all(x in shell_bits for x in ("auto-response", "evidence chain", "response/evidence/bundle", "response/block", "response/unblock")), "tabs")
        check("UI CSS has all six Flux theme blocks", all(('data-theme="%s"' % t) in shell_bits for t in ("midnight-blue", "forest-night", "ocean-deep", "monochrome", "nord-frost", "terminal-green")), "theme css")

        # ---- australia ----
        au = req("GET", "/api/australia/overview")
        check("australia overview content", len(au.get("contacts") or []) >= 6 and len(au.get("guides") or []) >= 4 and len(au.get("privacy", {}).get("data_types") or []) >= 4 and len(au.get("police") or []) == 8, (len(au.get("contacts") or []), len(au.get("guides") or []), len(au.get("police") or [])))
        wfact = [f for f in au.get("context", {}).get("facts", []) if f.get("id") == "woolworths-2026"]
        check("australia has Woolworths Dec 2026 context", bool(wfact) and "14" in json.dumps(wfact[0]), (wfact[:1],))
        check("australia overview has no honeypot/strike text", "honeypot" not in json.dumps(au).lower() and "strike back" not in json.dumps(au).lower() and "canary" not in json.dumps(au).lower(), "copy")

        # ---- research ----
        rs = req("GET", "/api/research")
        check("research version 2.3.0 with no Active Defence wording", rs.get("version") == "2.3.0" and "active defence" not in json.dumps(rs).lower() and "strike back" not in json.dumps(rs).lower(), (rs.get("version"), len(rs.get("sources") or [])))

        # ---- hardening fix plans + full selftest ----
        hc = req("POST", "/api/hardening/check", {})
        fixes = [c for c in (hc.get("checks") or []) if c.get("fix")]
        check("hardening checks carry auto-fix plans", len(fixes) >= 5, len(fixes))
        stl = req("POST", "/api/selftest/run", {}, timeout=120)
        check("full self-test API ok (13 groups)", stl.get("ok") and stl.get("total") == 13, (stl.get("summary"), [(m.get("name"), m.get("ok"), m.get("summary"), [(f.get("name") or f.get("id"), f.get("detail")) for f in (m.get("failed") or [])][:4]) for m in stl.get("modules", []) if not m.get("ok")]))

        bad = [r for r in results if not r[1]]
        print("\n%d/%d passed" % (len(results) - len(bad), len(results)))
        for r in bad:
            print("  FAILED:", r[0], "::", r[2])
        return 1 if bad else 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except Exception:
            proc.kill()
        log.close()
        mock.shutdown()
        mock.server_close()
        for k in keystore.KEYS:
            keystore.delete_secret(DATA, k)
        srvlog = open(LOGFILE).read()
        if "Traceback" in srvlog:
            print("--- server log tracebacks ---")
            print(srvlog[-3000:])


if __name__ == "__main__":
    sys.exit(main())
