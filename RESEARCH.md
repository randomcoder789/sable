# Sable — Research Notes (25 December 2026)

This file records what the live research found before Sable was built, and how each finding shaped the app. The same data is shown in the app on the **Research** page (`sable/rules/research.json`).

## 1. Method

- GitHub REST API (`/repos/{owner}/{repo}`): stars, archived flag, last push, latest release — read on 25 Dec 2026.
- SOC / blue-team hiring data: CyberHire analysis of 215 SOC analyst job ads (23 Dec 2026); SANS 2025 SOC Survey (July 2025); AI/Cloud Security Analyst job ads.
- Framework check: OWASP Top 10 for LLM Applications 2026 (published 4 Aug 2026) and MITRE ATLAS (v2026.10).
- Feed check: each candidate free feed was called from the sandbox to confirm it still works without payment. abuse.ch legacy exports now return `410 Gone` (Oct 2026), so URLhaus/ThreatFox/MalwareBazaar use the Auth-Key API. CISA's RSS returned `403` from the sandbox, so the CISA KEV JSON is used instead. TheHive, LLM Guard and Rebuff are archived — useful ideas, but not dependencies.

## 2. GitHub projects, what they do, and what Sable took

Star counts are from the GitHub API on 25 Dec 2026.

| Project | Stars | Status | What it does | In Sable |
| --- | ---: | --- | --- | --- |
| Trivy | 41,361 | Active | Vulnerabilities, secrets, misconfig, SBOM | OSV dependency check, secret + risky-config rules |
| Nuclei | 34,016 | Active | Template-driven active vuln scanner | Not bundled (active scanning is out of scope) |
| Gitleaks | 32,110 | Active | Secret scanning for repos/files | Secret rules with redacted evidence |
| Promptfoo | 28,837 | Active (OpenAI acquisition announced Mar 2026) | LLM evals and red-teaming | Self-test metrics (caught, blocked, false flags) |
| osquery | 23,913 | Active | SQL instrumentation of processes/sockets/users | Endpoint + connection snapshots |
| Semgrep | 18,489 | Active | Fast static analysis with pattern rules | Code risk rules |
| Wazuh | 18,408 | Active (v5.0.0, 15 Dec 2026) | SIEM/XDR, log collection, FIM | Log analyzer, FIM baselines, deduped alerts |
| OWASP ZAP | 16,565 | Active | Web app scanner + proxy | Not bundled (needs a live target, active) |
| garak | 13,040 | Active | LLM vulnerability scanner | 54-sample guard self-test |
| SigmaHQ Sigma | 11,811 | Active | Vendor-neutral SIEM detection rules | 18 Sigma-style log rules with ATT&CK IDs |
| OpenCTI | 10,682 | Active | Threat-intel knowledge base (STIX 2.1) | Unified event model over all feeds |
| YARA | 10,127 | Active | Malware pattern rules | YARA-style rules, pure-Python matcher |
| Falco | 9,746 | Active | Runtime threat detection (eBPF) | Not bundled; endpoint process checks instead |
| Zeek | 8,402 | Active | Network security monitor (conn/DNS/HTTP/TLS logs) | pcap summary: flows, DNS, HTTP, SNI |
| Suricata | 7,084 | Active | IDS/IPS/NSM | In-process pcap checks (blocklist, cleartext logins, scans) |
| MISP | 6,825 | Active | Threat-intel sharing (IOCs, events) | IOC feeds, blocklist, watchlist |
| Velociraptor | 4,645 | Active | Endpoint DFIR at scale | Read-only endpoint triage snapshot |
| PurpleLlama | 4,541 | Active | Llama Guard, Prompt Guard, CyberSecEval | Not bundled (models); categories aligned |
| TheHive | 3,953 | **Archived Jul 2025** | Case/alert management | Alert list, statuses, notes |
| LLM Guard | 3,232 | **Archived Jul 2026** | LLM input/output scanners | Inspired AI firewall categories |
| agentic_security | 2,097 | Active | AI red-team scanner | OWASP mapping; no live agent scans |
| OWASP LLM Top 10 repo | 1,561 | Active | OWASP Top 10 for LLM apps | LLM01–LLM10 (2026) refs on AI findings |
| Rebuff | 1,537 | **Archived Aug 2024** | Prompt-injection detector | Layered-heuristics idea |

Notable: the two best-known open LLM guard projects (LLM Guard, Rebuff) are archived, and TheHive was archived in 2025. Active alternatives are Promptfoo, garak, PurpleLlama, agentic_security and NeMo Guardrails. That is why Sable's AI defense is self-contained stdlib code instead of a dependency on an archived package.

## 3. What employers ask for (SOC / blue team)

CyberHire, 215 SOC analyst job ads from 173 employers, 23 Dec 2026 (<https://cyber-hire.com/blog/soc-analyst-job-ads-2026>):

| Skill / task | Share of ads |
| --- | ---: |
| Incident response | 77% |
| SIEM | 73% |
| Alert triage | 49% |
| Documentation / report writing | 48% (59% of entry/mid ads) |
| EDR / XDR | 47% |
| Threat intelligence | 44% |
| Firewalls / IDS | 39% |
| Playbooks | 38% |
| Threat hunting | 35% |
| Cloud security | 35% |
| Forensics | 34% |
| MITRE ATT&CK | 27% |
| Packet analysis | 27% |
| Python | 26% |
| PowerShell | 20% |

SANS 2025 SOC Survey (July 2025, <https://www.sans.org/white-papers/sans-2025-soc-survey>): SIEM is the top technical hiring skill (43%); 85% say endpoint alerts are the main trigger for response; 69% use cyber threat intelligence mainly for incident response. AI and Cloud Security Analyst ads ask for the OWASP LLM Top 10 and MITRE ATLAS.

**Design consequence:** the app is organised like a SOC analyst's day — see posture (dashboard), triage (alert list with statuses and notes), investigate (device, logs, files, pcap), use threat intel (map, feeds, blocklists), and document (Markdown/PDF report with sources).

## 4. AI attack surface (OWASP LLM Top 10, 2026)

LLM01 Prompt Injection · LLM02 Sensitive Information Disclosure · LLM03 Excessive Agency · LLM04 Supply Chain · LLM05 Data and Model Poisoning · LLM06 Unbounded Consumption · LLM07 Misinformation · LLM08 Hidden Context Exposure · LLM09 Vector and Embedding Weaknesses · LLM10 Improper Output Handling.

What a local app can realistically do, and what Sable does:

- **Detect injections/jailbreaks and leaks in inputs and outputs** → AI firewall with heuristics, 0–100 score, categories, clean copy, API. (LLM01, LLM06/08-style leaks, secrets.)
- **Check scam messages and links** → phishing checker with brand mismatch, scam patterns, URL heuristics, live blocklists (OpenPhish + key feeds). Links are never opened.
- **Spot AI-generated content** → AI-text style indicators with an honest "weak signal" score; image metadata markers (C2PA, SynthID hints, SD/ComfyUI parameters, DALL-E/Midjourney/Firefly tags); a deepfake checklist for video/voice/calls.
- **Explain alerts locally** → optional Ollama/OpenAI-compatible server restricted to localhost/LAN, with an offline explainer fallback.
- **Not realistically local** → training-time poisoning, vector DB attacks, full model red-teaming (garak-style LLM probes), pixel-level deepfake detection. These are stated as limits, not faked.

## 5. Free public feeds tested from the sandbox (25 Dec 2026)

| Feed | Result | Use |
| --- | --- | --- |
| CISA KEV JSON | OK, 1,867 CVEs | Exploited-in-the-wild vulnerabilities |
| NVD API 2.0 (`cvssV3Severity=CRITICAL`, last 7 days) | OK without key | New critical CVEs |
| OpenPhish public feed (GitHub raw) | OK, 300 URLs | Blocklist for URL checks, pcap and alerts |
| SANS ISC `threatintel.txt` | OK, ~25,900 IPs / 143 countries | Attack-source country map |
| The Hacker News, BleepingComputer, Krebs, SecurityWeek, Dark Reading RSS | OK | Incident headlines |
| abuse.ch URLhaus / ThreatFox (v2 Auth-Key export) | Needs free Auth-Key | Malware URLs / C2 IOCs |
| AlienVault OTX subscribed pulses | Needs free API key | Pulses with targeted countries |
| abuse.ch MalwareBazaar hash lookup | Needs free Auth-Key | Triage hash reputation |
| CISA RSS | 403 from sandbox | Skipped (KEV JSON covers it) |
| OSV.dev API | OK | Dependency vulnerabilities |

## 6. Decisions

1. **Name:** Sable (short, calm, "black" as in black-box defense; the sable antelope is also a defender).
2. **Stack:** pure Python 3.10+ standard library, SQLite, `http.server`, browser UI with no build step and no external CDN. Works offline except feed refreshes. One command to start on Windows.
3. **App model:** modules are pure functions returning findings `{severity, title, detail, advice, mitre, evidence}`. The server stores scan history and de-duplicated alerts, so every page feeds one alert list and one report.
4. **Safety:** localhost-only bind by default, no login, read-only checks, static file analysis only, passive link checks, localhost/LAN-only AI helper. No exploit tools.
5. **Separate from Flux:** `flux-os` is a QML-based OS with Flux Red already inside. Sable has its own public repo (<https://github.com/randomcoder789/sable>) and can connect later through its JSON API.
6. **Look (v2.1.0):** the UI follows the Flux theme (midnight blue by default, six Flux presets, 20 px radius, flat surfaces, soft borders, compact icon rail, pill top bar and banners).

---

## 7. Round 2 research (v2.0.0, 25 December 2026)

Round 2 keeps every v1.0.0 page and adds rules-based defences, deeper AI attack defence and an Australian focus. The trigger was the **Woolworths Group breach in December 2026**: two criminal intrusions, about 14 million customer records copied out, and online systems taken offline while Woolworths responded.

**v2.1.0 (25 December 2026):** the Active Defence page and all strike-back/attacking-hacker content were removed (see 7.4). Auto-blocking and the evidence side moved to two extra tabs on the Alerts page (**Auto-response**, **Evidence**). Long explanations were stripped from the UI, and the look now follows Flux (midnight blue default, six themes).

### 7.1 Woolworths breach — what the public record says

| Date (2026) | What was reported | Source |
| --- | --- | --- |
| 4 Dec | Unauthorised access to a customer database with about 14 million Australian member/customer records: name, date of birth, address, email, phone and Everyday Rewards card number. Credit card, bank details and passwords were not affected. | Woolworths Group ASX announcement, 4 Dec 2026; Reuters, 4 Dec 2026 |
| 5 Dec | Woolworths warned customers about scam messages impersonating Woolworths and Everyday Rewards after the leak. | ABC News, 5 Dec 2026 |
| 8 Dec | Woolworths reported a second criminal cyber attack and isolated systems including online shopping, BIG W, Everyday Rewards, Everyday Mobile and Everyday Insurance. | Woolworths Group newsroom update; ASX announcements |
| 10 Dec | Media reported that data of about 10.3 million people was listed for sale, and shoppers received scam emails. | ABC News, 10 Dec 2026 |
| 16 Dec | Systems were still offline; Woolworths said it would never ask for passwords or banking details. | Woolworths Group ASX announcement, 16 Dec 2026 |

Links (also stored in `sable/rules/australia.json`):

- ASX announcement, 4 Dec 2026: <https://announcements.asx.com.au/asxpdf/20261204/pdf/077gx3xp5414tp.pdf>
- Woolworths Group newsroom, cyber incident update: <https://www.woolworthsgroup.com.au/au/en/our-newsroom/media-releases/latest-news/2026/woolworths-group-cyber-incident-update.html>
- ABC News, 5 Dec 2026: <https://www.abc.net.au/news/2026-12-05/woolworths-warns-of-scam-attacks-after-customers-data-leaked/107465300>
- ABC News, 10 Dec 2026: <https://www.abc.net.au/news/2026-12-10/woolworths-shoppers-get-scam-emails-after-cyber-attack/107473208>
- Reuters, 4 Dec 2026: <https://www.reuters.com/5f374b32b07b/world/asia-pacific/woolworths-says-cyber-incident-exposed-database-14-million-member-records-2026-12-04>
- ASX announcement, 16 Dec 2026: <https://announcements.asx.com.au/asxpdf/20261216/pdf/077xnpz4glsbv1.pdf>

**Design consequence:** rules for the attack pattern (unusual database reads, bulk exports, big outbound transfers, new admin accounts, stolen session cookies), rules and checks for what followed (leaked names, dates of birth, addresses and loyalty numbers used in fake Everyday Rewards, fake support and voice-clone scams), and privacy guidance per leaked data type.

### 7.2 Advanced detection rules (43 rules, 6 categories)

Rules live in `sable/rules/detection_rules.json` and samples in `sable/rules/detection_samples.json`, both built by `tools/build_v2_data.py`. Every rule has at least one attack sample; all six categories also have benign samples (normal shop traffic, DBA queries, staff logins, CI builds, MFA approvals, file edits, a few RDP logons) that must produce zero findings. The bundled set is 50 samples: 43 attack and 7 benign.

| Category | Rules | Attack patterns (samples) | ATT&CK ideas |
| --- | ---: | --- | --- |
| Data theft & leaks | 8 | large table read, read burst, bulk export, dump tool, large outbound transfer, outbound burst, new admin, stolen session cookie | T1213, T1048, T1078, T1539, T1136 |
| Ransomware | 7 | shadow copy deletion, backup tampering, backup service stop, mass rename, encryption extension spray, ransom note, log clearing | T1490, T1486, T1070.001 |
| Credential attacks | 8 | password spraying, credential stuffing, single-account brute force, failures then success, impossible travel, MFA fatigue, MFA bypass, credential dumping | T1110.003, T1110.004, T1110.001, T1078, T1621, T1003 |
| Web app & API | 7 | SQL injection, path traversal, SSRF, scanner probing, login brute force, auth/JWT bypass, XSS | T1190, T1595.002 |
| Insider & lateral | 8 | new service, remote tool install, SMB/RDP/WinRM, remote logon burst, Windows LOLBins, Linux LOLBins, new user, archive staging | T1543.003, T1219, T1021, T1059, T1136.001, T1560.001 |
| Supply chain | 5 | remote install from URL, install hook, typosquatted package, disabled TLS check, CI pwn request | T1195, T1072 |

The engine parses JSON arrays, `{"events": [...]}`, NDJSON and plain `key=value` lines with alias normalisation (`ts`/`time`, `src_ip`/`source_ip`/`ip`, `rows`/`row_count`, and so on). Findings are grouped so one attack produces one alert with the event count. Critical findings alert at high and above; medium findings alert at medium and above.

### 7.3 Round 2 AI defence

- **Scam & voice check** (`sable/scamcheck.py`): weighted groups for fake loyalty rewards (expiring points, e-gift cards, small release fees, surveys), fake support (virus warnings, disconnection threats, refunds, call-back numbers), remote-access software, voice-clone call scripts ("say yes", "repeat after me", family in trouble, don't tell anyone, "my voice sounds different"), requests for passwords/one-time codes/banking details, payment rails (gift cards, crypto, bank transfer, PayID, small fees), urgency and AI-writing style. 16 bundled samples (10 scam, 6 benign). The AI-style score reuses the v1 AI-text indicators as one signal, not proof.
- **Tool-abuse guard** (`sable/ai_tools.py`): checks tool calls, tool results and tool descriptions for destructive shell/database commands, secret access, exfiltration in URL/email/attachment, injected instructions in tool output, bulk data access, privilege changes, approval bypass, remote-code shell chains, tool shadowing and high-impact actions. Maps to OWASP LLM Top 10 2026 (LLM01 Prompt Injection, LLM06 Excessive Agency) and MITRE ATLAS (AML.T0051, AML.T0054). 17 bundled samples.
- **AI Agent** (`sable/ai_agent.py`): rule-based triage that ranks open alerts, explains what each one means and why it matters, gives ordered steps and a Markdown briefing. Watch mode fingerprints up to 8 local log files (size, mtime, hash; 2 MB limit) and runs the detection engine on new content about every 45 seconds. Local AI (Ollama / LM Studio) only polishes the briefing; if it is offline the offline briefing is used.

### 7.4 Auto-response and evidence (the Active Defence page was removed in 2.1.0)

v2.0.0 shipped an Active Defence page with honeypots, tarpits, decoys, canary tokens and canary URLs. v2.1.0 removes that page and every part of it that involved listening for intruders or any strike-back/attacking-hacker wording, including the "striking back is illegal" banner. `sable/active_defence.py` was deleted; the pieces that still fit a defensive tool were kept and cleaned:

- **Auto-response rules** (`sable/autoresponse.py`, self-contained): off by default, one per alert type (data theft, ransomware, credential, web app, insider, supply chain), with "recommend only" and "enforce" modes. Actions: `block_ip`, `kill_process`, `quarantine_file`, `lock_account`, `raise_alert`. Enforce mode has guardrails: public/private IPs only (never loopback, link-local or multicast); never kill Sable or PID 1; never quarantine system folders; quarantine moves files (kept and hashed); OS account locking only with rights and recorded either way. Every action is logged and added to the evidence chain.
- **Blocklist with firewall rules**: adds the IP to Sable's blocklist and tries a real firewall rule (Windows Firewall `netsh` or `iptables`). Without administrator/root rights the IP stays on the blocklist and the reason is shown. Block and unblock are on the Alerts page, Auto-response tab.
- **Quarantine and locked accounts**: listed on the same tab.
- **Hash-chained evidence** (`sable/evidence.py`): every entry's hash is SHA-256 over its contents and the previous hash, so edits, insertions or removals break verification at that entry.
- **Evidence bundle (ZIP)**: README.txt, summary.json, alerts.json, evidence/chain.jsonl, evidence/verify.json, blocklist.json, quarantine.json and locked_accounts.json, for the user's records, bank, insurer or police.
- **Report draft**: pre-filled incident report for ReportCyber or police; nothing is sent automatically.

The evidence side lives on the Alerts page under the **Evidence** tab, and the auto-response tools under the **Auto-response** tab. The canary rules and samples were removed from Advanced Detection (43 rules in 6 categories, 50 samples). The auto-response self-test now includes block and unblock with guardrails (loopback refused, firewall skipped when disabled).

### 7.5 Installed software and CVE matching

- **Inventory**: `dpkg-query` on Debian/Ubuntu (257 packages in the sandbox).
- **OSV.dev batch query** for the Ubuntu 24.04 ecosystem: version-exact CVE matching. Sandbox scan: 21 packages with known CVEs, 100 CVE matches.
- **CISA KEV**: 1,867 entries from the cached feed; version-exact KEV hits come from OSV matches. On systems without dpkg, Sable falls back to package-name hints.
- **Name matching was tightened after a real false-positive test.** The first version matched any `*-common` package against products containing "commons" (for example `binutils-common` against "Spring Data Commons"). The rule now needs a whole distinctive token (after digit and `lib` prefix trimming), ignores generic words (`common`, `data`, `server`, `gnu`, `http`, `linux`...), skips helper packages (`-common`, `-dev`, `-doc`, `-man`, `-linux-gnu`) and was re-tested against the real KEV cache: 13 hits on 10 packages (bash, sudo, git, git-lfs, openssl, libbrotli1, openssh-client, bind9-libs, bind9-host, bind9-dnsutils), no `*-common` hits.
- **NVD**: used for CVSS details for the top CVEs. Without a key, only Sable's cached NVD feed is used; a free key adds detail.

### 7.6 Australian sources

Curated guidance and contacts were checked on 24–25 December 2026 and stored in `sable/rules/australia.json`: ReportCyber and ACSC/ASD (<https://www.cyber.gov.au/>), IDCARE (1800 595 160, <https://www.idcare.org/contact>), Scamwatch (<https://scamwatch.gov.au/report-a-scam>), OAIC notifiable data breaches (<https://www.oaic.gov.au/privacy/notifiable-data-breaches/report-a-data-breach>), eSafety (<https://www.esafety.gov.au/report>), the Australian Cyber Security Hotline (1300 292 371), emergency 000, and state/territory police links for NSW, VIC, QLD, WA, SA, TAS, NT and ACT.

cyber.gov.au, scamwatch.gov.au and OAIC could not be fetched live from the sandbox (unreachable or 403), so the page does not poll them: it shows curated text with official links that open in a new tab. Privacy guidance covers 8 leaked data types: names, addresses, dates of birth, phone numbers, email addresses, loyalty card numbers, passwords and identity documents.

### 7.7 Test evidence (v2.1.0)

- `python3 -m sable.selftest`: 10/10 groups — AI Text Guard 34/34 attacks, 20/20 benign; AI Tool-Abuse Guard 17/17; Advanced Detection 43/43 attack, 7/7 benign (50/50); Scam & Voice 10/10 attack and 6/6 benign (16/16); Auto-Response 6/6 (includes block and unblock with guardrails); Evidence Chain 2/2; Australian Focus 7/7; AI Agent 5/5; Installed Software & CVE Matching 6/6; Hardening Auto-Fix 3/3.
- `python3 tools/smoke_v2.py`: 52/52 API checks on a throwaway server, including version 2.1.0, removed `/api/defence/*` and `/canary/*` routes returning 404, auto-response enforcement logged, evidence note + verify, block/unblock, ZIP bundle contents, agent watch with a real log file, a live OSV/KEV software scan, `/a4/` static assets, and checks that the served UI and data carry no Active Defence, honeypot, canary or strike-back copy.
- Browser run (Chromium, 1024 px and 820 px wide): all 16 pages and every tab (Alerts × 3, AI Shield × 6, Australia × 5) opened with zero console errors. Block, unblock, evidence note, chain verify and report draft were exercised from the UI. Theme switching (all six presets, saved in localStorage) was confirmed, as were the 72 px icon rail, the pill top bar and the mobile drawer with labels.
- Flux theme tokens: midnight blue default `#101624` panel, `#161e30` surface, `#6ea8ff`/`#8b7cf6` accents, 20 px card radius, 40 px hero pill, 60 %-soft borders; forest-night, ocean-deep, monochrome, nord-frost and terminal-green use the Flux palettes.
- Not tested here: Windows and macOS branches, real firewall rule changes without root, live local LLM polishing, key-gated feeds, and visual review on a real phone.

---

## 8. Round 3 (v2.2.0, 25 December 2026): desktop app and bug bounty hunter

**Desktop app.** `app.py` now opens a native window through `pywebview` (WebView2 on Windows 10/11, WKWebView on macOS, WebKitGTK on Linux) and serves the same Flux UI from the local Python server inside it. `sable/desktop.py` calls `server.start_server()` in a daemon thread, opens a window at `http://127.0.0.1:<port>/`, marks `/api/status` with `"mode": "desktop"` (the top-bar pill shows "Desktop app") and exits when the window closes. `--web` keeps plain server mode, `--no-browser` keeps the CLI/test mode used by `tools/smoke_v2.py`, and `start.bat` starts Sable silently with `pyw` / `pythonw` (no console window). For PyInstaller builds, `sable.util.default_data_dir()` keeps data in `%LOCALAPPDATA%\Sable\data` (or the OS user folder) instead of the temporary bundle; console-less runs log to `%LOCALAPPDATA%\Sable\sable.log`. `.github/workflows/build.yml` runs the tests, builds `Sable.exe` (`pyinstaller --onefile --windowed`) and a Linux binary, uploads both as artifacts, and attaches them to a GitHub release for tags `v*`. Both builds bundle the same `web/` and `sable/rules/` files; nothing is duplicated.

**Bug bounty finder.** New modules: `sable/bounty.py` (scope guard, policy-text analysis, HackerOne/Bugcrowd clients and normalisers, draft builder, manual import), `sable/bounty_hunter.py` (async fetcher, 13 checks, pure analysers, detection-rule overlay), `sable/bounty_store.py` (SQLite tables in `data/sable.db`: programs, runs, findings), `sable/bounty_service.py` (service, schedule tick, verification, self-test). HackerOne reads the Hacker API v1 (`/hackers/programs`, `/structured_scopes`, `/scope_exclusions`) when a username and token are saved, otherwise the public `arkadiyt/bounty-targets-data` mirror cached for 12 hours. Bugcrowd reads the Hacker API (`/v1/engagements`, `/scope`, `/brief`, US or EU region) when a token is saved, otherwise the public mirror and public program pages. Crowdstream (`https://bugcrowd.com/crowdstream.json`) shows recent public Bugcrowd disclosures. Tokens are stored in `data/sable.db`, masked in every response, and never returned in full.

| Check | What it looks for | Reused detection rules |
| --- | --- | --- |
| headers | Missing CSP, HSTS, X-Content-Type-Options, Referrer-Policy and others | — |
| clickjacking | No X-Frame-Options and no CSP frame-ancestors | — |
| cookies | Cookies without Secure, HttpOnly or SameSite | — |
| cors | Origin reflected with credentials, or wildcard with credentials | — |
| tls | Certificate expiry, weak protocol versions, hostname mismatch | — |
| exposed | `.env`, `.git/config`, backups, SQL dumps and config files (HTML fallback rejected, values redacted in evidence) | web_path_traversal |
| secrets | AWS, GitHub, Slack, Stripe, SendGrid keys and private keys in public JS (placeholders ignored) | — |
| redirect | Open redirect parameters with a probe host | — |
| listing | Directory listing pages | — |
| takeover | Dangling CNAMEs with provider fingerprints | — |
| default | Default panels and pages (Apache server-status, phpinfo, admin and install pages) | web_scanner_probe, web_auth_bypass |
| components | Outdated server and JS library versions with CVEs; CISA KEV hits raise severity | — |
| injection | Read-only error-based SQLi and reflected XSS probes | web_sqli, web_xss, web_scanner_probe |

Scope and safety rules:

- Wildcard assets cover subdomains only (not the apex), URL assets cover their path prefix, CIDR/IP and plain-domain assets match by host, and explicit exclusions always win. Exclusions are also parsed from "Out of scope" text in policies and asset instructions. Out-of-scope targets are refused with the reason; a scan with only refused targets returns HTTP 403.
- Rate limits are parsed from policy text (`N requests per second/minute`). A program with unknown rules, or with no policy text loaded (public mirror), is capped at 1 request per second. Automation-ban phrases ("automated scanning is not allowed", "no automated tools"...) set `automated_allowed=false` and block scans and verify with HTTP 409 and a note.
- The first scan of a program needs a stored one-time confirmation (`confirm: true`, tick box in the UI). The confirmation is kept when the scope is reloaded.
- Concurrency is an asyncio task pool with a per-host paced fetcher (token bucket), a request budget, a GET cache and scope-checked redirects.
- `web_login_bruteforce` and `web_ssrf` from the 43-rule set are deliberately excluded: no brute force, no SSRF, no exploitation, no strike-back, no DDoS, no spam, no data exfiltration.
- Findings are stored by fingerprint (re-scans dedupe and keep reported/dismissed status), listed with status open/verified/reported/dismissed, and verified in one click by re-running the single check. Drafts use HackerOne's Summary / Steps To Reproduce / Supporting Material / References / Impact structure and Bugcrowd's Priority / Description / Steps to Reproduce / Evidence / Impact / Remediation structure. Drafts are never submitted; there is no submit method.

### 8.1 Test evidence (v2.2.0)

- `python3 -m sable.selftest`: **11/11 groups** in 28.4 s. New group **Bug Bounty 51/51**: scope guard (wildcards, apex refusal, path prefixes, CIDR, exclusions from policy text, malformed targets), platform normalisers, reward and rate-limit parsing, automation-ban detection, both draft formats, 43-rule overlay, confirmation gate, automated-ban gate, a full 13-check hunter run against a local test server (11 checks fire there; TLS and takeover need live DNS/certificates), out-of-scope refusals, dedupe on re-scan, one-click verify, status change, request budget, schedule and the 1 req/s slow-mode cap.
- `python3 tools/smoke_v2.py`: **72/72** API checks (was 52). New checks: `/api/status` mode `server`, bounty overview (13 checks, 2 platforms, 43+ rules linked), import scope, scan blocked before confirmation (409), confirmation stored, scope-check allow/exclude/unlisted reasons, hunter run against a local lab (8 findings: exposed `.env`, outdated Apache 2.4.49 with CVEs, AWS key in JS, directory listing, server-status, missing headers, clickjacking, cookie flags), finding detail with both drafts, Bugcrowd draft endpoint, one-click verify, status update and counts, out-of-scope-only scan refused (403), automated-ban program blocked (409), schedule save/clear, programs list, Crowdstream endpoint, masked account settings; plus `/a5/` assets including `bounty.js`, Bug Bounty UI controls and no strike-back copy.
- Browser run (preview host, Chromium): Bug Bounty page loaded with **zero console errors**; fresh load showed 424 HackerOne + 296 Bugcrowd public programs from the real public lists. Real public scope loads worked without a token: HackerOne `airbnb` (26 in-scope, 9 out of scope, 10 targets, 3 rules) and Bugcrowd `twentyminuten` (7 in-scope, 16 out of scope, 7 targets). Crowdstream loaded live. In the UI: program pick, confirmation modal (unticked warning, then confirm), scope check (refused `staging.lab.example` with reason; allowed in-scope URL), full scan on a local lab (13 checks, 72 requests, 8 findings in 14.2 s), Verify now (still reproducible, 1 check, 12 requests), HackerOne and Bugcrowd drafts, Copy draft ("Copied to clipboard"), Mark reported, status filter and change, program search and platform filter. Settings → Bug bounty accounts saved a username and two tokens, showed them masked (`******2345`, `******8765`), never put the secret in the DOM, and cleared them again. Dashboard, Alerts, AI Shield, Advanced Detection, Australia, Research, Reports and Hardening all reloaded with no console errors; the top-bar pill stayed "Network exposed" in server mode and shows "Desktop app" only in desktop mode.
- Desktop checks: `python3 app.py --version` → `Sable 2.2.0`; `python3 app.py --desktop` without pywebview prints the install hint and exits 1; `--web`/`--no-browser` run the plain server (all tests above use that path). The pywebview window itself, `start.bat`, `Sable.exe`, the Linux binary and the GitHub Actions workflow were **not run** here (no GUI, no Windows, no push access).

---

## 9. Round 4 (v2.3.0, 25 December 2026): deep hunts and the OpenRouter agent swarm

**Deep hunts (depth over volume).** New module `sable/deep_hunt.py` (about 2,500 lines). The planner (`build_model`) reads the in-scope targets first and builds a target model: app pages, roles and accounts, objects and IDs (user, path id, tenant, order id), endpoints, API schema (OpenAPI paths with writable sensitive fields, GraphQL type names), auth and session hints, cloud and third-party pieces (internal hosts, signed URL parameters, JWTs in client code) and AI/LLM features (chat, RAG, tool and agent endpoints). `plan_hunts` turns that model into a coverage map of concrete tasks per flaw class. Five classes are defined in `CLASSES`: access control (IDOR, BOLA, BFLA, tenant and role crossing), business logic (price, quantity, coupon, refund, state skips, replay), API and cloud (mass assignment, excessive data exposure, GraphQL/REST auth gaps, rate-limit bypass, signed URL misuse, token audience, SSRF-adjacent boundary reads), AI/LLM (prompt injection reaching tools or data, unsafe tool calling, cross-user context leaks, system prompt and secret leaks, unsafe model output, RAG cross-tenant leaks, agent permission gaps) and chains (small flaws combined into impact).

Every probe is a read-only GET wrapped in a scope check before the shared `Fetcher` sends it, so the scope guard, the one-time confirmation, the automated-scanning ban gate, the program rate limit (HARD_LIMITS maximum 5 req/s) and the request budget apply unchanged. Each hunt posts leads with a reproduction chain (exact requests in order, what the tester holds, expected vs actual, impact, "why this matters", confidence, and a spec of the checks). `run_deep` replays every chain with fresh requests (`use_cache=False`); leads that do not reproduce are dropped (`rejected`), the rest are ranked by impact score (severity x confidence x class weight, plus chain length). `build_chains` builds rule-based multi-step chains (enumeration escalation, schema + role, JWT + admin, AI trust chain) and each chain is tested with real requests before it is kept. Deep findings are stored in the same findings table with `check_id` `deep:<class>`, status `verified`, and the chain in `meta`; `POST /api/bounty/finding/<id>/verify` re-runs the chain's checks. `bounty.build_draft` adds Reproduction Chain, Expected vs Actual and Why this matters sections to the HackerOne and Bugcrowd drafts when the chain is present; legacy findings keep the old draft. The local lab (`deep_hunt.lab_handler()`) is a seeded test server with deliberate bugs in all classes.

**OpenRouter client.** `sable/openrouter.py`: base URL `https://openrouter.ai/api/v1` (overridable with `SABLE_OPENROUTER_BASE` for tests), `GET /models` parsed into free and paid models (free = prompt and completion price zero, free first) and cached for 12 hours in `data/cache/openrouter_models.json`, `POST /chat/completions` with a single-flight lock, a queue and retry: HTTP 429 honours `Retry-After` (capped at 60 s) or `retry_after_seconds`, else exponential backoff (base 2, cap 45 s); 5xx and network errors retry; 401/402/404 fail at once. `extract_json()` parses model output tolerantly.

**Agent swarm.** `sable/swarm.py`: `SwarmService` with nine roles (`AGENTS`): planner, recon, access hunter, logic hunter, chain builder, API and cloud hunter, AI/LLM hunter, verifier and report writer. One run: recon builds the target model, the planner builds the coverage map and asks the LLM (when a key and model are set) for extra areas, duplicates are skipped and out-of-scope areas are refused and counted (`refused_areas`), then the loop serves the shared queue (priority: report, verify, chain when the queue is empty, then tasks). Leads are deduped by (flaw class, normalised endpoint, kind), every attempt is recorded in the tried memory, leads move claimed -> verified / rejected / chained on the shared board, the chain builder combines leads into chains, the verifier re-runs the reproduction with fresh requests and optionally asks the LLM whether it looks like a false positive, and the report writer prepares both drafts. The stop rule is coverage of the planner's map: the run ends with "Coverage complete: X/Y planned areas checked; queue empty." Budget exhaustion or Stop keeps partial results. LLM failures are tolerated: after two consecutive failures or an auth/credit/model error the LLM is disabled for the run and the rule-based agents finish it; without a key the swarm runs fully rule-based. Verified findings are saved through `bounty.bstore.upsert_finding` with status `verified` and `meta.verified_by = "swarm verifier"`; nothing is submitted.

**Server, settings and UI.** `sable/server.py` adds `POST /api/bounty/plan`, `POST /api/bounty/deep-scan`, `POST /api/swarm/start|pause|resume|stop|schedule`, `GET /api/swarm/overview|status|models`, and `settings_public()` gains an `openrouter` section (`key.configured/masked/from_env/saved`, `model`, `model_locked`, `base`). `POST /api/settings` accepts `openrouter_key` (must start with `sk-or-`), `clear_openrouter_key` and `openrouter_model` (safe id regex); the key is stored in `data/sable.db`, masked in every response and only sent to OpenRouter. The swarm schedule tick runs in the server background loop (45 s) and starts an `auto` run when due. UI: `web/bounty.js` gains a **Deep hunt** tab (flaw class chips, Map target, Run deep hunt, target model card, ranked finding cards with reproduction chains, tester holds, expected vs actual, impact, Draft and Verify) and a **Swarm** tab (`web/swarm.js`: status, model/LLM chips, Start/Pause/Resume/Stop, schedule select, planner map coverage bar with per-class chips, request budget, 429 retries, planner LLM areas and refused areas, nine agent cards with live status, verified findings, lead board, queue and swarm log; polling every 1.5 s while running, 5 s when idle). The finding modal shows the reproduction chain and the draft carries it. `web/more.js` adds the Settings **OpenRouter (agent swarm)** card (key input, Clear, model select with free and paid optgroups and "Auto: first free model", Load models, Save). Static assets moved to `/a6/`; `web/v2.css` adds chain, agent card and coverage styles.

### 9.1 Test evidence (v2.3.0)

- `python3 -m sable.selftest`: **13/13 groups** in 71.3 s (was 11/11 in 28.4 s). New groups: **Deep hunt 59/59** in 19.6 s — 30 reproducible findings across access 4, logic 5, API/cloud 9, AI/LLM 7, chains 5; 43 hunt + 48 verify requests; 22/22 planned areas covered; planner model fields; every finding has a chain, tester holds, expected vs actual, impact, confidence, score; non-reproducible leads dropped; ranking by impact; scope guard and gates. **Agent swarm 56/56** in 20.6 s — gates (confirmation, automated-scan ban, wildcard-only refusal); model list free-first with paid listed and auto pick; key masked; full run on the local lab with the mock OpenRouter: **31 verified findings, 5 chains, 90 LLM calls (92 attempts, 2 rate limits retried), 23/23 planned areas, 93 requests**; planner LLM area added, duplicate skipped, out-of-scope area refused and never tried; tried memory dedupe, no duplicate leads, all nine roles active, lead handoff verified/rejected/chained, drafts for every finding, findings open/verified only; schedule tick (stubbed start), pause/resume, second run stopped by the user; 429 retry check. All 11 earlier groups still pass.
- `python3 tools/smoke_v2.py`: **100/100** API checks (was 72/72), in about 3.5 minutes. New checks: version 2.3.0 on status, detection rules and research; deep lab import, deep plan and deep hunt blocked before confirmation (409), confirmation stored, target model built (app, roles, objects, endpoints, API schema, auth, cloud, AI), automated-scan ban blocks deep hunt (409), deep hunt covers all five classes (30 findings incl. 5 chains), every finding has a chain with tester holds, expected vs actual, impact, why, confidence and score, coverage complete with out-of-scope target refused by the scope guard, deep draft has Reproduction Chain / Expected vs Actual / Why this matters in HackerOne and Bugcrowd formats, one-click verify reproduces the chain; swarm overview with 9 roles and schedule options; OpenRouter key prefix enforced (400), model list empty before load then loaded from the mock OpenRouter (2 free + 1 paid, free first, auto picks a free model), key saved locally and masked in settings/status/overview and never echoed, schedule save/clear, swarm start picks the free model, run finishes on coverage (23/23, 31 verified findings, 5 chains, 5/5 classes), LLM calls with 2 x 429 retried and free model only, planner LLM area added and out-of-scope area refused and never tried, tried memory/dedupe/lead handoff/all roles active, within budget, finding saved as verified with verifier note and both drafts, all findings open or verified (nothing submitted), pause/resume/stop; `/a6/` assets including `swarm.js`, Deep hunt and swarm UI text, no strike-back copy; full self-test API ok with 13 groups.
- Browser run (preview host, Chromium, desktop width): Bug Bounty page loaded with **zero Sable console errors**. Deep hunt tab on a local deep lab imported as a custom program: **Map target** built the model card (18 endpoints, roles, API schema, GraphQL, writable fields, internal host, signed URL, JWT, AI features, objects and IDs, 22 planned areas); **Run deep hunt** returned 30 findings in 44.5 s on the preview server, first finding (CRITICAL chain) with chain steps, why, confidence, impact score; the finding modal showed all 7 chain steps with expected/actual fields and the draft; **Verify** re-ran the finding (status VERIFIED); the expanded list shows request, response and note per step. Settings -> OpenRouter card: **Load models** listed 2 free and 1 paid mock models with "Auto: first free model (mock/free-lab)", a key saved showed KEY SAVED, a Clear button, a masked placeholder `******wkey`, and the full key was not in the DOM or input value. **Open Swarm** jumped to the Swarm tab: a live run showed RUNNING, `OpenRouter: mock/free-lab`, Pause/Stop, the coverage bar and per-class chips, requests, queue, LLM calls, "429 retries 2", "Planner LLM areas 1", "Refused outside scope 1" and agent cards updating; it finished with "Coverage complete: 23/23 planned areas checked; queue empty.", **31 verified findings, 5 chains, 90 LLM calls, 2 rate limits retried, 93 requests**. Schedule set to every hour and back to Off; Pause -> paused (button becomes Resume) -> Resume -> running -> Stop -> stopped ("Stopped by you. Partial results are kept."); a second full run ended done with 31 findings and 9 active agent cards. The browser test used a local mock OpenRouter and a local deep lab; after it the test data was removed from `data/sable.db` (720 synced public programs, 0 findings, no saved key).
- Not tested here: a live OpenRouter key (no real key in this sandbox; the client was exercised against a mock that copies the OpenRouter API shape and returns real 429 responses); the Windows `Sable.exe`, the Linux binary and the desktop window path; GitHub push and release (code is local only).
