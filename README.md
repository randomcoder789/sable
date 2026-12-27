# Sable — Local Security Desk

Sable is a local-first security desk. It runs on your own computer as a desktop app (a native window, no browser tab and no console window) or as a plain local web server. It guards AI use (prompt injection, scams, phishing links, AI tool abuse), checks your device, logs, installed software, code, network and files, blocks bad IPs, keeps a hash-chained evidence log with a report draft, gives Australian scam and breach help, shows a live threat picture from free public feeds, and hunts bugs on HackerOne and Bugcrowd programs that you are allowed to test. Sable 2.3.0 adds deep hunts that reason about a target and prove each finding with a reproduction chain, and an OpenRouter agent swarm where nine agents share one board and coordinate. It is white-hat software: it does not attack anything.

- **Version:** 2.3.0
- **Default address:** <http://127.0.0.1:8765/> (this computer only; used inside the desktop window or in server mode)

## Windows app (Sable.exe)

1. Open the [Releases page](https://github.com/randomcoder789/sable/releases) and download **Sable.exe** (tag `v2.3.0`).
2. Double-click **Sable.exe**. Sable starts its local server (this computer only) and opens the UI in your default browser. No Python, no terminal and no admin rights are needed.
3. Data (database, evidence log, cache, `sable.log`) is kept in `%LOCALAPPDATA%\Sable\data`.
4. The OpenRouter, HackerOne and Bugcrowd keys saved in **Settings** go to the Windows Credential Manager (`Sable:openrouter_key`, `Sable:hackerone_token`, `Sable:bugcrowd_token`), never into the database. If the Credential Manager cannot be used, Sable falls back to `%LOCALAPPDATA%\Sable\data\secrets.json`, readable only by your Windows user.
5. Double-click **Sable.exe** again to reopen the page in your browser. To stop the local server, end **Sable.exe** in Task Manager (or sign out of Windows).
6. Windows may show a SmartScreen prompt ("Windows protected your PC") because the file is not code-signed. Choose **More info → Run anyway**.

Sable.exe is built on Windows with PyInstaller by the **Build desktop app** workflow (Actions → Build desktop app → Run workflow, then download the `Sable-Windows` artifact). To build it yourself on Windows:

```bat
pip install pyinstaller
pyinstaller --noconfirm --clean --onefile --windowed --name Sable --add-data "web;web" --add-data "sable/rules;sable/rules" app.py
```

For the native desktop window instead of a browser tab, run from source: `pip install -r requirements-desktop.txt` then `start.bat`. The window uses **pywebview**: the built-in WebView2 on Windows 10/11, WKWebView on macOS and WebKitGTK on Linux. It loads the same local Python server and the same UI files (`web/`).

## Run from source (any OS)

1. Install Python 3.10 or newer (Windows: tick **Add python.exe to PATH**).
2. Get the code and start Sable:
   ```bash
   git clone https://github.com/randomcoder789/sable.git
   cd sable
   pip install -r requirements-desktop.txt   # optional: adds the desktop window
   python3 app.py                            # desktop window if pywebview is installed, else plain server + browser
   ```
3. Linux desktop window needs WebKitGTK: `sudo apt install python3-gi gir1.2-webkit2-4.1`. Plain server mode also works: `./start.sh --web`.

### Options

| Option | Effect |
| --- | --- |
| `--web` | Plain local web server in your browser (no desktop window) |
| `--desktop` | Force the desktop window (error if pywebview is missing) |
| `--no-browser` | No window and no browser (server only; used by tests) |
| `--port 9000` | Use another port (default 8765) |
| `--data-dir PATH` | Keep the database, evidence log and cache in another folder |
| `--host 0.0.0.0` | Let other devices on your network reach Sable (no login; trusted networks only) |

## Bug Bounty (HackerOne and Bugcrowd)

Open **Bug Bounty** in the left menu.

- **Connect HackerOne (and Bugcrowd).** Go to **Settings → Bug bounty accounts**. For HackerOne, enter your username and an API token from <https://hackerone.com/settings/api_token/edit>. The token is stored in the OS key store (Windows Credential Manager on Windows; a private file in the data folder when no OS key store is available), never in the database. It is used only for read requests and masked after saving. Bugcrowd's Hacker API token (US or EU region) is optional. Without a token, Sable uses public program lists, public scope pages and Bugcrowd Crowdstream.
- **Pick a program and load its scope.** Sync the program list, pick a program, press **Load scope**. Sable shows in-scope assets, out-of-scope exclusions, rules, policy text, rate limits and reward range. Custom programs (your own lab) can be imported as JSON.
- **Scope guard.** Every request target is checked against the program scope first: wildcards cover subdomains only, URL assets cover their path, exclusions win over inclusions. Out-of-scope targets are refused with the reason. Programs that ban automated scanning are blocked with a note. Sable keeps to the program rate limit (or 1 request per second when the rules or the policy text are not loaded).
- **One-time confirmation.** The first scan of a program needs a tick-box confirmation that you are allowed to test it. Sable never scans without it.
- **Hunter.** 13 read-only checks: security headers, clickjacking, cookie flags, CORS, TLS and certificates, exposed files, secrets in public JS, open redirects, directory listing, subdomain takeover hints, default pages and panels, outdated components with known CVEs (CISA KEV + the 43 Advanced Detection rules), and read-only injection probes. Runs on demand or on a schedule (every 15 minutes to daily).
- **Drafts and findings.** Every finding is stored with a status (open, verified, reported, dismissed). **Verify** re-runs the single check for that finding. **Draft** shows a ready-to-copy report in HackerOne or Bugcrowd format. Drafts are never submitted; you paste them into the platform yourself.

### Deep hunts (depth over volume)

Open the **Deep hunt** tab on the Bug Bounty page.

- **Planner first.** **Map target** builds a model of the app before any probing: what the app is, its roles and accounts, its objects and IDs, its endpoints and API schema (OpenAPI, GraphQL), its auth and session model, its cloud and third-party pieces (internal hosts, signed URLs, JWTs in client code) and any AI/LLM features. The planner turns that model into a coverage map of hunt areas.
- **One hunt per flaw class.** Access control (IDOR, BOLA, BFLA, tenant and role crossing), business logic (price, quantity, coupon, refund, state skips, replay), API and cloud (mass assignment, excessive data exposure, GraphQL/REST auth gaps, rate-limit bypass, signed URL misuse, token audience, SSRF-adjacent boundary checks), AI/LLM (prompt injection that reaches tools or data, unsafe tool calling, cross-user context leaks, system prompt and secret leaks, unsafe model output, RAG cross-tenant leaks, agent permission gaps) and multi-step chains (small flaws combined into real impact).
- **Every finding has a chain.** A reproduction chain lists the exact requests in order, what the tester holds (two accounts of the same role, two roles, or no account), expected vs actual, and the impact. Each chain is replayed with fresh requests before it is kept; anything that does not reproduce is dropped. **No chain, no finding.**
- **Ranked by impact.** Findings carry a short "why this matters", a confidence level and an impact score (severity x confidence x class weight, plus chain length). They are listed by impact, not by count.
- **Same gates, read-only.** Deep hunts pass through the scope guard, the one-time confirmation and the automated-scanning ban check. Every request is a read-only GET inside the program rate limit and the request budget. No strike-back, no DDoS, no brute force, no spam, no data exfiltration, no writes.
- **Drafts.** Deep findings get the chain inside the HackerOne and Bugcrowd drafts (Reproduction Chain, Expected vs Actual, Why this matters). Drafts are never submitted.

### OpenRouter agent swarm

Open the **Swarm** tab on the Bug Bounty page. Setup: **Settings → OpenRouter (agent swarm)**.

1. Make a key at <https://openrouter.ai/keys> and paste it into **Settings → OpenRouter (agent swarm)**. The key is stored in the OS key store (Windows Credential Manager on Windows), never in the database. It is masked in every response and sent only to OpenRouter.
2. Press **Load models** to fetch the model list from OpenRouter. The list is sorted free models first. Leave **Base model** on *Auto: first free model* to use the first free model, or pick any model. There is no spend cap: a paid model bills your OpenRouter account.
3. Press **Save OpenRouter**. Environment options: `SABLE_OPENROUTER_KEY` (or `OPENROUTER_API_KEY`) and `SABLE_OPENROUTER_MODEL`.
4. Go to **Bug Bounty → Swarm** and press **Start swarm**. Without a key the swarm still runs with its built-in rule-based agents.

How the swarm works:

- **Nine roles.** Planner (maps the app and decides where to dig), recon, access-control hunter, business-logic hunter, chain builder, API/cloud hunter, AI/LLM hunter, verifier (tries to prove and break each finding) and report writer (HackerOne and Bugcrowd drafts).
- **Real coordination.** One shared finding board: agents post leads, the chain builder combines leads into chains, the verifier checks each claimed finding with fresh requests, and the report writer turns verified ones into drafts. A shared queue and tried memory stop duplicate work: leads are deduped by target, endpoint and flaw class. Leads move claimed -> verified / rejected / chained.
- **Stop rule.** A run stops on **coverage of the planner's map** (every planned area checked and the queue empty), not on a raw finding count. Budget exhaustion or Stop keeps the partial results.
- **Free-tier limits.** HTTP 429 answers are retried with backoff (Retry-After respected) through a queue, so a run survives rate limits. If the LLM keeps failing, the agents fall back to built-in reasoning and the run continues.
- **Same gates for every agent.** Every agent inherits the scope guard, the request budget and the program rate limit. An area suggested by the planner that is out of scope is refused and never requested. Nothing is submitted automatically.
- **On demand and on schedule.** Start, Pause, Resume and Stop buttons, plus a schedule (every 15 minutes to daily) that re-runs the swarm for the chosen program. The panel shows each agent, what it is doing now, planner map coverage, the lead board, verified findings and the swarm log.

Sable never does on this page: no strike-back, no DDoS, no brute force against live targets, no spam, no data exfiltration, no exploitation.

## What it is

| Page | What it does |
| --- | --- |
| Dashboard | Security posture, active alerts, AI Guard counts, threat pulse |
| Threat Map | Live incidents and attack sources on a world map |
| Alerts | Alerts list, **Auto-response** (rules, blocklist, quarantine) and **Evidence** (hash-chained log, ZIP bundle, report draft) |
| AI Shield | LLM firewall, phishing check, scam and voice-clone check, tool-abuse guard, AI-text and image markers |
| AI Agent | Reads open alerts and watched log files, writes a short briefing (offline; optional local model) |
| Advanced Detection | 43 rules for data theft, ransomware, credential, web, insider and supply-chain attacks |
| Installed Software | Matches installed packages against CISA KEV, OSV.dev and NVD |
| Australia | ReportCyber, IDCARE, Scamwatch, state police and leaked-data privacy steps |
| Bug Bounty | Program scope, scope guard, read-only auto hunter, deep hunts with reproduction chains, OpenRouter agent swarm, draft reports and findings for HackerOne and Bugcrowd |
| Endpoint, Code Scan, Network, File Triage, Hardening | Device check, log analysis, secret and dependency scan, socket and pcap analysis, file checks, hardening checklists |
| Reports, Research, Settings | PDF/Markdown report export, research notes, feed keys, local AI helper, bug bounty accounts, OpenRouter key and model |

## What it needs

- **Python 3.10 or newer.** Standard library only. `pywebview` is optional and adds the desktop window.
- **A modern browser engine.** The desktop window uses WebView2 (built into Windows 10/11). Plain server mode uses your browser.
- **Internet access (optional).** Public threat feeds (CISA KEV, OpenPhish, SANS ISC, NVD, security news) refresh in the background and are cached. Without internet, Sable uses the last cached data. Optional free API keys (abuse.ch, AlienVault OTX, NVD) add more feeds.
- **A local AI model (optional).** Ollama or LM Studio on localhost/LAN can polish explanations. Everything works without it.
- **An OpenRouter key (optional).** A free key from <https://openrouter.ai/keys> lets the agent swarm use OpenRouter models. The swarm and all other features work without it.
- **No administrator/root rights needed.**

## Windows build (GitHub Actions)

`.github/workflows/build.yml` runs on every push and pull request, and on tags `v*`:

- **test** — `python -m sable.selftest` and `python tools/smoke_v2.py` on Linux.
- **build-windows** — PyInstaller `--onefile --windowed` build of `Sable.exe` on `windows-latest` (standard library only; opens in your default browser). The job then starts the built `Sable.exe` on the Windows runner and checks the version, the web UI, the default data folder `%LOCALAPPDATA%\Sable\data`, and that saved keys go to the Windows Credential Manager and not into the database. The exe is uploaded as the `Sable-Windows` artifact.
- **release** — on a `v*` tag, `Sable.exe` is attached to the GitHub release.

The web UI (`web/`) and rule files (`sable/rules/`) are bundled into the exe.

## Tests

```bash
python3 -m sable.selftest     # 13 self-test groups (includes Bug Bounty, deep hunts and the swarm on a local test server)
python3 tools/smoke_v2.py     # API smoke test (starts its own server on port 3111)
```

## More

Research notes, sources and design decisions: [RESEARCH.md](RESEARCH.md).
