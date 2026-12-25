# Sable — Local Security Desk

Sable is a local-first security desk. It runs on your own computer and opens in your browser. It guards AI use (prompt injection, scams, phishing links, AI tool abuse), checks your device, logs, installed software, code, network and files, blocks bad IPs, keeps a hash-chained evidence log with a report draft, gives Australian scam and breach help, and shows a live picture of threats from free public feeds. It is white-hat software: it does not attack anything.

- **Version:** 2.1.0
- **Default address:** <http://127.0.0.1:8765/> (this computer only)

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
| Endpoint, Code Scan, Network, File Triage, Hardening | Device check, log analysis, secret and dependency scan, socket and pcap analysis, file checks, hardening checklists |
| Reports, Research, Settings | PDF/Markdown report export, research notes, feed keys and local AI helper |

## Run on Windows

1. Install Python 3.10 or newer: <https://www.python.org/downloads/>. Tick **Add python.exe to PATH**.
2. Put this folder somewhere easy, for example `C:\Users\<you>\sable`.
3. Start Sable:
   - Double-click **`start.bat`**, or
   - Open PowerShell in the folder and run `py app.py` (or `python app.py`).
4. Your browser opens <http://127.0.0.1:8765/>. If it does not, type that address yourself.
5. Keep the terminal window open. Press **Ctrl+C** to stop Sable.

## Run on Linux

1. Check Python: `python3 --version` (3.10 or newer). If it is missing: `sudo apt install python3` (Debian/Ubuntu).
2. Get the code and start Sable:
   ```bash
   git clone https://github.com/randomcoder789/sable.git
   cd sable
   ./start.sh          # or: python3 app.py
   ```
3. Open <http://127.0.0.1:8765/>. Press **Ctrl+C** in the terminal to stop Sable.

macOS works the same way with `python3 app.py`.

### Options

| Option | Effect |
| --- | --- |
| `--port 9000` | Use another port (default 8765) |
| `--no-browser` | Do not open a browser window |
| `--data-dir PATH` | Keep the database, evidence log and cache in another folder |
| `--host 0.0.0.0` | Let other devices on your network reach Sable (no login; trusted networks only) |

## What it needs

- **Python 3.10 or newer.** Standard library only: no `pip install`, no Node, no database server.
- **A modern web browser.**
- **Internet access (optional).** Public threat feeds (CISA KEV, OpenPhish, SANS ISC, NVD, security news) refresh in the background and are cached. Without internet, Sable uses the last cached data. Optional free API keys (abuse.ch, AlienVault OTX, NVD) add more feeds.
- **A local AI model (optional).** Ollama or LM Studio on localhost/LAN can polish explanations. Everything works without it.
- **No administrator/root rights needed.** Without them some hardening checks show "unknown" and blocking adds the IP to Sable's blocklist without a firewall rule.

## Tests

```bash
python3 -m sable.selftest     # module self-tests
python3 tools/smoke_v2.py     # API smoke test (starts its own server on port 3111)
```

## More

Research notes, sources and design decisions: [RESEARCH.md](RESEARCH.md).
