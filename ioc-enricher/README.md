# IOC Enrichment Tool

A Cyber Threat Intelligence platform that queries **VirusTotal**, **AbuseIPDB**, **Shodan**, and **AlienVault OTX** in parallel and produces a formatted report — available both as a **web app** and a **CLI tool**.

---

## Docker Quick Start ← start here

```bash
# 1. Clone / enter the project
cd ioc-enricher

# 2. Copy the example env file and fill in your API keys
cp .env.example .env
#    (edit .env — leave keys blank to skip individual sources)

# 3. Launch
docker-compose up

# 4. Open your browser
#    http://localhost:8000
```

> **No API keys?**  Run in demo mode with realistic mock data — no keys required:
>
> ```bash
> MOCK_MODE=true docker-compose up
> ```

---

## Project Structure

```
ioc-enricher/
├── api.py                    # FastAPI web app (POST /analyze, GET /health)
├── main.py                   # CLI entry point (python main.py --ioc ...)
├── integrations/
│   ├── virustotal.py         # VirusTotal v3 (IP + hash)
│   ├── abuseipdb.py          # AbuseIPDB v2 (IP only)
│   ├── shodan.py             # Shodan REST API (IP only)
│   └── otx.py                # AlienVault OTX (IP + hash)
├── utils/
│   ├── ioc_detector.py       # Auto-detect IOC type from format
│   ├── models.py             # Shared APIResult dataclass
│   └── report_builder.py     # Terminal (rich) + markdown output
├── static/
│   └── index.html            # Dark-themed single-page frontend
├── reports/                  # Generated markdown reports (host-mounted)
├── Dockerfile
├── docker-compose.yml
├── .dockerignore
├── .env.example
├── requirements.txt
└── README.md
```

---

## API Keys

Copy `.env.example` to `.env` and fill in the keys you have. Any missing key causes that source to be skipped — the tool always runs and reports on the sources it can reach.

| Variable | Source | IOC types | Free tier |
|----------|--------|-----------|-----------|
| `VIRUSTOTAL_API_KEY` | [virustotal.com/gui/my-apikey](https://www.virustotal.com/gui/my-apikey) | IPv4, MD5, SHA1, SHA256 | 4 req/min, 500/day |
| `ABUSEIPDB_API_KEY` | [abuseipdb.com/account/api](https://www.abuseipdb.com/account/api) | IPv4 only | 1,000 req/day |
| `SHODAN_API_KEY` | [account.shodan.io](https://account.shodan.io/) | IPv4 only | Limited; paid plan for full data |
| `OTX_API_KEY` | [otx.alienvault.com/api](https://otx.alienvault.com/api) | IPv4, MD5, SHA1, SHA256 | Free; key improves rate limits |

---

## Web App (Docker)

### Environment variables

| Variable | Default | Description |
|----------|---------|-------------|
| `MOCK_MODE` | `false` | Return mock data — no real API calls |
| `VIRUSTOTAL_API_KEY` | — | From `.env` via env_file |
| `ABUSEIPDB_API_KEY` | — | From `.env` via env_file |
| `SHODAN_API_KEY` | — | From `.env` via env_file |
| `OTX_API_KEY` | — | From `.env` via env_file |

### API endpoints

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/` | Serves the single-page UI |
| `GET` | `/health` | Returns `{"status":"ok","mock_mode":...}` |
| `POST` | `/analyze` | Accepts `{"ioc":"..."}` — returns structured JSON report |

### Ports & volumes

- App exposed on **port 8000** (host → container)
- `./reports` is bind-mounted so markdown reports survive container restarts

---

## CLI Tool

The original CLI entry point still works independently of Docker:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # add your keys

# Live queries (keys in .env)
python main.py --ioc 8.8.8.8
python main.py --ioc d41d8cd98f00b204e9800998ecf8427e

# Demo mode — no keys needed
python main.py --ioc 185.220.101.34 --mock
python main.py --ioc e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 --mock

# Skip markdown file export
python main.py --ioc 1.1.1.1 --no-export
```

### CLI flags

| Flag | Description |
|------|-------------|
| `--ioc VALUE` | IOC to investigate (required) |
| `--mock` | Return realistic mock data — no API keys needed |
| `--no-export` | Print to terminal only; skip the `.md` file |
| `--output-dir DIR` | Report directory (default: `reports/`) |
| `--env-file FILE` | Path to `.env` file (default: `.env`) |

---

## Example Runs

### Example 1 — Suspicious IP (mock mode, web UI)

```
POST /analyze  {"ioc": "185.220.101.34"}  (MOCK_MODE=true)
```

Returns a **SUSPICIOUS** verdict: VirusTotal shows 3/89 detections, AbuseIPDB confidence 45%, Shodan detects Tor port 9050, OTX finds 5 pulses (Mirai, Gafgyt families).

---

### Example 2 — Malicious hash (mock mode)

```bash
python main.py --ioc e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 --mock
```

Returns **MALICIOUS**: 52/77 VT detections (`unpacked_ransom.exe`, Win32 EXE), 12 OTX pulses (LockBit 3.0, Conti). AbuseIPDB and Shodan auto-skip (IP-only sources).

---

### Example 3 — Live IP with real keys

```bash
python main.py --ioc 1.1.1.1
```

All four sources queried in parallel. Report saved to `reports/report_1.1.1.1_<timestamp>.md`.

---

## Verdict Logic

| Source | SUSPICIOUS | MALICIOUS |
|--------|-----------|-----------|
| VirusTotal | ≥ 1 engine detection | ≥ 5 engine detections |
| AbuseIPDB | confidence ≥ 25% | confidence ≥ 75% |
| OTX | ≥ 3 pulses | ≥ 10 pulses |
| Shodan | suspicious port in known backdoor set | ≥ 1 CVE found |

**Final verdict:** MALICIOUS if any source says MALICIOUS; SUSPICIOUS if any says SUSPICIOUS; BENIGN otherwise.

---

## Error Handling

- **HTTP 429** (rate limit): caught per-source, reported in the UI — other sources continue
- **Missing API key**: source skipped with a clear note in the report
- **Network timeout**: 30-second per-source timeout; failure isolated to that source
- **Invalid IOC format**: rejected with a clear error before any network call

---

## License

MIT
