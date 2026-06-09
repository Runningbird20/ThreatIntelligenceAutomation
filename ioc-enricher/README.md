# IOC Enrichment Tool

A command-line Cyber Threat Intelligence tool that queries **VirusTotal**, **AbuseIPDB**, **Shodan**, and **AlienVault OTX** in parallel and produces a colour-coded, analyst-ready terminal report and a clean markdown export.

---

## Features

| Feature | Detail |
|---------|--------|
| Auto IOC detection | IPv4, MD5, SHA1, SHA256 — detected automatically |
| Parallel queries | All APIs queried concurrently via `asyncio` + `aiohttp` |
| Graceful degradation | Missing API keys are noted; the tool never crashes |
| Rich terminal output | Colour-coded panels, tables, and a final verdict banner |
| Markdown export | Saved to `reports/report_{ioc}_{timestamp}.md` |
| Mock / offline mode | `--mock` flag — full demo with no keys required |
| Verdict logic | BENIGN / SUSPICIOUS / MALICIOUS from aggregated signals |

---

## Project Structure

```
ioc-enricher/
├── main.py                   # Entry point (argparse + asyncio orchestration)
├── integrations/
│   ├── virustotal.py         # VirusTotal v3 API (IP + hash)
│   ├── abuseipdb.py          # AbuseIPDB v2 API (IP only)
│   ├── shodan.py             # Shodan REST API (IP only)
│   └── otx.py                # AlienVault OTX API (IP + hash)
├── utils/
│   ├── ioc_detector.py       # Regex-based IOC type detection
│   ├── models.py             # Shared APIResult dataclass
│   └── report_builder.py     # Terminal (rich) + markdown output
├── reports/                  # Generated markdown reports land here
├── .env.example              # Template for API keys
├── requirements.txt
└── README.md
```

---

## Setup

### 1. Clone / navigate to the project

```bash
cd ioc-enricher
```

### 2. Create a virtual environment (recommended)

```bash
python3 -m venv .venv
source .venv/bin/activate      # macOS / Linux
.venv\Scripts\activate         # Windows
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Configure API keys

```bash
cp .env.example .env
```

Edit `.env` and add your keys. You only need to fill in the sources you want to use — the tool skips any source whose key is missing.

---

## Obtaining API Keys

| Source | Free Tier | Link |
|--------|-----------|------|
| **VirusTotal** | 4 req/min, 500/day | https://www.virustotal.com/gui/my-apikey |
| **AbuseIPDB** | 1,000 req/day | https://www.abuseipdb.com/account/api |
| **Shodan** | Limited (requires plan for full data) | https://account.shodan.io/ |
| **AlienVault OTX** | Unlimited (key optional but improves rate limits) | https://otx.alienvault.com/api |

---

## Usage

```
python main.py --ioc <IP_OR_HASH> [options]

Options:
  --ioc VALUE       IPv4 address or MD5/SHA1/SHA256 hash (required)
  --mock            Use realistic fake data — no API keys needed
  --no-export       Skip markdown file export
  --output-dir DIR  Report output directory (default: reports/)
  --env-file FILE   Path to .env file (default: .env)
```

---

## Example Runs

### Example 1 — Suspicious IP (mock mode)

```bash
python main.py --ioc 185.220.101.34 --mock
```

**Terminal output:**

```
Querying IPv4 185.220.101.34 (MOCK MODE)

╭─────────────────── IOC Enrichment Report ────────────────────╮
│  IOC        185.220.101.34                                    │
│  Type       IPv4                                              │
│  Scan Time  2026-06-08 14:23:45 UTC                          │
╰──────────────────────────────────────────────────────────────╯

╭─────────────────────── VirusTotal ──────────────────────────╮
│  Detection ratio   3/89 engines                              │
│  Country           RU                                        │
│  AS Owner          FranTech Solutions                        │
│  Network           185.220.0.0/15                            │
│  Verdict: SUSPICIOUS                                         │
╰─────────────────────────────────────────────────────────────╯

╭────────────────────── AbuseIPDB ────────────────────────────╮
│  Confidence score  45%                                       │
│  ISP               FranTech Solutions                        │
│  Total reports     847                                       │
│  Tor exit node     True                                      │
│  Verdict: SUSPICIOUS                                         │
╰─────────────────────────────────────────────────────────────╯

...

╭─────────────────── Final Assessment ────────────────────────╮
│   SUSPICIOUS                                                 │
│                                                              │
│  Suspicious indicators detected:                             │
│  VirusTotal (3/89 engines), AbuseIPDB (Confidence: 45%),    │
│  AlienVault OTX (5 pulses found)                             │
╰─────────────────────────────────────────────────────────────╯

Report saved → reports/report_185.220.101.34_20260608_142345.md
```

---

### Example 2 — Malicious hash (mock mode)

```bash
python main.py --ioc e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855 --mock
```

The hash mock returns a **ransomware sample** with 52/77 VT detections and 12 OTX pulses — triggering a **MALICIOUS** final verdict. AbuseIPDB and Shodan are automatically skipped (hash IOC, IP-only sources).

---

### Example 3 — Live IP with real keys

```bash
# Ensure .env is populated, then:
python main.py --ioc 1.1.1.1
```

All four sources are queried in parallel. The report is exported to `reports/report_1.1.1.1_<timestamp>.md`.

---

### Example 4 — No markdown export

```bash
python main.py --ioc 8.8.8.8 --mock --no-export
```

Runs and prints to the terminal only; no file is written.

---

## Verdict Logic

| Signal | SUSPICIOUS threshold | MALICIOUS threshold |
|--------|---------------------|---------------------|
| VirusTotal detections | ≥ 1 engine | ≥ 5 engines |
| AbuseIPDB confidence | ≥ 25% | ≥ 75% |
| OTX pulse count | ≥ 3 pulses | ≥ 10 pulses |
| Shodan CVEs | — | ≥ 1 CVE |
| Shodan suspicious ports | port in known backdoor set | — |

The **final verdict** is MALICIOUS if any source returns MALICIOUS; SUSPICIOUS if any source returns SUSPICIOUS; BENIGN otherwise.

---

## Rate Limits and Error Handling

- HTTP 429 responses are caught and reported per-source without crashing the tool.
- Network timeouts default to 30 seconds per source.
- Invalid IOC formats are rejected with a clear error message before any network call is made.
- Each source is independent — one failure does not affect the others.

---

## License

MIT
