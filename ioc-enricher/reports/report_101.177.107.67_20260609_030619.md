# IOC Enrichment Report

| Field | Value |
|-------|-------|
| **IOC** | `101.177.107.67` |
| **Type** | IPv4 |
| **Scan Time** | 2026-06-09 03:06:19 UTC |

---

## VirusTotal

| Field | Value |
|-------|-------|
| Detection ratio | 10/91 engines |
| Country | AU |
| AS Owner | Telstra Limited |
| Network | 101.176.0.0/12 |
| Last analysis | 2026-06-01 16:09:20 UTC |

**Verdict:** **MALICIOUS**

---

## AbuseIPDB

| Field | Value |
|-------|-------|
| Confidence score | 0% |
| ISP | Telstra Limited |
| Usage type | Fixed Line ISP |
| Country | Australia (AU) |
| Total reports | 0 |
| Tor exit node | False |

**Verdict:** **BENIGN**

---

## Shodan

_Error: HTTP 403_

---

## AlienVault OTX

| Field | Value |
|-------|-------|
| Pulse count | 50 |
| Malware families | None |
| Top tags | phishing |

### Pulses

| # | Pulse | Tags |
|---|-------|------|
| 1 | Phishing | Jun 9, 2026 | Part 1/566 | phishing |
| 2 | Phishing | May 10, 2026 | Part 1/566 | phishing |
| 3 | Phishing | Jun 8, 2026 | Part 1/566 | phishing |
| 4 | Phishing | May 9, 2026 | Part 1/566 | phishing |
| 5 | Phishing | Jun 7, 2026 | Part 1/566 | phishing |

**Verdict:** **MALICIOUS**

---

## Summary

| Source | Status | Verdict | Key Signal |
|--------|--------|---------|------------|
| VirusTotal | OK | MALICIOUS | 10/91 engines flagged |
| AbuseIPDB | OK | BENIGN | Confidence score: 0% |
| Shodan | ERROR | — | HTTP 403 |
| AlienVault OTX | OK | MALICIOUS | 50 OTX pulses found |

## Final Verdict: MALICIOUS

**Reasoning:** High-confidence malicious indicators: VirusTotal (10/91 engines flagged); AlienVault OTX (50 OTX pulses found)