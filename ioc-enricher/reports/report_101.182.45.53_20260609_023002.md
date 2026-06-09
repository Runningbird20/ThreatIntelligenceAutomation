# IOC Enrichment Report

| Field | Value |
|-------|-------|
| **IOC** | `101.182.45.53` |
| **Type** | IPv4 |
| **Scan Time** | 2026-06-09 02:30:02 UTC |

---

## VirusTotal

| Field | Value |
|-------|-------|
| Detection ratio | 9/91 engines |
| Suspicious | 1 |
| Harmless | 49 |
| Country | AU |
| AS Owner | Telstra Limited |
| Network | 101.176.0.0/12 |
| Last analysis | 2026-06-01 15:11:34 UTC |

**Verdict:** **MALICIOUS**

---

## AbuseIPDB

| Field | Value |
|-------|-------|
| Confidence score | 0% |
| ISP | Telstra Limited |
| Usage type | Fixed Line ISP |
| Domain | telstra.net |
| Country | Australia (AU) |
| Total reports | 0 |
| Distinct reporters | 0 |
| Last reported | None |
| Whitelisted | False |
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
| Malware families | None identified |
| Top tags | phishing |
| Reputation score | 0 |

### Pulses (top 5)

| # | Pulse Name | Tags |
|---|------------|------|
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
| VirusTotal | OK | MALICIOUS | 9/91 engines flagged |
| AbuseIPDB | OK | BENIGN | Confidence score: 0% |
| Shodan | ERROR | — | HTTP 403 |
| AlienVault OTX | OK | MALICIOUS | 50 OTX pulses found |

## Final Verdict: MALICIOUS

**Reasoning:** High-confidence malicious indicators: VirusTotal (9/91 engines flagged); AlienVault OTX (50 OTX pulses found)