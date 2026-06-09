# IOC Enrichment Report

| Field | Value |
|-------|-------|
| **IOC** | `101.99.90.131` |
| **Type** | IPv4 |
| **Scan Time** | 2026-06-09 02:30:30 UTC |

---

## VirusTotal

| Field | Value |
|-------|-------|
| Detection ratio | 2/91 engines |
| Suspicious | 1 |
| Harmless | 55 |
| Country | MY |
| AS Owner | Shinjiru Technology Sdn Bhd |
| Network | 101.99.64.0/19 |
| Last analysis | 2026-06-05 16:30:12 UTC |

**Verdict:** **SUSPICIOUS**

---

## AbuseIPDB

| Field | Value |
|-------|-------|
| Confidence score | 0% |
| ISP | Shinjiru Technology Sdn Bhd |
| Usage type | Data Center/Web Hosting/Transit |
| Domain | shinjiru.com.my |
| Country | Malaysia (MY) |
| Total reports | 0 |
| Distinct reporters | 0 |
| Last reported | 2025-02-21T16:24:05+00:00 |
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
| VirusTotal | OK | SUSPICIOUS | 2/91 engines flagged |
| AbuseIPDB | OK | BENIGN | Confidence score: 0% |
| Shodan | ERROR | — | HTTP 403 |
| AlienVault OTX | OK | MALICIOUS | 50 OTX pulses found |

## Final Verdict: MALICIOUS

**Reasoning:** High-confidence malicious indicators: AlienVault OTX (50 OTX pulses found)