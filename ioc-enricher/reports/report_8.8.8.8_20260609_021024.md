# IOC Enrichment Report

| Field | Value |
|-------|-------|
| **IOC** | `8.8.8.8` |
| **Type** | IPv4 |
| **Scan Time** | 2026-06-09 02:10:24 UTC |

---

## VirusTotal

| Field | Value |
|-------|-------|
| Detection ratio | 0/91 engines |
| Suspicious | 0 |
| Harmless | 55 |
| Country | US |
| AS Owner | Google LLC |
| Network | 8.8.8.0/24 |
| Last analysis | 2026-06-08 11:24:51 UTC |

**Verdict:** **BENIGN**

---

## AbuseIPDB

| Field | Value |
|-------|-------|
| Confidence score | 0% |
| ISP | Google LLC |
| Usage type | Content Delivery Network |
| Domain | google.com |
| Country | United States of America (US) |
| Total reports | 128 |
| Distinct reporters | 73 |
| Last reported | 2026-06-08T10:08:47+00:00 |
| Whitelisted | True |
| Tor exit node | False |

**Verdict:** **BENIGN**

---

## Shodan

| Field | Value |
|-------|-------|
| Organization | Google LLC |
| Country | United States |
| ISP | Google LLC |
| OS | Unknown |
| Open ports | 443, 53 |
| Hostnames | dns.google |
| Tags | None |
| CVEs | None |

### Services

| Port | Protocol | Module | Banner |
|------|----------|--------|--------|
| 53 | tcp | dns-tcp |  Recursion: enabled |
| 53 | udp | dns-udp |  Recursion: enabled |
| 443 | tcp | https | HTTP/1.1 200 OK Content-Security-Policy: object-src 'none';base-uri 'self';scri |

**Verdict:** **BENIGN**

---

## AlienVault OTX

| Field | Value |
|-------|-------|
| Pulse count | 0 |
| Malware families | None identified |
| Top tags | None |
| Reputation score | 0 |

### Pulses (top 5)

_No pulses found_

**Verdict:** **BENIGN**

---

## Summary

| Source | Status | Verdict | Key Signal |
|--------|--------|---------|------------|
| VirusTotal | OK | BENIGN | 0/91 engines flagged |
| AbuseIPDB | OK | BENIGN | Confidence score: 0% |
| Shodan | OK | BENIGN | 2 open port(s) — no critical findings |
| AlienVault OTX | OK | BENIGN | No OTX pulses found |

## Final Verdict: BENIGN

**Reasoning:** No significant threat indicators found across all queried sources.