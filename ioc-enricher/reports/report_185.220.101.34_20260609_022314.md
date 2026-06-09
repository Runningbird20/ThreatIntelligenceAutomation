# IOC Enrichment Report

| Field | Value |
|-------|-------|
| **IOC** | `185.220.101.34` |
| **Type** | IPv4 |
| **Scan Time** | 2026-06-09 02:23:14 UTC |

---

## VirusTotal

| Field | Value |
|-------|-------|
| Detection ratio | 3/89 engines |
| Suspicious | 1 |
| Harmless | 75 |
| Country | RU |
| AS Owner | FranTech Solutions |
| Network | 185.220.0.0/15 |
| Last analysis | 2026-06-07 14:23:00 UTC |

**Verdict:** **SUSPICIOUS**

---

## AbuseIPDB

| Field | Value |
|-------|-------|
| Confidence score | 45% |
| ISP | FranTech Solutions |
| Usage type | Data Center/Web Hosting/Transit |
| Domain | buyvm.net |
| Country | Luxembourg (LU) |
| Total reports | 847 |
| Distinct reporters | 156 |
| Last reported | 2026-06-07 09:15:00 UTC |
| Whitelisted | False |
| Tor exit node | True |

**Verdict:** **SUSPICIOUS**

---

## Shodan

| Field | Value |
|-------|-------|
| Organization | FranTech Solutions |
| Country | Luxembourg |
| ISP | FranTech Solutions |
| OS | None |
| Open ports | 22, 80, 443, 8080, 9050 |
| Hostnames | srv1.buyvm.net |
| Tags | self-signed, tor |
| CVEs | None |

### Services

| Port | Protocol | Module | Banner |
|------|----------|--------|--------|
| 22 | tcp | ssh | SSH-2.0-OpenSSH_8.9p1 Ubuntu |
| 80 | tcp | http | HTTP/1.1 200 OK |
| 443 | tcp | https | HTTP/1.1 200 OK |
| 8080 | tcp | http | HTTP/1.1 403 Forbidden |
| 9050 | tcp | tor |  |

**Verdict:** **SUSPICIOUS**

---

## AlienVault OTX

| Field | Value |
|-------|-------|
| Pulse count | 5 |
| Malware families | Mirai, Gafgyt |
| Top tags | tor, anonymizer, c2, botnet, scanner, brute-force, hosting, bph, malicious |
| Reputation score | 2 |

### Pulses (top 5)

| # | Pulse Name | Tags |
|---|------------|------|
| 1 | Tor Exit Nodes — June 2026 | tor, anonymizer |
| 2 | C2 Infrastructure Q2-2026 | c2, botnet |
| 3 | SSH Brute Force Campaign | scanner, brute-force |
| 4 | Bulletproof Hosting Ranges | hosting, bph |
| 5 | Known Malicious IPs — Community | malicious |

**Verdict:** **SUSPICIOUS**

---

## Summary

| Source | Status | Verdict | Key Signal |
|--------|--------|---------|------------|
| VirusTotal | OK | SUSPICIOUS | 3/89 engines flagged |
| AbuseIPDB | OK | SUSPICIOUS | Confidence score: 45% |
| Shodan | OK | SUSPICIOUS | suspicious ports: [9050] |
| AlienVault OTX | OK | SUSPICIOUS | 5 OTX pulses found |

## Final Verdict: SUSPICIOUS

**Reasoning:** Suspicious indicators detected: VirusTotal (3/89 engines flagged); AbuseIPDB (Confidence score: 45%); Shodan (suspicious ports: [9050]); AlienVault OTX (5 OTX pulses found)