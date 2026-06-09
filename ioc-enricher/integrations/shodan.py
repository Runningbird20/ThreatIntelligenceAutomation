"""Shodan REST API integration — IP addresses only."""

import asyncio
import os
from typing import Any, Dict, List, Tuple

import aiohttp

from utils.ioc_detector import IOCType, is_ip
from utils.models import APIResult

_BASE = "https://api.shodan.io"
SOURCE = "Shodan"

_BACKDOOR_PORTS = {4444, 1337, 31337, 6666, 6667, 6668, 9001, 9050, 12345, 54321}


# ── mock data ─────────────────────────────────────────────────────────────────

_MOCK: Dict[str, Any] = {
    "org": "FranTech Solutions",
    "country_name": "Luxembourg",
    "isp": "FranTech Solutions",
    "os": None,
    "ports": [22, 80, 443, 8080, 9050],
    "hostnames": ["srv1.buyvm.net"],
    "tags": ["self-signed", "tor"],
    "vulns": [],
    "services": [
        {"port": 22,   "module": "ssh",   "banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu", "transport": "tcp"},
        {"port": 80,   "module": "http",  "banner": "HTTP/1.1 200 OK",               "transport": "tcp"},
        {"port": 443,  "module": "https", "banner": "HTTP/1.1 200 OK",               "transport": "tcp"},
        {"port": 8080, "module": "http",  "banner": "HTTP/1.1 403 Forbidden",        "transport": "tcp"},
        {"port": 9050, "module": "tor",   "banner": "",                              "transport": "tcp"},
    ],
}


# ── helpers ───────────────────────────────────────────────────────────────────

def _verdict(ports: List[int], vulns: List[str], tags: List[str]) -> Tuple[str, str]:
    if vulns:
        return "MALICIOUS", f"{len(vulns)} CVE(s) detected: {', '.join(vulns[:3])}"
    suspicious_ports = [p for p in ports if p in _BACKDOOR_PORTS]
    if suspicious_ports or "malware" in tags or "compromised" in tags:
        signals: List[str] = []
        if suspicious_ports:
            signals.append(f"suspicious ports: {suspicious_ports}")
        if "malware" in tags or "compromised" in tags:
            signals.append("malicious tags")
        return "SUSPICIOUS", "; ".join(signals)
    return "BENIGN", f"{len(ports)} open port(s) — no critical findings"


def _parse(raw: Dict[str, Any]) -> Dict[str, Any]:
    services: List[Dict[str, Any]] = []
    for item in raw.get("data", []):
        services.append({
            "port": item.get("port"),
            "module": item.get("_shodan", {}).get("module", "unknown"),
            "banner": (item.get("data") or "")[:120],
            "transport": item.get("transport", "tcp"),
        })

    vulns_raw = raw.get("vulns", {})
    vulns = list(vulns_raw.keys()) if isinstance(vulns_raw, dict) else []

    return {
        "org": raw.get("org", "N/A"),
        "country_name": raw.get("country_name", "N/A"),
        "isp": raw.get("isp", "N/A"),
        "os": raw.get("os") or "Unknown",
        "ports": raw.get("ports", []),
        "hostnames": raw.get("hostnames", []),
        "tags": raw.get("tags", []),
        "vulns": vulns,
        "services": services,
    }


# ── public interface ──────────────────────────────────────────────────────────

async def enrich(
    session: aiohttp.ClientSession,
    ioc: str,
    ioc_type: IOCType,
    mock: bool = False,
) -> APIResult:
    if not is_ip(ioc_type):
        return APIResult(
            source=SOURCE, success=False, skipped=True,
            verdict="UNKNOWN", key_signal="IP-only source — skipped for hash IOC",
        )

    api_key = os.getenv("SHODAN_API_KEY", "")
    if not api_key and not mock:
        return APIResult(
            source=SOURCE, success=False, skipped=True,
            verdict="UNKNOWN", key_signal="API key not configured",
        )

    if mock:
        await asyncio.sleep(0.06)
        d = _MOCK
        verdict, signal = _verdict(d["ports"], d["vulns"], d["tags"])
        return APIResult(source=SOURCE, success=True, data=d.copy(),
                         verdict=verdict, key_signal=signal)

    url = f"{_BASE}/shodan/host/{ioc}"
    try:
        async with session.get(url, params={"key": api_key},
                               timeout=aiohttp.ClientTimeout(total=30)) as resp:
            if resp.status == 429:
                return APIResult(source=SOURCE, success=False,
                                 error="Rate limited (429) — try again later.",
                                 verdict="UNKNOWN", key_signal="Rate limited")
            if resp.status == 404:
                return APIResult(source=SOURCE, success=True, data={},
                                 verdict="BENIGN", key_signal="No Shodan data for this IP")
            if resp.status != 200:
                return APIResult(source=SOURCE, success=False,
                                 error=f"HTTP {resp.status}",
                                 verdict="UNKNOWN", key_signal=f"HTTP {resp.status}")

            raw = await resp.json()
            parsed = _parse(raw)
            verdict, signal = _verdict(parsed["ports"], parsed["vulns"], parsed["tags"])
            return APIResult(source=SOURCE, success=True, data=parsed,
                             verdict=verdict, key_signal=signal)

    except aiohttp.ClientError as exc:
        return APIResult(source=SOURCE, success=False, error=f"Network error: {exc}",
                         verdict="UNKNOWN", key_signal="Network error")
    except Exception as exc:
        return APIResult(source=SOURCE, success=False, error=f"Unexpected error: {exc}",
                         verdict="UNKNOWN", key_signal="Error")
