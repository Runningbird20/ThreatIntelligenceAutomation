"""AlienVault OTX API integration — supports IPv4 and file hashes."""

import asyncio
import os
from typing import Any, Dict, List, Tuple

import aiohttp

from utils.ioc_detector import IOCType, is_ip, is_hash
from utils.models import APIResult

_BASE = "https://otx.alienvault.com/api/v1/indicators"
SOURCE = "AlienVault OTX"


# ── mock data ─────────────────────────────────────────────────────────────────

_MOCK_IP: Dict[str, Any] = {
    "pulse_count": 5,
    "pulses": [
        {"name": "Tor Exit Nodes — June 2026",          "tags": ["tor", "anonymizer"],      "malware_families": []},
        {"name": "C2 Infrastructure Q2-2026",           "tags": ["c2", "botnet"],           "malware_families": ["Mirai"]},
        {"name": "SSH Brute Force Campaign",            "tags": ["scanner", "brute-force"], "malware_families": []},
        {"name": "Bulletproof Hosting Ranges",          "tags": ["hosting", "bph"],         "malware_families": []},
        {"name": "Known Malicious IPs — Community",    "tags": ["malicious"],               "malware_families": ["Gafgyt"]},
    ],
    "reputation": 2,
    "threat_score": 5,
    "malware_families": ["Mirai", "Gafgyt"],
    "all_tags": ["tor", "anonymizer", "c2", "botnet", "scanner", "brute-force", "hosting", "bph", "malicious"],
}

_MOCK_HASH: Dict[str, Any] = {
    "pulse_count": 12,
    "pulses": [
        {"name": "LockBit 3.0 Ransomware Samples — Nov 2025", "tags": ["ransomware", "lockbit"],    "malware_families": ["LockBit"]},
        {"name": "Ransomware Tracker 2025-11",                "tags": ["ransomware"],               "malware_families": ["LockBit"]},
        {"name": "APT41 Tooling",                             "tags": ["apt", "apt41"],             "malware_families": ["LockBit"]},
        {"name": "Crimeware Pack — Q4 2025",                  "tags": ["crimeware"],                "malware_families": ["LockBit", "Conti"]},
        {"name": "Active Ransomware IOCs",                    "tags": ["ransomware", "active"],     "malware_families": ["LockBit"]},
    ],
    "reputation": 3,
    "threat_score": 10,
    "malware_families": ["LockBit", "Conti"],
    "all_tags": ["ransomware", "lockbit", "apt", "apt41", "crimeware", "active"],
}


# ── helpers ───────────────────────────────────────────────────────────────────

def _extract_families(pulses: List[Dict[str, Any]]) -> List[str]:
    seen: set = set()
    out: List[str] = []
    for p in pulses:
        for f in p.get("malware_families", []):
            name = f.get("display_name", f) if isinstance(f, dict) else str(f)
            if name and name not in seen:
                seen.add(name)
                out.append(name)
    return out


def _extract_tags(pulses: List[Dict[str, Any]]) -> List[str]:
    seen: set = set()
    out: List[str] = []
    for p in pulses:
        for t in p.get("tags", []):
            if t and t not in seen:
                seen.add(t)
                out.append(t)
    return out[:20]


def _verdict(count: int) -> Tuple[str, str]:
    if count >= 10:
        return "MALICIOUS", f"{count} OTX pulses found"
    if count >= 3:
        return "SUSPICIOUS", f"{count} OTX pulses found"
    if count >= 1:
        return "SUSPICIOUS", f"{count} OTX pulse found"
    return "BENIGN", "No OTX pulses found"


def _parse_ip(body: Dict[str, Any]) -> Dict[str, Any]:
    pulse_info = body.get("pulse_info", {})
    pulses = pulse_info.get("pulses", [])
    count = pulse_info.get("count", 0)
    return {
        "pulse_count": count,
        "pulses": [{"name": p.get("name", ""), "tags": p.get("tags", []),
                    "malware_families": p.get("malware_families", [])} for p in pulses[:5]],
        "reputation": body.get("reputation", 0),
        "malware_families": _extract_families(pulses),
        "all_tags": _extract_tags(pulses),
    }


def _parse_hash(body: Dict[str, Any]) -> Dict[str, Any]:
    pulse_info = body.get("pulse_info", {})
    pulses = pulse_info.get("pulses", [])
    count = pulse_info.get("count", 0)
    return {
        "pulse_count": count,
        "pulses": [{"name": p.get("name", ""), "tags": p.get("tags", []),
                    "malware_families": p.get("malware_families", [])} for p in pulses[:5]],
        "malware_families": _extract_families(pulses),
        "all_tags": _extract_tags(pulses),
    }


# ── public interface ──────────────────────────────────────────────────────────

async def enrich(
    session: aiohttp.ClientSession,
    ioc: str,
    ioc_type: IOCType,
    mock: bool = False,
) -> APIResult:
    api_key = os.getenv("OTX_API_KEY", "")

    # OTX allows unauthenticated queries (rate-limited); key improves limits.
    if mock:
        await asyncio.sleep(0.08)
        raw = _MOCK_IP if is_ip(ioc_type) else _MOCK_HASH
        verdict, signal = _verdict(raw["pulse_count"])
        return APIResult(source=SOURCE, success=True, data=raw.copy(),
                         verdict=verdict, key_signal=signal)

    headers = {"X-OTX-API-KEY": api_key} if api_key else {}

    if is_ip(ioc_type):
        url = f"{_BASE}/IPv4/{ioc}/general"
    elif is_hash(ioc_type):
        url = f"{_BASE}/file/{ioc}/general"
    else:
        return APIResult(source=SOURCE, success=False, skipped=True,
                         verdict="UNKNOWN", key_signal="Unsupported IOC type")

    try:
        async with session.get(url, headers=headers,
                               timeout=aiohttp.ClientTimeout(total=30)) as resp:
            if resp.status == 429:
                return APIResult(source=SOURCE, success=False,
                                 error="Rate limited (429) — try again later.",
                                 verdict="UNKNOWN", key_signal="Rate limited")
            if resp.status == 404:
                return APIResult(source=SOURCE, success=True, data={},
                                 verdict="BENIGN", key_signal="No OTX data found")
            if resp.status != 200:
                return APIResult(source=SOURCE, success=False,
                                 error=f"HTTP {resp.status}",
                                 verdict="UNKNOWN", key_signal=f"HTTP {resp.status}")

            body = await resp.json()
            parsed = _parse_ip(body) if is_ip(ioc_type) else _parse_hash(body)
            verdict, signal = _verdict(parsed["pulse_count"])
            return APIResult(source=SOURCE, success=True, data=parsed,
                             verdict=verdict, key_signal=signal)

    except aiohttp.ClientError as exc:
        return APIResult(source=SOURCE, success=False, error=f"Network error: {exc}",
                         verdict="UNKNOWN", key_signal="Network error")
    except Exception as exc:
        return APIResult(source=SOURCE, success=False, error=f"Unexpected error: {exc}",
                         verdict="UNKNOWN", key_signal="Error")
