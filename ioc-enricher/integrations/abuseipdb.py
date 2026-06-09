"""AbuseIPDB v2 API integration — IP addresses only."""

import asyncio
import os
from typing import Any, Dict, Tuple

import aiohttp

from utils.ioc_detector import IOCType, is_ip
from utils.models import APIResult

_BASE = "https://api.abuseipdb.com/api/v2"
SOURCE = "AbuseIPDB"


# ── mock data ─────────────────────────────────────────────────────────────────

_MOCK: Dict[str, Any] = {
    "confidence_score": 45,
    "isp": "FranTech Solutions",
    "usage_type": "Data Center/Web Hosting/Transit",
    "domain": "buyvm.net",
    "country_code": "LU",
    "country_name": "Luxembourg",
    "total_reports": 847,
    "num_distinct_users": 156,
    "last_reported_at": "2026-06-07 09:15:00 UTC",
    "is_whitelisted": False,
    "is_tor": True,
}


# ── helpers ───────────────────────────────────────────────────────────────────

def _verdict(score: int) -> Tuple[str, str]:
    if score >= 75:
        return "MALICIOUS", f"Confidence score: {score}%"
    if score >= 25:
        return "SUSPICIOUS", f"Confidence score: {score}%"
    return "BENIGN", f"Confidence score: {score}%"


def _parse(data: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "confidence_score": data.get("abuseConfidenceScore", 0),
        "isp": data.get("isp", "N/A"),
        "usage_type": data.get("usageType", "N/A"),
        "domain": data.get("domain", "N/A"),
        "country_code": data.get("countryCode", "N/A"),
        "country_name": data.get("countryName", "N/A"),
        "total_reports": data.get("totalReports", 0),
        "num_distinct_users": data.get("numDistinctUsers", 0),
        "last_reported_at": data.get("lastReportedAt", "Never"),
        "is_whitelisted": data.get("isWhitelisted", False),
        "is_tor": data.get("isTor", False),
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

    api_key = os.getenv("ABUSEIPDB_API_KEY", "")
    if not api_key and not mock:
        return APIResult(
            source=SOURCE, success=False, skipped=True,
            verdict="UNKNOWN", key_signal="API key not configured",
        )

    if mock:
        await asyncio.sleep(0.07)
        verdict, signal = _verdict(_MOCK["confidence_score"])
        return APIResult(source=SOURCE, success=True, data=_MOCK.copy(),
                         verdict=verdict, key_signal=signal)

    headers = {"Key": api_key, "Accept": "application/json"}
    params = {"ipAddress": ioc, "maxAgeInDays": 90, "verbose": ""}

    try:
        async with session.get(f"{_BASE}/check", headers=headers, params=params,
                               timeout=aiohttp.ClientTimeout(total=30)) as resp:
            if resp.status == 429:
                return APIResult(source=SOURCE, success=False,
                                 error="Rate limited (429) — try again later.",
                                 verdict="UNKNOWN", key_signal="Rate limited")
            if resp.status != 200:
                return APIResult(source=SOURCE, success=False,
                                 error=f"HTTP {resp.status}",
                                 verdict="UNKNOWN", key_signal=f"HTTP {resp.status}")

            body = await resp.json()
            parsed = _parse(body.get("data", {}))
            verdict, signal = _verdict(parsed["confidence_score"])
            return APIResult(source=SOURCE, success=True, data=parsed,
                             verdict=verdict, key_signal=signal)

    except aiohttp.ClientError as exc:
        return APIResult(source=SOURCE, success=False, error=f"Network error: {exc}",
                         verdict="UNKNOWN", key_signal="Network error")
    except Exception as exc:
        return APIResult(source=SOURCE, success=False, error=f"Unexpected error: {exc}",
                         verdict="UNKNOWN", key_signal="Error")
