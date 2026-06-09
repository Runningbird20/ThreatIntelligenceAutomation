"""VirusTotal v3 API — IPv4, file hashes, and URL lookups."""

import asyncio
import base64
import os
from datetime import datetime
from typing import Any, Dict, Tuple

import aiohttp

from utils.ioc_detector import IOCType, is_hash, is_ip, is_url
from utils.models import APIResult

_BASE  = "https://www.virustotal.com/api/v3"
SOURCE = "VirusTotal"


# ── mock data ─────────────────────────────────────────────────────────────────

_MOCK_IP: Dict[str, Any] = {
    "malicious": 3, "suspicious": 1, "harmless": 75, "undetected": 10, "total": 89,
    "country": "RU", "as_owner": "FranTech Solutions",
    "network": "185.220.0.0/15", "last_analysis_date": "2026-06-07 14:23:00 UTC",
}

_MOCK_HASH: Dict[str, Any] = {
    "malicious": 52, "suspicious": 4, "harmless": 0, "undetected": 21, "total": 77,
    "meaningful_name": "unpacked_ransom.exe", "type_description": "Win32 EXE",
    "size": 524288,
    "md5":    "a3b5d9c2f8e1047b6a3c8d5e2f9b1a4c",
    "sha1":   "7f3a1b9c4d2e5f8a0b3c6d9e2f5a8b1c4d7e0f3a",
    "sha256": "c2f8a1b3d5e7f9a1b3c5d7e9f1a3b5c7d9e1f3a5b7c9d1e3f5a7b9c1d3e5f7a9",
    "first_submission_date": "2025-11-15 08:44:00 UTC",
    "last_analysis_date":    "2026-06-07 14:23:00 UTC",
}

_MOCK_URL: Dict[str, Any] = {
    "malicious": 7, "suspicious": 3, "harmless": 58, "undetected": 12, "total": 80,
    "categories": ["malware", "phishing"],
    "reputation": -5,
    "last_final_url": "https://evil-example.net/lander?ref=phish",
    "title": "Win a Free iPhone — Limited Time!",
    "last_analysis_date": "2026-06-07 14:23:00 UTC",
}


# ── helpers ───────────────────────────────────────────────────────────────────

def _url_id(url: str) -> str:
    """VirusTotal URL identifier: base64url(url) without padding."""
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def _ts(epoch: Any) -> str:
    try:
        return datetime.utcfromtimestamp(int(epoch)).strftime("%Y-%m-%d %H:%M:%S UTC")
    except Exception:
        return str(epoch)


def _verdict(malicious: int, total: int) -> Tuple[str, str]:
    if total == 0:
        return "UNKNOWN", "No engine data"
    if malicious >= 5:
        return "MALICIOUS", f"{malicious}/{total} engines flagged"
    if malicious >= 1:
        return "SUSPICIOUS", f"{malicious}/{total} engines flagged"
    return "BENIGN", f"0/{total} engines flagged"


def _parse_ip(attrs: Dict[str, Any]) -> Dict[str, Any]:
    stats = attrs.get("last_analysis_stats", {})
    return {
        "malicious":   stats.get("malicious", 0),
        "suspicious":  stats.get("suspicious", 0),
        "harmless":    stats.get("harmless", 0),
        "undetected":  stats.get("undetected", 0),
        "total":       sum(stats.values()),
        "country":     attrs.get("country", "N/A"),
        "as_owner":    attrs.get("as_owner", "N/A"),
        "network":     attrs.get("network", "N/A"),
        "last_analysis_date": _ts(attrs.get("last_analysis_date", 0)),
    }


def _parse_hash(attrs: Dict[str, Any]) -> Dict[str, Any]:
    stats = attrs.get("last_analysis_stats", {})
    return {
        "malicious":   stats.get("malicious", 0),
        "suspicious":  stats.get("suspicious", 0),
        "harmless":    stats.get("harmless", 0),
        "undetected":  stats.get("undetected", 0),
        "total":       sum(stats.values()),
        "meaningful_name":    attrs.get("meaningful_name", "N/A"),
        "type_description":   attrs.get("type_description", "N/A"),
        "size":               attrs.get("size", 0),
        "md5":    attrs.get("md5",    "N/A"),
        "sha1":   attrs.get("sha1",   "N/A"),
        "sha256": attrs.get("sha256", "N/A"),
        "first_submission_date": _ts(attrs.get("first_submission_date", 0)),
        "last_analysis_date":    _ts(attrs.get("last_analysis_date", 0)),
    }


def _parse_url_attrs(attrs: Dict[str, Any]) -> Dict[str, Any]:
    stats = attrs.get("last_analysis_stats", {})
    cats  = attrs.get("categories", {})
    return {
        "malicious":   stats.get("malicious", 0),
        "suspicious":  stats.get("suspicious", 0),
        "harmless":    stats.get("harmless", 0),
        "undetected":  stats.get("undetected", 0),
        "total":       sum(stats.values()),
        "categories":  list(set(cats.values()))[:6],
        "reputation":  attrs.get("reputation", 0),
        "last_final_url": attrs.get("last_final_url", "N/A"),
        "title":          attrs.get("title", "N/A"),
        "last_analysis_date": _ts(attrs.get("last_analysis_date", 0)),
    }


# ── public interface ──────────────────────────────────────────────────────────

async def enrich(
    session: aiohttp.ClientSession,
    ioc: str,
    ioc_type: IOCType,
    mock: bool = False,
) -> APIResult:
    api_key = os.getenv("VIRUSTOTAL_API_KEY", "")
    if not api_key and not mock:
        return APIResult(
            source=SOURCE, success=False, skipped=True,
            verdict="UNKNOWN", key_signal="API key not configured",
        )

    if mock:
        await asyncio.sleep(0.05)
        if is_ip(ioc_type):
            raw = _MOCK_IP
        elif is_url(ioc_type):
            raw = _MOCK_URL
        else:
            raw = _MOCK_HASH
        verdict, signal = _verdict(raw["malicious"], raw["total"])
        return APIResult(source=SOURCE, success=True, data=raw,
                         verdict=verdict, key_signal=signal)

    headers = {"x-apikey": api_key}

    if is_ip(ioc_type):
        url = f"{_BASE}/ip_addresses/{ioc}"
    elif is_url(ioc_type):
        url = f"{_BASE}/urls/{_url_id(ioc)}"
    else:
        url = f"{_BASE}/files/{ioc}"

    try:
        async with session.get(url, headers=headers,
                               timeout=aiohttp.ClientTimeout(total=30)) as resp:
            if resp.status == 429:
                return APIResult(source=SOURCE, success=False,
                                 error="Rate limited (429)",
                                 verdict="UNKNOWN", key_signal="Rate limited")
            if resp.status == 404:
                return APIResult(source=SOURCE, success=True, data={},
                                 verdict="BENIGN", key_signal="Not found in VT database")
            if resp.status != 200:
                return APIResult(source=SOURCE, success=False,
                                 error=f"HTTP {resp.status}",
                                 verdict="UNKNOWN", key_signal=f"HTTP {resp.status}")

            body  = await resp.json()
            attrs = body.get("data", {}).get("attributes", {})

            if is_ip(ioc_type):
                parsed = _parse_ip(attrs)
            elif is_url(ioc_type):
                parsed = _parse_url_attrs(attrs)
            else:
                parsed = _parse_hash(attrs)

            verdict, signal = _verdict(parsed["malicious"], parsed["total"])
            return APIResult(source=SOURCE, success=True, data=parsed,
                             verdict=verdict, key_signal=signal)

    except aiohttp.ClientError as exc:
        return APIResult(source=SOURCE, success=False, error=f"Network error: {exc}",
                         verdict="UNKNOWN", key_signal="Network error")
    except Exception as exc:
        return APIResult(source=SOURCE, success=False, error=f"Unexpected error: {exc}",
                         verdict="UNKNOWN", key_signal="Error")
