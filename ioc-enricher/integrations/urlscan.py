"""URLScan.io API integration — URL analysis only.

Workflow: submit a scan → poll for result (URLScan is async; scans take 5-45 s).
"""

import asyncio
import os
from typing import Any, Dict, Tuple

import aiohttp

from utils.ioc_detector import IOCType, is_url
from utils.models import APIResult

_BASE   = "https://urlscan.io/api/v1"
SOURCE  = "URLScan.io"
_POLL_INTERVAL = 6   # seconds between polls
_MAX_POLLS     = 10  # 60 s total wait


# ── mock data ─────────────────────────────────────────────────────────────────

_MOCK: Dict[str, Any] = {
    "scan_id":        "b0ca1a2d-fake-uuid-mock-000000000001",
    "screenshot_url": "/static/mock-screenshot.svg",
    "page_title":     "Win a Free iPhone — Limited Time!",
    "final_url":      "https://evil-example.net/lander?ref=phish",
    "server":         "nginx/1.18.0",
    "status":         200,
    "malicious":      True,
    "verdict_score":  85,
    "categories":     ["phishing", "malware"],
    "technologies":   ["PHP", "jQuery 3.6", "Bootstrap 4"],
    "contacted_ips":  ["185.220.101.34", "103.253.145.22"],
    "contacted_domains": ["evil-example.net", "malware-cdn.ru", "tracker.evil.io"],
    "country":        "RU",
    "asn":            "AS49505 SELECTEL",
}


# ── helpers ───────────────────────────────────────────────────────────────────

def _verdict(malicious: bool, score: int) -> Tuple[str, str]:
    if malicious or score >= 75:
        return "MALICIOUS", f"URLScan malicious verdict (score {score}/100)"
    if score >= 40:
        return "SUSPICIOUS", f"URLScan score {score}/100"
    return "BENIGN", f"URLScan score {score}/100 — no malicious verdict"


def _parse(body: Dict[str, Any]) -> Dict[str, Any]:
    verdicts = body.get("verdicts", {}).get("overall", {})
    page     = body.get("page", {})
    task     = body.get("task", {})
    lists    = body.get("lists", {})
    meta     = body.get("meta", {})

    wappa = meta.get("processors", {}).get("wappa", {}).get("data", [])
    techs = [w.get("app", "") for w in wappa if w.get("app")][:8]

    return {
        "scan_id":           task.get("uuid", ""),
        "screenshot_url":    task.get("screenshotURL", ""),
        "page_title":        page.get("title", "N/A"),
        "final_url":         page.get("url", "N/A"),
        "server":            page.get("server", "N/A"),
        "status":            page.get("status", 0),
        "malicious":         verdicts.get("malicious", False),
        "verdict_score":     verdicts.get("score", 0),
        "categories":        verdicts.get("categories", []),
        "technologies":      techs,
        "contacted_ips":     lists.get("ips", [])[:10],
        "contacted_domains": lists.get("domains", [])[:10],
        "country":           page.get("country", "N/A"),
        "asn":               page.get("asn", "N/A"),
    }


# ── public interface ──────────────────────────────────────────────────────────

async def enrich(
    session: aiohttp.ClientSession,
    ioc: str,
    ioc_type: IOCType,
    mock: bool = False,
) -> APIResult:
    if not is_url(ioc_type):
        return APIResult(
            source=SOURCE, success=False, skipped=True,
            verdict="UNKNOWN", key_signal="URL-only source — skipped",
        )

    api_key = os.getenv("URLSCAN_API_KEY", "")
    if not api_key and not mock:
        return APIResult(
            source=SOURCE, success=False, skipped=True,
            verdict="UNKNOWN", key_signal="API key not configured (URLSCAN_API_KEY)",
        )

    if mock:
        await asyncio.sleep(0.12)
        verdict, signal = _verdict(_MOCK["malicious"], _MOCK["verdict_score"])
        return APIResult(source=SOURCE, success=True, data=_MOCK.copy(),
                         verdict=verdict, key_signal=signal)

    headers = {"API-Key": api_key, "Content-Type": "application/json"}

    try:
        # Step 1: submit the scan
        async with session.post(
            f"{_BASE}/scan/",
            headers=headers,
            json={"url": ioc, "visibility": "public"},
            timeout=aiohttp.ClientTimeout(total=15),
        ) as resp:
            if resp.status == 429:
                return APIResult(source=SOURCE, success=False,
                                 error="Rate limited (429)", verdict="UNKNOWN",
                                 key_signal="Rate limited")
            if resp.status not in (200, 201, 202):
                body_text = await resp.text()
                return APIResult(source=SOURCE, success=False,
                                 error=f"Submit failed HTTP {resp.status}: {body_text[:120]}",
                                 verdict="UNKNOWN", key_signal=f"Submit HTTP {resp.status}")
            submit = await resp.json()
            uuid = submit.get("uuid")
            if not uuid:
                return APIResult(source=SOURCE, success=False,
                                 error="No UUID in submit response",
                                 verdict="UNKNOWN", key_signal="No UUID returned")

        # Step 2: poll for result
        for _ in range(_MAX_POLLS):
            await asyncio.sleep(_POLL_INTERVAL)
            try:
                async with session.get(
                    f"{_BASE}/result/{uuid}/",
                    timeout=aiohttp.ClientTimeout(total=15),
                ) as poll:
                    if poll.status == 200:
                        body = await poll.json()
                        parsed = _parse(body)
                        verdict, signal = _verdict(parsed["malicious"], parsed["verdict_score"])
                        return APIResult(source=SOURCE, success=True, data=parsed,
                                         verdict=verdict, key_signal=signal)
                    # 404 = not ready yet; continue polling
            except aiohttp.ClientError:
                continue

        return APIResult(source=SOURCE, success=False,
                         error="Scan timed out after 60 s",
                         verdict="UNKNOWN", key_signal="Scan timed out")

    except aiohttp.ClientError as exc:
        return APIResult(source=SOURCE, success=False, error=f"Network error: {exc}",
                         verdict="UNKNOWN", key_signal="Network error")
    except Exception as exc:
        return APIResult(source=SOURCE, success=False, error=f"Unexpected error: {exc}",
                         verdict="UNKNOWN", key_signal="Error")
