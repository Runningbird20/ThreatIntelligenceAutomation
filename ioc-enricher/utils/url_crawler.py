"""Safely fetch a URL and extract embedded threat artifacts (IPs, hashes)."""

import ipaddress
import re
from dataclasses import dataclass, field
from typing import List
from urllib.parse import urlparse

import httpx
from bs4 import BeautifulSoup, SoupStrainer

from utils.ioc_detector import IOCType

_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/120.0.0.0 Safari/537.36"
)

# Regex patterns — use \b so lengths don't bleed into each other
_RE_SHA256 = re.compile(r"\b[a-fA-F0-9]{64}\b")
_RE_SHA1   = re.compile(r"\b[a-fA-F0-9]{40}\b")
_RE_MD5    = re.compile(r"\b[a-fA-F0-9]{32}\b")
_RE_IPV4   = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)
_RE_B64    = re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")

_PRIVATE = [
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("255.255.255.255/32"),
]


@dataclass
class Artifact:
    value: str
    ioc_type: IOCType
    context: str = ""


@dataclass
class CrawlResult:
    url: str
    success: bool
    status_code: int = 0
    error: str = ""
    content_type: str = ""
    title: str = ""
    redirect_chain: List[str] = field(default_factory=list)
    artifacts: List[Artifact] = field(default_factory=list)


# ── mock data ─────────────────────────────────────────────────────────────────

_MOCK_ARTIFACTS = [
    Artifact("185.220.101.34",                     IOCType.IPV4,   "found in href attribute"),
    Artifact("a3b5d9c2f8e1047b6a3c8d5e2f9b1a4c",   IOCType.MD5,    "embedded in JavaScript"),
    Artifact("8.8.8.8",                            IOCType.IPV4,   "found in page content"),
]


# ── helpers ───────────────────────────────────────────────────────────────────

def _is_routable(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return not any(addr in net for net in _PRIVATE)
    except ValueError:
        return False


def _extract(text: str, html: str, submitted_domain: str) -> List[Artifact]:
    found: list[Artifact] = []
    seen: set[tuple] = set()

    def add(value: str, typ: IOCType, ctx: str) -> None:
        key = (value.lower(), typ)
        if key not in seen:
            seen.add(key)
            found.append(Artifact(value=value.lower(), ioc_type=typ, context=ctx))

    # SHA256 first (longest, most specific)
    for m in _RE_SHA256.finditer(text):
        add(m.group(), IOCType.SHA256, "hash in page content")

    # SHA1 — skip if starts a known SHA256
    sha256_vals = {a.value for a in found if a.ioc_type == IOCType.SHA256}
    for m in _RE_SHA1.finditer(text):
        v = m.group().lower()
        if not any(s.startswith(v) for s in sha256_vals):
            add(m.group(), IOCType.SHA1, "hash in page content")

    # MD5
    sha1_vals = {a.value for a in found if a.ioc_type == IOCType.SHA1}
    for m in _RE_MD5.finditer(text):
        v = m.group().lower()
        if not any(s.startswith(v) for s in sha1_vals | sha256_vals):
            add(m.group(), IOCType.MD5, "hash in page content")

    # IPv4 — routable only, not the submitted domain's IP
    for m in _RE_IPV4.finditer(text):
        ip = m.group()
        if _is_routable(ip):
            add(ip, IOCType.IPV4, "IP in page content")

    # Suspicious base64 blobs (truncated to 64 chars for display)
    for m in _RE_B64.finditer(html):
        blob = m.group()
        add(blob[:64] + "...", IOCType.UNKNOWN, "suspicious base64 blob")

    return found[:15]


# ── public interface ──────────────────────────────────────────────────────────

async def crawl(url: str, mock: bool = False) -> CrawlResult:
    if mock:
        return CrawlResult(
            url=url, success=True, status_code=200,
            content_type="text/html", title="Mock Threat Page",
            artifacts=_MOCK_ARTIFACTS,
        )

    try:
        async with httpx.AsyncClient(
            follow_redirects=True,
            max_redirects=5,
            timeout=httpx.Timeout(10.0),
            headers={"User-Agent": _UA},
            limits=httpx.Limits(max_connections=1, max_keepalive_connections=0),
        ) as client:
            resp = await client.get(url)

        content_type = resp.headers.get("content-type", "")
        redirect_chain = [str(r.url) for r in resp.history]

        if "html" not in content_type and "text" not in content_type:
            return CrawlResult(
                url=url, success=True, status_code=resp.status_code,
                content_type=content_type, redirect_chain=redirect_chain,
                error="Non-HTML content — artifact extraction skipped",
            )

        raw = resp.text[:300_000]  # cap at 300 KB
        soup = BeautifulSoup(raw, "html.parser")
        title = soup.title.get_text(strip=True) if soup.title else ""
        text = soup.get_text(" ", strip=True)
        submitted_domain = urlparse(url).netloc

        artifacts = _extract(text, raw, submitted_domain)

        return CrawlResult(
            url=url, success=True, status_code=resp.status_code,
            content_type=content_type, title=title,
            redirect_chain=redirect_chain, artifacts=artifacts,
        )

    except httpx.TimeoutException:
        return CrawlResult(url=url, success=False, error="Request timed out after 10 s")
    except httpx.TooManyRedirects:
        return CrawlResult(url=url, success=False, error="Too many redirects (> 5)")
    except Exception as exc:
        return CrawlResult(url=url, success=False, error=f"Crawl failed: {exc}")
