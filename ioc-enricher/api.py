"""FastAPI web application — IOC enrichment for IPs, hashes, and URLs."""

import asyncio
import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import aiohttp
from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

load_dotenv(Path(__file__).parent / ".env")

from integrations import abuseipdb, otx, shodan, virustotal
from integrations import urlscan as urlscan_module
from utils import url_crawler
from utils.ioc_detector import IOCType, detect_ioc_type, extract_domain, is_url
from utils.models import APIResult
from utils.report_builder import (
    calculate_final_verdict,
    export_markdown,
    generate_markdown,
)

MOCK_MODE: bool = os.getenv("MOCK_MODE", "false").lower() in ("true", "1", "yes")
REPORTS_DIR = Path("reports")
REPORTS_DIR.mkdir(exist_ok=True)


# ── lifespan ──────────────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.session = aiohttp.ClientSession()
    yield
    await app.state.session.close()


app = FastAPI(
    title="IOC Enrichment Tool",
    version="2.0.0",
    lifespan=lifespan,
)


# ── schemas ───────────────────────────────────────────────────────────────────

class AnalyzeRequest(BaseModel):
    ioc: str


class SourceResult(BaseModel):
    source: str
    success: bool
    skipped: bool
    verdict: str
    key_signal: str
    error: Optional[str]
    data: Dict[str, Any]


class ArtifactEnrichment(BaseModel):
    value: str
    ioc_type: str
    context: str
    results: List[SourceResult]
    final_verdict: str
    reasoning: str


class AnalyzeResponse(BaseModel):
    ioc: str
    ioc_type: str
    scan_time: str
    results: List[SourceResult]
    final_verdict: str
    reasoning: str
    report_markdown: str
    report_filename: Optional[str]
    mock_mode: bool
    # URL-specific — None for non-URL IOCs
    crawl_success: Optional[bool] = None
    crawl_error: Optional[str] = None
    page_title: Optional[str] = None
    redirect_chain: Optional[List[str]] = None
    screenshot_url: Optional[str] = None
    extracted_artifacts: Optional[List[ArtifactEnrichment]] = None


# ── helpers ───────────────────────────────────────────────────────────────────

def _to_source_result(r: APIResult) -> SourceResult:
    return SourceResult(
        source=r.source, success=r.success, skipped=r.skipped,
        verdict=r.verdict, key_signal=r.key_signal,
        error=r.error, data=r.data,
    )


async def _run_standard(
    session: aiohttp.ClientSession,
    ioc: str,
    ioc_type: IOCType,
    mock: bool,
) -> List[APIResult]:
    """Run all 4 standard sources concurrently (IP / hash IOCs)."""
    sources = ["VirusTotal", "AbuseIPDB", "Shodan", "AlienVault OTX"]
    raw = await asyncio.gather(
        virustotal.enrich(session, ioc, ioc_type, mock=mock),
        abuseipdb.enrich(session, ioc, ioc_type, mock=mock),
        shodan.enrich(session, ioc, ioc_type, mock=mock),
        otx.enrich(session, ioc, ioc_type, mock=mock),
        return_exceptions=True,
    )
    results: List[APIResult] = []
    for i, r in enumerate(raw):
        if isinstance(r, APIResult):
            results.append(r)
        else:
            results.append(APIResult(
                source=sources[i], success=False,
                error=str(r), verdict="UNKNOWN", key_signal="Unhandled error",
            ))
    return results


async def _enrich_artifact(
    artifact: url_crawler.Artifact,
    session: aiohttp.ClientSession,
    mock: bool,
) -> Optional[ArtifactEnrichment]:
    """Enrich a single artifact extracted from a crawled page."""
    if artifact.ioc_type == IOCType.UNKNOWN:
        return None
    try:
        results = await _run_standard(session, artifact.value, artifact.ioc_type, mock=mock)
        final_verdict, reasoning = calculate_final_verdict(results)
        return ArtifactEnrichment(
            value=artifact.value,
            ioc_type=artifact.ioc_type.value,
            context=artifact.context,
            results=[_to_source_result(r) for r in results],
            final_verdict=final_verdict,
            reasoning=reasoning,
        )
    except Exception:
        return None


def _sync_domain_age(domain: str) -> Optional[int]:
    """Blocking whois lookup — run in thread executor."""
    try:
        import whois as whois_lib
        w = whois_lib.whois(domain)
        dates = w.creation_date
        if not dates:
            return None
        dt = dates[0] if isinstance(dates, list) else dates
        if hasattr(dt, "timetuple"):
            now = datetime.now()
            return max(0, (now.replace(tzinfo=None) - dt.replace(tzinfo=None)).days)
    except Exception:
        pass
    return None


async def _get_domain_age(domain: str) -> Optional[int]:
    loop = asyncio.get_event_loop()
    try:
        return await asyncio.wait_for(
            loop.run_in_executor(None, _sync_domain_age, domain),
            timeout=6.0,
        )
    except Exception:
        return None


# ── routes ────────────────────────────────────────────────────────────────────

@app.get("/health")
async def health() -> Dict[str, Any]:
    return {"status": "ok", "mock_mode": MOCK_MODE}


@app.post("/analyze", response_model=AnalyzeResponse)
async def analyze(req: AnalyzeRequest) -> AnalyzeResponse:
    ioc = req.ioc.strip()
    if not ioc:
        raise HTTPException(status_code=400, detail="IOC value cannot be empty.")

    ioc_type = detect_ioc_type(ioc)
    if ioc_type == IOCType.UNKNOWN:
        raise HTTPException(
            status_code=400,
            detail=(
                f"Unrecognised IOC format: '{ioc[:80]}'. "
                "Accepted: IPv4, MD5 (32 hex), SHA1 (40 hex), SHA256 (64 hex), or http(s):// URL."
            ),
        )

    scan_time = datetime.now(timezone.utc)
    session: aiohttp.ClientSession = app.state.session

    # ── URL path ──────────────────────────────────────────────────────────────
    if is_url(ioc_type):
        domain = extract_domain(ioc)

        # Run URLScan, VT URL, domain age check, and page crawl concurrently
        urlscan_t      = urlscan_module.enrich(session, ioc, ioc_type, mock=MOCK_MODE)
        vt_t           = virustotal.enrich(session, ioc, ioc_type, mock=MOCK_MODE)
        domain_age_t   = _get_domain_age(domain)
        crawl_t        = url_crawler.crawl(ioc, mock=MOCK_MODE)

        urlscan_r, vt_r, domain_age, crawl = await asyncio.gather(
            urlscan_t, vt_t, domain_age_t, crawl_t, return_exceptions=True
        )

        # Build results list — URLScan and VT only
        results: List[APIResult] = []
        for r, src in [(urlscan_r, "URLScan.io"), (vt_r, "VirusTotal")]:
            if isinstance(r, APIResult):
                results.append(r)
            else:
                results.append(APIResult(source=src, success=False, error=str(r),
                                         verdict="UNKNOWN", key_signal="Error"))

        # Add domain age as a pseudo-result
        if isinstance(domain_age, int):
            verdict = "SUSPICIOUS" if domain_age < 30 else "BENIGN"
            signal  = (f"Domain is {domain_age} days old — recently registered"
                       if domain_age < 30 else f"Domain is {domain_age} days old")
            results.append(APIResult(
                source="Domain Age", success=True,
                data={"age_days": domain_age, "domain": domain},
                verdict=verdict, key_signal=signal,
            ))

        # Normalise crawl result
        if not isinstance(crawl, url_crawler.CrawlResult):
            crawl = url_crawler.CrawlResult(url=ioc, success=False, error=str(crawl))

        # Enrich extracted artifacts (capped at 10, skip UNKNOWN type)
        artifact_enrichments: List[ArtifactEnrichment] = []
        if crawl.success and crawl.artifacts:
            tasks = [
                _enrich_artifact(a, session, MOCK_MODE)
                for a in crawl.artifacts[:10]
                if a.ioc_type != IOCType.UNKNOWN
            ]
            raw_enrichments = await asyncio.gather(*tasks, return_exceptions=True)
            artifact_enrichments = [
                a for a in raw_enrichments
                if isinstance(a, ArtifactEnrichment)
            ]

        final_verdict, reasoning = calculate_final_verdict(results)
        screenshot_url = ""
        urlscan_res = next((r for r in results if r.source == "URLScan.io" and r.success), None)
        if urlscan_res:
            screenshot_url = urlscan_res.data.get("screenshot_url", "")

        ae_dicts = [ae.model_dump() for ae in artifact_enrichments]
        md_content = generate_markdown(ioc, ioc_type, results, scan_time, ae_dicts)
        report_filename = export_markdown(
            ioc, ioc_type, results, scan_time,
            output_dir=str(REPORTS_DIR), artifact_enrichments=ae_dicts,
        )

        return AnalyzeResponse(
            ioc=ioc, ioc_type=ioc_type.value,
            scan_time=scan_time.strftime("%Y-%m-%d %H:%M:%S UTC"),
            results=[_to_source_result(r) for r in results],
            final_verdict=final_verdict, reasoning=reasoning,
            report_markdown=md_content, report_filename=report_filename,
            mock_mode=MOCK_MODE,
            crawl_success=crawl.success,
            crawl_error=crawl.error if not crawl.success else None,
            page_title=crawl.title or None,
            redirect_chain=crawl.redirect_chain or None,
            screenshot_url=screenshot_url or None,
            extracted_artifacts=artifact_enrichments or None,
        )

    # ── IP / hash path ────────────────────────────────────────────────────────
    results = await _run_standard(session, ioc, ioc_type, mock=MOCK_MODE)
    final_verdict, reasoning = calculate_final_verdict(results)
    md_content = generate_markdown(ioc, ioc_type, results, scan_time)
    report_filename = export_markdown(ioc, ioc_type, results, scan_time,
                                      output_dir=str(REPORTS_DIR))

    return AnalyzeResponse(
        ioc=ioc, ioc_type=ioc_type.value,
        scan_time=scan_time.strftime("%Y-%m-%d %H:%M:%S UTC"),
        results=[_to_source_result(r) for r in results],
        final_verdict=final_verdict, reasoning=reasoning,
        report_markdown=md_content, report_filename=report_filename,
        mock_mode=MOCK_MODE,
    )


# ── static / SPA ──────────────────────────────────────────────────────────────

app.mount("/static", StaticFiles(directory="static"), name="static")


@app.get("/", response_class=HTMLResponse)
async def root() -> FileResponse:
    return FileResponse("static/index.html")
