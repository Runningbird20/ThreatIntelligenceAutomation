"""FastAPI web application — wraps the CLI integration logic as REST endpoints."""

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

load_dotenv()

from integrations import abuseipdb, otx, shodan, virustotal
from utils.ioc_detector import IOCType, detect_ioc_type
from utils.models import APIResult
from utils.report_builder import calculate_final_verdict, export_markdown, generate_markdown

MOCK_MODE: bool = os.getenv("MOCK_MODE", "false").lower() in ("true", "1", "yes")
REPORTS_DIR = Path("reports")
REPORTS_DIR.mkdir(exist_ok=True)


# ── lifespan: shared aiohttp session ─────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.session = aiohttp.ClientSession()
    yield
    await app.state.session.close()


app = FastAPI(
    title="IOC Enrichment Tool",
    description="Cyber Threat Intelligence platform — query VirusTotal, AbuseIPDB, Shodan, and OTX in parallel.",
    version="1.0.0",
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


# ── helpers ───────────────────────────────────────────────────────────────────

async def _run_all(
    session: aiohttp.ClientSession,
    ioc: str,
    ioc_type: IOCType,
    mock: bool,
) -> List[APIResult]:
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
                f"Unrecognised IOC format: '{ioc}'. "
                "Accepted: IPv4 address, MD5 (32 hex), SHA1 (40 hex), SHA256 (64 hex)."
            ),
        )

    scan_time = datetime.now(timezone.utc)
    session: aiohttp.ClientSession = app.state.session

    results = await _run_all(session, ioc, ioc_type, mock=MOCK_MODE)
    final_verdict, reasoning = calculate_final_verdict(results)

    md_content = generate_markdown(ioc, ioc_type, results, scan_time)
    report_filename = export_markdown(ioc, ioc_type, results, scan_time,
                                      output_dir=str(REPORTS_DIR))

    return AnalyzeResponse(
        ioc=ioc,
        ioc_type=ioc_type.value,
        scan_time=scan_time.strftime("%Y-%m-%d %H:%M:%S UTC"),
        results=[
            SourceResult(
                source=r.source,
                success=r.success,
                skipped=r.skipped,
                verdict=r.verdict,
                key_signal=r.key_signal,
                error=r.error,
                data=r.data,
            )
            for r in results
        ],
        final_verdict=final_verdict,
        reasoning=reasoning,
        report_markdown=md_content,
        report_filename=report_filename,
        mock_mode=MOCK_MODE,
    )


# ── static files and SPA root ─────────────────────────────────────────────────

app.mount("/static", StaticFiles(directory="static"), name="static")


@app.get("/", response_class=HTMLResponse)
async def root() -> FileResponse:
    return FileResponse("static/index.html")
