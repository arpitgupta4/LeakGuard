from pathlib import Path

import structlog
from fastapi import FastAPI
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from src.db import get_findings, get_metrics, init_db, upsert_finding
from src.scanner import scan_text

structlog.configure(
    processors=[
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.add_log_level,
        structlog.processors.JSONRenderer(),
    ]
)
log = structlog.get_logger("leakguard")

app = FastAPI(title="LeakGuard API", version="1.0.0")
FRONTEND_PATH = Path(__file__).parent / "static" / "index.html"
init_db()


class ScanRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=200_000)
    source: str = Field("paste", min_length=1, max_length=64)


@app.get("/")
def root():
    return FileResponse(FRONTEND_PATH)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/scan")
def scan(req: ScanRequest):
    findings = scan_text(req.text)
    new_count = 0
    for f in findings:
        if upsert_finding(f, source=req.source):
            new_count += 1

    # Structured JSON log — never logs raw input text or unmasked secrets
    log.info(
        "scan_completed",
        source=req.source,
        findings_count=len(findings),
        new_unique=new_count,
    )
    return {
        "source": req.source,
        "findings_count": len(findings),
        "new_unique": new_count,
        "findings": findings,
    }


@app.get("/findings")
def findings(limit: int = 50):
    return {"items": get_findings(limit=min(max(limit, 1), 200))}


@app.get("/metrics")
def metrics():
    return get_metrics()
