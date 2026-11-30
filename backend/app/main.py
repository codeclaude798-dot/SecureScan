from __future__ import annotations

import json
import sqlite3
import uuid
from contextlib import contextmanager
from pathlib import Path

import aiohttp
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import AnyHttpUrl, BaseModel, Field

from .scanner import TargetRejected, assess_url

DB_PATH = Path(__file__).resolve().parents[1] / "securescan.db"

@contextmanager
def db():
    connection = sqlite3.connect(DB_PATH, timeout=10)
    connection.row_factory = sqlite3.Row
    try:
        yield connection
        connection.commit()
    finally:
        connection.close()

def init_db():
    with db() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                target TEXT NOT NULL,
                scanned_at TEXT NOT NULL,
                status_code INTEGER NOT NULL,
                findings_count INTEGER NOT NULL,
                result_json TEXT NOT NULL
            )
        """)

init_db()

app = FastAPI(
    title="SecureScan API",
    version="0.2.0",
    description="Local-first passive web security assessment for authorized targets.",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:5173", "http://localhost:5173"],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)

class URLScanRequest(BaseModel):
    url: AnyHttpUrl
    authorized: bool = Field(description="Confirm that you own or are authorized to assess this target.")

@app.get("/health")
async def health():
    return {"status": "ok", "service": "securescan", "version": "0.2.0"}

@app.post("/api/v1/scan/url")
async def scan_url(request: URLScanRequest):
    if not request.authorized:
        raise HTTPException(status_code=403, detail="You must confirm authorization before scanning.")
    try:
        result = await assess_url(str(request.url))
    except TargetRejected as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except (TimeoutError, aiohttp.ServerTimeoutError) as exc:
        raise HTTPException(status_code=504, detail="The target did not respond within the scan timeout.") from exc
    except aiohttp.ClientError as exc:
        raise HTTPException(status_code=502, detail=f"Could not safely retrieve target response: {type(exc).__name__}") from exc

    scan_id = str(uuid.uuid4())
    result["id"] = scan_id
    with db() as conn:
        conn.execute(
            "INSERT INTO scans VALUES (?, ?, ?, ?, ?, ?)",
            (scan_id, result["target"], result["scanned_at"], result["status_code"],
             result["findings_count"], json.dumps(result)),
        )
    return result

@app.get("/api/v1/scans")
async def scan_history(limit: int = Query(default=50, ge=1, le=100)):
    with db() as conn:
        rows = conn.execute(
            "SELECT id, target, scanned_at, status_code, findings_count FROM scans ORDER BY scanned_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return {"items": [dict(row) for row in rows]}

@app.get("/api/v1/scans/{scan_id}")
async def get_scan(scan_id: str):
    with db() as conn:
        row = conn.execute("SELECT result_json FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return json.loads(row["result_json"])

@app.get("/api/v1/scans/{scan_id}/report")
async def download_report(scan_id: str):
    with db() as conn:
        row = conn.execute("SELECT result_json FROM scans WHERE id = ?", (scan_id,)).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    report = json.loads(row["result_json"])
    filename = f"securescan-{scan_id}.json"
    return JSONResponse(
        content=report,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
