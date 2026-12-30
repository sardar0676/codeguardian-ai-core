import json, os, sqlite3
from contextlib import closing
from typing import Literal
from fastapi import FastAPI, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from .ai import enrich
from . import patches
from .explain import explain
from .analyzer import scan
from .loader import load

MAX_UPLOAD, DB = 5_000_000, "codeguardian.db"
app = FastAPI(title="CodeGuardian AI")
app.add_middleware(CORSMiddleware, allow_methods=["GET", "POST"], allow_headers=["*"],
    allow_origins=os.getenv("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(","))

def db():
    c = sqlite3.connect(DB)
    c.execute("CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, name TEXT, result TEXT, created TEXT DEFAULT CURRENT_TIMESTAMP)")
    patches.init(c)
    return c

@app.get("/api/v1/health")
def health():
    return {"status": "ok"}

@app.post("/api/v1/scans", status_code=201)
def create_scan(file: UploadFile):
    data = file.file.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD: raise HTTPException(413, "File too large")
    try:
        files = load(file.filename or "", data)
        result = scan(files)
    except (ValueError, NotImplementedError, RuntimeError) as e:
        raise HTTPException(400, str(e))
    with closing(db()) as c, c:
        i = c.execute("INSERT INTO scans(name,result) VALUES(?,?)", (file.filename, json.dumps(result))).lastrowid
        patches.save_sources(c, i, files)
    return {"id": i, **result}

@app.get("/api/v1/scans")
def list_scans():
    with closing(db()) as c:
        rows = c.execute("SELECT id, name, result, created FROM scans ORDER BY id DESC").fetchall()
    out = []
    for i, name, raw, created in rows:
        r, counts = json.loads(raw), {}
        for f in r["findings"]:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        out.append({"id": i, "name": name, "created": created, "score": r["score"], "files": r["files"], "counts": counts})
    return out

@app.get("/api/v1/scans/{scan_id}")
def get_scan(scan_id: int):
    with closing(db()) as c:
        row = c.execute("SELECT result FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not row: raise HTTPException(404, "Scan not found")
    return {"id": scan_id, **json.loads(row[0])}

class ExplainRequest(BaseModel):
    use_ai: bool = False

class AIResult(BaseModel):
    explanation: str
    suggested_code: str

class Explanation(BaseModel):
    meaning: str
    danger: str
    impact: str
    practice: str
    location: str
    original: str
    suggestion: str
    kind: str
    ai: AIResult | None
    ai_error: str | None

@app.post("/api/v1/scans/{scan_id}/findings/{index}/explain", response_model=Explanation)
def explain_finding(scan_id: int, index: int, body: ExplainRequest):
    findings = get_scan(scan_id)["findings"]
    if not 0 <= index < len(findings):
        raise HTTPException(404, "Finding not found")
    result = explain(findings[index])
    if body.use_ai:
        result["ai"], result["ai_error"] = enrich(findings[index])
    return result

class PatchRequest(BaseModel):
    replacement: str | None = None

def _patching(fn):
    try:
        with closing(db()) as c, c:
            return fn(c)
    except LookupError as e:
        raise HTTPException(404, str(e))
    except patches.PatchError as e:
        raise HTTPException(409, str(e))

@app.post("/api/v1/scans/{scan_id}/findings/{index}/patch", status_code=201)
def create_patch(scan_id: int, index: int, body: PatchRequest):
    findings = get_scan(scan_id)["findings"]
    if not 0 <= index < len(findings):
        raise HTTPException(404, "Finding not found")
    return _patching(lambda c: patches.create(c, scan_id, index, findings[index], body.replacement))

@app.get("/api/v1/scans/{scan_id}/patches")
def scan_patches(scan_id: int):
    return _patching(lambda c: patches.list_for(c, scan_id))

@app.get("/api/v1/patches/{patch_id}")
def get_patch(patch_id: int):
    return _patching(lambda c: patches.get(c, patch_id))

@app.post("/api/v1/patches/{patch_id}/{action}")
def patch_action(patch_id: int, action: Literal["accept", "reject", "apply", "verify"]):
    if action in ("accept", "reject"):
        return _patching(lambda c: patches.decide(c, patch_id, action))
    return _patching(lambda c: getattr(patches, action)(c, patch_id))
