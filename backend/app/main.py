import json, os, sqlite3
from contextlib import closing
from fastapi import FastAPI, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from .ai import enrich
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
    return c

@app.get("/api/v1/health")
def health():
    return {"status": "ok"}

@app.post("/api/v1/scans", status_code=201)
def create_scan(file: UploadFile):
    data = file.file.read(MAX_UPLOAD + 1)
    if len(data) > MAX_UPLOAD: raise HTTPException(413, "File too large")
    try:
        result = scan(load(file.filename or "", data))
    except (ValueError, NotImplementedError, RuntimeError) as e:
        raise HTTPException(400, str(e))
    with closing(db()) as c, c:
        i = c.execute("INSERT INTO scans(name,result) VALUES(?,?)", (file.filename, json.dumps(result))).lastrowid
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
