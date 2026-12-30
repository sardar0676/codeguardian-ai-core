# CodeGuardian AI
Requires Python 3 and Node 22+ (Fedora: `sudo dnf install nodejs npm`).

## Backend (terminal 1)
    cd backend
    python3 -m venv .venv && source .venv/bin/activate
    pip install -r requirements.txt
    uvicorn app.main:app --host 127.0.0.1 --port 8000

## Frontend (terminal 2)
    cd frontend
    cp .env.example .env
    npm install
    npm run dev
Open http://localhost:5173

## Tests
    (cd backend && source .venv/bin/activate && python -m unittest discover -s tests -t .)
    (cd frontend && npm test && npm run build)

No authentication yet: keep it bound to localhost.
Score = 10000 / (100 + penalty); critical 10, high 6, medium 3, low 1. Internal metric only.

## Optional AI
    cd backend && cp .env.example .env   # set AI_PROVIDER and AI_MODEL
    set -a; source .env; set +a
    uvicorn app.main:app --host 127.0.0.1 --port 8000
Without this, explanations are rule-based. AI is called only when you click Ask AI.

## Patch workflow
Open a finding: Propose fix (rule or AI) → Accept/Reject → Apply → Verify.
Upload files again for scans made before this milestone (their source was not stored).

Endpoints under /api/v1: POST scans/{id}/findings/{n}/patch, GET scans/{id}/patches,
GET patches/{id}, POST patches/{id}/{accept|reject|apply|verify}

- Verification is static only (re-scan). Uploaded code is never executed; runtime verification is not implemented.
- A pass means the finding disappeared and none appeared. It does not prove the code still works.
- Each patch applies alone to the original; patches are not combined.
- Uploaded source is now stored in codeguardian.db, including any secrets in it. Do not share that file.

### Verification rules
A patch passes only if the original finding is gone, no new finding of any kind appears and Bandit did not fail.
The same CWE reported on patched lines counts as unresolved. Bandit is given a copy with the unneeded `f`
removed from placeholder-free f-strings (identical program; avoids a B608 false positive).
A failed patch can be re-verified or replaced.
