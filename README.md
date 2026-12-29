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
