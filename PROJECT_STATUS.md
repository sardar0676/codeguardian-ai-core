# Status
Phase: 5 (explanations and remediation).
Done: rule-based explanations, line rewrites (CG002/5/6/9/10) or secure examples, optional OpenAI/Anthropic/Ollama provider, explain endpoint, side-by-side UI.
Not verified: explain endpoint over HTTP, live AI providers, UI build and rendering.
Limits: one line of context (source is not stored); redaction is pattern-based; no patch accept/reject; no component tests.
Next: verify, then patch review and re-scan verification.
## Run (Fedora)
    # Terminal 1
    cd backend && source .venv/bin/activate
    pip install -r requirements.txt
    uvicorn app.main:app --host 127.0.0.1 --port 8000
    # Terminal 2
    cd frontend && npm install && npm run dev
    # Tests
    (cd backend && python -m unittest discover -s tests -t .)
    (cd frontend && npm test && npm run build)
Optional AI setup: see README.md.
