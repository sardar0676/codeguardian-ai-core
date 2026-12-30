# Status
Milestone 4: implemented, partly verified.
Done: patch review UI, accept/reject, apply to a working copy stored in SQLite, static re-scan comparison.
DB: new tables scan_sources and patches (created automatically; existing data untouched).
Not verified: new HTTP endpoints, UI rendering, TypeScript check, production build.
Not implemented: runtime verification, frontend component tests, endpoint tests, multi-line statement fixes, report export.
Run: see README.md. Tests:
    (cd backend && python -m unittest discover -s tests -t .)
    (cd frontend && npm test && npm run build)

## B608 investigation
Changed: f-string normalization for Bandit, verification reason and same-CWE handling, constant concatenation, retry after failure.
Pending: real-Bandit tests and production build on the developer machine (not run in build environment).
