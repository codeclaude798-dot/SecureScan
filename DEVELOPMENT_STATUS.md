[Reading 43 lines from start (total: 43 lines, 0 remaining)]

# SecureScan development status

Updated: 30 November 2026

## Current alpha milestone (0.2.0)

- [x] Separate workspace created; existing PrivateNet workspace left untouched.
- [x] FastAPI backend and React/Vite dashboard.
- [x] Passive HTTP response security-header review.
- [x] Authorization acknowledgement required by scan endpoint.
- [x] Public IP validation for all resolved DNS answers.
- [x] DNS answers pinned in the HTTP connector to reduce DNS-rebinding/SSRF risk.
- [x] DNS lookup moved off the async event loop.
- [x] Redirects are observed but never followed.
- [x] TLS verification enabled; selected TLS/certificate metadata and expiry observations exposed when available.
- [x] Local SQLite scan history and saved scan retrieval.
- [x] Downloadable JSON report.
- [x] Local Windows startup script.
- [x] Open-source contribution and security policy documents.
- [x] GitHub Actions CI workflow added.
- [x] Backend tests: 13 passed.
- [x] Frontend production build: passed.
- [x] Local API health check: HTTP 200.
- [x] Localhost target rejection smoke test: HTTP 400.
- [ ] npm audit could not complete because the local npm registry TLS certificate chain validation failed; dependency audit remains outstanding.

## Running locally

- Dashboard: http://127.0.0.1:5173
- API docs: http://127.0.0.1:8000/docs
- API health: http://127.0.0.1:8000/health

## Known limitations

This remains alpha software, not a production-grade vulnerability scanner. The current scan is passive and makes one GET request without downloading the response body. It checks response headers and selected TLS connection metadata. It does not detect SQL injection, XSS, authentication or authorization flaws, business-logic vulnerabilities, exposed services, or exploitable vulnerabilities. TLS metadata can be unavailable depending on the HTTP client's connection lifecycle. A broader security review, dependency audit, packaging, CI execution on GitHub, and independent testing are still required before a stable public release.

## Next milestones

1. Add richer passive TLS/certificate validation and response-policy checks.
2. Add HTML/PDF exports and more integration/security tests.
3. Resolve the local npm audit certificate-chain issue and review dependency advisories.
4. Publish to a dedicated GitHub repository and verify CI on GitHub.
5. Conduct an independent security review before recommending production use.

[executed on device: DESKTOP-UB0UJL9 (aaa468d0-054f-464d-82b6-42e07a937410)]