# Antigravity project instructions

You are working on SecureScan, a local-first defensive web security assessment tool.

## Product constraints
- Build real, testable defensive assessment features; never fabricate scan results.
- Require explicit authorization for each scan.
- Default to passive, non-destructive checks.
- Never add credential theft, persistence, destructive testing, stealth, or data extraction.
- Enforce target scope, block loopback/private/link-local/reserved destinations, cap request rates, and set strict timeouts.
- Treat DNS resolution and redirects as security boundaries. Do not follow redirects unless every hop is revalidated.
- Do not claim production readiness or an independent security audit.

## Current implementation
- FastAPI API in backend/app
- Passive HTTP header/configuration review in backend/app/scanner.py
- React/Vite dashboard in frontend/src
- Python tests in backend/tests

## Next priorities
1. Review and harden target validation against DNS rebinding and redirect/SSRF edge cases.
2. Add automated API tests for authorization enforcement and safe target rejection.
3. Add TLS certificate metadata checks with clear limitations.
4. Add persistent scan history and downloadable reports.
5. Improve frontend loading, errors, accessibility, and scan detail views.
6. Add CI and Docker only after tests cover the core behavior.

Run backend tests and frontend production build after each meaningful change. Keep changes small and document limitations.
