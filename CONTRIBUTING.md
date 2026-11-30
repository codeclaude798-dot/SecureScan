# Contributing

Thanks for considering a contribution to SecureScan.

## Project principles

- Keep the project local-first and free to run.
- Prefer passive, non-destructive checks.
- Require explicit authorization before assessing a target.
- Treat SSRF and DNS-rebinding prevention as security-critical.
- Never claim that a configuration observation proves exploitability.
- Do not add cloud services, paid APIs, or telemetry without explicit opt-in and documentation.

## Development setup

1. Install Python 3.11+ and Node.js 20+.
2. Follow the manual setup steps in README.md.
3. Run backend tests with `python -m pytest -q` from backend.
4. Run the frontend production build with `npm run build` from frontend.

## Pull requests

- Explain the problem and the proposed change.
- Add or update tests for behavior changes.
- Document new checks, their limitations, and network behavior.
- Keep dependencies minimal and explain new runtime dependencies.
- Do not include scan databases, secrets, credentials, or personal target data.
