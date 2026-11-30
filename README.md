# SecureScan

SecureScan is a free, local-first web security configuration reviewer for websites you own or are explicitly authorized to assess. It runs on your computer without a cloud account, paid API, or hosted scanner.

> **Alpha software:** SecureScan is not a production-grade vulnerability scanner and is not a substitute for a professional security assessment. Findings are configuration observations, not proof of exploitability.

## What it currently does

- Checks HTTPS usage and common browser security response headers.
- Reports selected TLS connection and certificate metadata when available.
- Reports HTTP status and observes (but does not follow) redirects.
- Resolves the target before connecting, rejects non-public IP addresses, and pins the connection to validated DNS answers to reduce DNS-rebinding/SSRF risk.
- Uses TLS certificate verification and bounded connection/read timeouts.
- Does not download the response body or submit exploit payloads.
- Saves scan history locally in SQLite and lets you reopen prior results.
- Provides downloadable JSON reports and a React dashboard.

## Current limitations

SecureScan currently performs a **passive HTTP response configuration review only**. It does not test SQL injection, XSS, authentication flaws, authorization flaws, insecure business logic, exposed services, or exploitable vulnerabilities. TLS metadata availability depends on the HTTP client's connection lifecycle and the target's TLS behavior. PDF reports, accounts, team sharing, scheduled scanning, and compliance scoring are not implemented.

The scanner makes one GET request to the exact URL entered. Redirects are not followed. Only globally routable IP destinations are accepted. These controls reduce risk but do not guarantee safety in every network environment. Run it only on systems for which you have permission.

## Requirements

- Windows 10/11, macOS, or Linux
- Python 3.11+
- Node.js 20+ and npm

## Quick start (Windows)

1. Clone or download this repository.
2. Double-click **start-windows.bat**.
3. Wait for the API and dashboard terminal windows to start.
4. Open http://127.0.0.1:5173.

The first start creates a Python virtual environment and installs dependencies. It also runs npm ci when frontend dependencies are not present. Both services bind to loopback only; they are not exposed to your LAN.

## Manual start

### Backend

```powershell
cd backend
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

### Frontend

In another terminal:

```powershell
cd frontend
npm ci
npm run dev
```

- Dashboard: http://127.0.0.1:5173
- API documentation: http://127.0.0.1:8000/docs
- API health: http://127.0.0.1:8000/health

## API

- `GET /health` — local API health check.
- `POST /api/v1/scan/url` — perform a passive review. JSON body:

```json
{
  "url": "https://your-authorized-domain.example",
  "authorized": true
}
```

- `GET /api/v1/scans` — recent scan history.
- `GET /api/v1/scans/{scan_id}` — retrieve a saved result.
- `GET /api/v1/scans/{scan_id}/report` — download a JSON report.

The SQLite database is created at `backend/securescan.db` and is ignored by Git. Scan history stays on this machine unless you choose to share the database or reports.

## Development and tests

```powershell
cd backend
.\.venv\Scripts\Activate.ps1
python -m pytest -q
```

```powershell
cd frontend
npm run build
```

## Roadmap

- [x] Passive HTTP security-header review
- [x] Public-IP validation and pinned DNS resolution
- [x] Authorization confirmation and redirect suppression
- [x] TLS connection/certificate metadata where available
- [x] Local SQLite scan history
- [x] JSON report download
- [x] Local dashboard
- [ ] PDF/HTML reports
- [ ] More passive checks and stronger integration/security tests
- [ ] CI, dependency policy, packaging, and release automation
- [ ] Independent security review before a stable release

## Responsible use

Use only against systems you own or have explicit permission to assess. Do not use SecureScan to evade access controls, disrupt services, or assess third-party systems without authorization. You are responsible for obtaining permission and complying with applicable law and service terms.

## License

MIT. See LICENSE.
