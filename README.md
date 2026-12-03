# SecureWatch

SecureWatch is a full-stack web application security monitoring platform developed as a bachelor's thesis project.

It inspects incoming HTTP requests before protected Express routes are executed, detects known attack patterns, calculates risk, stores evidence, and presents security incidents through a React dashboard.

## Main Features

- Express middleware for request inspection
- Rule-based detection of common web attacks
- Input normalization for encoded and obfuscated payloads
- Behaviour analysis and risk scoring
- Incident evidence and alert workflows
- Real-time dashboard updates using Socket.IO
- Role-based access control
- Blocked and trusted IP management
- CSRF protection
- Security policy configuration
- External Express application integration
- Controlled attack simulator
- Audit trail and diagnostic tools

## Detected Attack Categories

SecureWatch includes rules and behaviour checks for examples such as:

- SQL Injection
- Cross-Site Scripting
- Path Traversal
- Command Injection
- NoSQL Injection
- Server-Side Template Injection
- XML External Entity attacks
- Brute-force activity
- Rate abuse
- Honeypot access
- CSRF validation failures

## Technology Stack

### Backend

- JavaScript
- Node.js
- Express.js
- Socket.IO
- JWT authentication
- JSON-based persistence

### Frontend

- React
- JavaScript
- HTML
- CSS
- Axios
- Socket.IO Client

## Architecture

A request passes through the following security pipeline:

```text
Incoming HTTP request
        |
        v
Express security middleware
        |
        v
Input normalization
        |
        v
Rule and behaviour analysis
        |
        v
Risk scoring
        |
        v
Allow, record, alert, block request, or block IP
        |
        v
Incident storage and real-time dashboard
```

## Requirements

- Node.js 22 or newer
- npm 10 or newer

## Frontend build system

The supported frontend build system is Create React App (`react-scripts` 5.0.1). The Vite migration was not retained because the production build did not complete successfully. The checked-in `frontend/package-lock.json` remains the source of truth for frontend dependencies. CRA build and test dependencies are development dependencies; the frontend runtime dependency audit was clean in the latest audit supplied with this project, while the full development/build-tool audit still reports issues in the legacy CRA toolchain.

If this source is extracted over a folder that previously received the incomplete Vite migration, run `powershell -ExecutionPolicy Bypass -File .\RESTORE_CRA.ps1` from the project root. The script backs up stale Vite files and the current frontend `node_modules`, installs the CRA lockfile with `npm ci`, then runs tests and the production build. It does not replace `.env` files or runtime JSON data.

## Installation

Clone the repository:

```bash
git clone https://github.com/TrofinIonut/securewatch.git
cd securewatch
```

Install all dependencies and create local environment files:

```bash
npm run setup
```

For local development, the copied `backend/.env` template supports the development workflow. Before a production-readiness review, replace `SECUREWATCH_ADMIN_PASSWORD` and `SECUREWATCH_AUTH_SECRET` with unique, non-placeholder values and set `SECUREWATCH_INSPECTION_FAILURE_MODE=closed`. Configure `TRUST_PROXY` only when the backend is behind a known reverse proxy; `true` means exactly one trusted hop. Production startup now refuses unsafe values. Keep `NODE_ENV=development` when running the local integration suites.

Run the project health check:

```bash
npm run doctor
```

Start the development environment:

```bash
npm run dev
```

The application will normally be available at:

```text
Frontend: http://localhost:3000
Backend:  http://localhost:5000
```

## Production-Style Local Run

Create the frontend production build:

```bash
npm run build
```

Check production readiness:

```bash
npm run check:prod
```

Start the application:

```bash
npm run start:prod
```

Open:

```text
http://localhost:5000
```

## Environment Configuration

Example environment files are included:

```text
backend/.env.example
frontend/.env.example
frontend/.env.production.example
```

Real `.env` files, runtime data, users, incidents, API keys, logs, and generated reports are excluded from version control.

Never commit real passwords, authentication secrets, email credentials, or integration API keys.

## Available Commands

```bash
npm run setup
npm run doctor
npm run dev
npm run dev:backend
npm run dev:frontend
npm run build
npm run check:prod
npm run start:prod
npm test
npm run check:syntax
npm run test:frontend
npm run test:all
```

## Phase 2 hardening changes

- Existing sessions are checked against the current account and token version; logout, password changes, role changes, deactivation and explicit revocation invalidate prior tokens.
- Realtime incident feeds require an active analyst or administrator session; viewer accounts do not subscribe to the feed.
- Request body and URL sizes are bounded before and after parsing, with hard application ceilings.
- Client IP resolution relies on Express's proxy-validated address. `TRUST_PROXY` is restricted to `false`, `true` (one hop), or an integer from 0 to 10.
- Incident evidence, historical log views, request errors, manual alerts, IP-management reasons and analyst workflow notes redact credential-like data and apply length limits.
- Behaviour-analysis state, CSRF state, simulator workloads and audit history are bounded.
- JSON persistence uses unique temporary files and atomic replacement, with owner-only POSIX permissions where supported.
- Production inspection is fail-closed, and production checks reject malformed origins and unsafe proxy settings.
- A GitHub Actions workflow runs dependency-free security regression tests and JavaScript syntax checks on Node.js 22 and 24.

See [PHASE2_HARDENING.md](PHASE2_HARDENING.md) for the change inventory and remaining limitations.

## Phase 1 hardening changes

- Production startup validates the JWT signing secret and administrator password and refuses placeholder/default values.
- Production startup refuses `ALLOW_RESET_DATA=true` and `CSRF_ENFORCEMENT_DISABLED=true`.
- Token creation and verification use one shared authentication-secret provider; the development fallback is not accepted in production.
- Controlled `/api/test` routes and their strict test limiter are mounted only outside production.
- Integration test scripts read local administrator credentials from process environment or `backend/.env` without printing them.
- The deep-test report is written beside the script instead of to a developer-specific Windows path.

These changes harden the local production-startup path. They do not, by themselves, certify the application as production-ready or replace a full security review.

## Testing

Run the dependency-free security regression suite and source syntax check with:

```bash
npm test
npm run check:syntax
npm run test:frontend
npm run test:all
```

The repository also includes PowerShell integration suites for detection quality, authentication, role permissions, and application workflows. These suites use the controlled `/api/test` endpoints, which are available only when `NODE_ENV` is not `production`. The GitHub Actions workflow runs the dependency-free regression suite and syntax check on Node.js 22 and 24.

To run the integration suites locally:

1. Ensure `backend/.env` uses `NODE_ENV=development` and keep the development-only credentials on your local machine.
2. Start the backend in one terminal:

   ```bash
   npm run dev:backend
   ```

3. For the deep integration suite, start the React frontend in a second terminal:

   ```bash
   npm run dev:frontend
   ```

4. In a third terminal, run the relevant PowerShell script:

   ```powershell
   ./test-securewatch-deep-fixed.ps1
   ./test-securewatch-detection-quality.ps1
   ./test-securewatch-roles.ps1
   ```

The current `test-securewatch-deep-fixed.ps1` checks the frontend SPA shell, React mount point and JavaScript assets at `http://localhost:3000`, while it checks backend APIs at `http://localhost:5000`. SecureWatch currently uses tab-based navigation rather than separate `/dashboard`, `/alerts` and similar URL routes, so the script does not incorrectly treat those paths as required endpoints. To use different ports, set `SECUREWATCH_FRONTEND_URL` and `SECUREWATCH_BACKEND_URL` in the PowerShell session before running the script. The older `test-securewatch-deep.ps1` is retained as the original test; use the `-fixed` script for current testing.

The production server does not mount `/api/test` routes. Do not enable test-only routes in a public deployment.

The included tests demonstrate behaviour against selected test cases. They do not prove complete detection of every possible web attack.

## Limitations

SecureWatch is an academic prototype and is not a replacement for an enterprise Web Application Firewall or intrusion-detection platform.

Current limitations include:

- rule-based detection may miss unknown attacks
- false positives and false negatives are possible
- JSON storage is not intended for large deployments
- performance under sustained production traffic has not been fully benchmarked
- the project does not inspect raw network packets
- broader adversarial and cross-platform testing would be required for production use

## Future Improvements

Possible future work includes:

- database-backed persistence
- larger labelled security benchmarks
- performance and load testing
- stronger anomaly detection
- external email or messaging notifications
- improved reporting and retention policies
- protection against log tampering
- comparison with established WAF and IDS tools

## Author

**Andrei-Ionuț Trofin**

- GitHub: https://github.com/TrofinIonut
- LinkedIn: https://www.linkedin.com/in/andrei-ionu%C8%9B-trofin-575836330/

Bachelor of Science in Informatics  
West University of Timișoara

## Disclaimer

Use the simulator and security-testing functionality only on systems that you own or have explicit permission to test.
