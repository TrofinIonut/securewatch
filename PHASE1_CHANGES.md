# SecureWatch — Phase 1 changes

## Purpose

Improve the production security boundary and make the configuration checks independently testable before moving on to broader integration and detection tests.

## Changes

1. Added `backend/config/securityConfig.js` as the shared source for JWT-secret handling, production validation, and development-only test-route policy.
2. Updated token issuance and token verification to use the same secret provider. A missing or placeholder JWT secret now prevents production startup.
3. Production readiness now fails on a missing, short, default, or placeholder administrator password; on a placeholder JWT secret; and when runtime data reset or globally disabled CSRF enforcement is enabled.
4. `/api/test` and its dedicated strict rate limiter are mounted only when `NODE_ENV` is not `production`.
5. Added nine dependency-free Node.js tests, invoked using `npm test`.
6. Updated PowerShell integration tests to read configured local admin credentials without printing them, and made all three integration-test report paths portable.
7. Updated the README with the new development/production boundary and test instructions.
8. Corrected the deep PowerShell integration suite to test React routes on the frontend server (port 3000 by default) and API/security endpoints on the backend server (port 5000 by default). Added environment-variable overrides and a clearer frontend preflight result.

## Validation performed

- `node --check` passed for all JavaScript files in this archive.
- `npm test` passed: 9 tests, 0 failures.

## Not yet validated

- Full backend/frontend dependency installation and application smoke tests were not run in this environment.
- PowerShell integration suites were not executed here.
- No production deployment or external security assessment was performed.

## Important usage note

Run the PowerShell integration suites against the local development backend (`npm run dev:backend`). The `/api/test` routes intentionally return 404 in production.
