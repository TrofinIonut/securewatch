# SecureWatch Phase 2 — Defensive Engineering Changes

This document records the additional safeguards and regression checks added after Phase 1. The goal is to reduce avoidable security and reliability failures in the current single-instance academic prototype, not to claim that SecureWatch is a production-grade WAF or that it has passed an external penetration test.

## Authentication and account lifecycle

- JWT verification is restricted to HS256 and pins the expected issuer and audience.
- Access tokens have a bounded lifetime (default eight hours; the configured value is clamped to at most eight hours).
- Every authenticated API request resolves the account again and checks that it still exists, is active, and has the token version stored in the account record.
- Password changes, account deactivation, role changes, session revocation and logout increment the account token version. Existing tokens therefore stop working on their next request.
- Realtime incident subscriptions require a current authenticated analyst or administrator session. Viewer accounts keep normal viewer access without opening the incident event socket.
- New passwords use PBKDF2-HMAC-SHA-512 with 220,000 iterations and a random salt. Existing 100,000-iteration PBKDF2 records remain verifiable and are upgraded after a successful login.
- Password values are size-bounded, comparisons use constant-time digest comparison, and unknown usernames perform a dummy hash operation to reduce account-enumeration timing differences.

## Request and network boundaries

- Request bodies default to 64 KiB and URLs to 8 KiB. Operators may tune them, but application-level hard ceilings are 1 MiB and 64 KiB respectively.
- Known oversized requests are rejected before parsing; parsed and chunked request bodies are checked again after parsing.
- `TRUST_PROXY` accepts only `false`, `true` (exactly one trusted proxy hop), or an integer from 0 to 10. Invalid settings fail closed in development and block production configuration validation. Do not set it based on guesswork; configure the actual proxy hop count.
- IP-based controls use Express's proxy-validated `req.ip`, not arbitrary `X-Forwarded-For` or `X-Real-IP` values supplied by the caller.
- The simulator's source-IP override is accepted only on development `/api/test/` endpoints, with a simulation marker and an IPv4 address from a documentation-only range.
- Production configuration rejects malformed frontend origins, including paths, query strings, fragments and embedded credentials.

## Evidence, logs and privacy

- Request evidence is recursively redacted for password, token, cookie, authorization, API-key, secret, session, CSRF, card and other sensitive fields before persistence or presentation.
- Bearer credentials, JWT-shaped strings, credential-like URL parameters and XML credential elements are sanitized in text previews.
- Historical log and matched-rule views are sanitized when read as well as when new data is written.
- Manual alerts normalize IP addresses, restrict severity values, and redact/bound messages, endpoints and titles before persistence or email delivery. IP block/whitelist reasons are similarly bounded and sanitized before storage and console output.
- Analyst incident and alert workflow notes are redacted and bounded in length and count.
- Error responses and error logs omit raw request bodies, headers, stack traces and attacker-controlled error messages. Request identifiers and safe error metadata remain available for diagnosis.
- Retention cleanup removes expired attack logs, alerts, signatures and audit events based on the configured retention policy (bounded to 1–365 days).

## Resource and persistence safeguards

- Behaviour-analysis maps, tracked paths, CSRF token state, audit history and simulator workloads have explicit bounds.
- Simulator timeouts, iteration counts and delays are clamped to safe maximum values.
- JSON stores use unique same-directory temporary files, exclusive creation, file sync and atomic rename. Sensitive files are created with owner-only POSIX permissions where supported.
- API-key digests are validated and compared using a timing-safe comparison.
- Production inspection is fail-closed. A configured `SECUREWATCH_INSPECTION_FAILURE_MODE=open` is rejected in production.
- The production-readiness command reports architectural limitations rather than silently presenting the local JSON/in-memory design as horizontally scalable.

## Regression coverage

Run:

```bash
npm test
npm run check:syntax
```

The dependency-free Node test suite covers selected cases for configuration validation, attack-category detections, normalization, benign-text false positives, session state, request-size limits, redaction, trusted IP resolution, password hashing compatibility, workflow-note limits, simulator limits, realtime role restrictions, atomic file writes and API-key digest comparison.

A GitHub Actions workflow runs those tests and JavaScript syntax checks on Node.js 22 and 24 for pushes to `main`/`master`, pull requests and manual workflow dispatches.

PowerShell integration tests are provided separately:

```powershell
.\test-securewatch-deep-fixed.ps1
.\test-securewatch-detection-quality.ps1
.\test-securewatch-roles.ps1
```

The fixed deep test checks the actual frontend contract: the SPA shell, React root and script assets. SecureWatch currently uses tab-based navigation within a single page; it does not define `/dashboard`, `/alerts` and similar independent URL routes.

## Known limitations — do not expose as a public production service

- The backend uses local JSON-file persistence. It is not a transactional database and does not support multiple concurrent application instances safely.
- Rate-limit, CSRF and behaviour-analysis state is process-local and is not shared across instances.
- The frontend currently stores its JWT in `localStorage`; a successful XSS vulnerability could expose it. An HttpOnly, Secure, SameSite cookie design and corresponding CSRF model would be needed before internet-facing use.
- Rule-based inspection has false positives and false negatives. The added unit tests cover selected synthetic examples, not the full attack space.
- No sustained-load benchmark, cross-platform PowerShell run, complete frontend build, dependency audit or independent penetration test was run as part of this source-only hardening pass.
- A clean test run is evidence that the tested cases passed. It is not proof that the application is secure or production-ready.

The strict production readiness check intentionally blocks startup while the major architectural warnings remain. Do not bypass that gate to deploy SecureWatch publicly.
