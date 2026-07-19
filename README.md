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

- Node.js 18 or newer
- npm 9 or newer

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

Open `backend/.env` and replace the example administrator password and authentication secret before starting the application.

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
```

## Testing

The project was tested using:

- malicious request examples
- benign request examples
- encoded and obfuscated payloads
- API and authentication checks
- role and permission checks
- CSRF validation
- IP blocking and trusted-IP workflows
- frontend production builds
- production-readiness checks

The included tests demonstrate the behaviour of the prototype against the selected test cases. They do not prove complete detection of every possible web attack.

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
