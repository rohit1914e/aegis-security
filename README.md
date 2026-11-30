<div align="center">

# Aegis

**Security monitoring for domains you own: it proves ownership first, runs real TLS, header, cookie and DNS checks, and tells you what changed since the last scan.**

Every finding carries the evidence that was observed and how to fix it. Dependencies are checked against the public OSV database.

[![CI](https://github.com/rohit1914e/aegis-security/actions/workflows/ci.yml/badge.svg)](https://github.com/rohit1914e/aegis-security/actions/workflows/ci.yml)
![Next.js 16](https://img.shields.io/badge/Next.js-16-000?logo=nextdotjs)
![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178c6?logo=typescript&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-17-336791?logo=postgresql&logoColor=white)

<img src="docs/screenshots/overview.png" alt="Aegis overview: score, open findings, domains and recent alerts" width="900" />

</div>

## What it does

- **Ownership before scanning.** A domain is scanned only after you publish a DNS TXT record or a file under `/.well-known/`. Ownership is re-checked daily; after three failed re-checks scanning stops and an alert is raised.
- **Real checks.** TLS and certificate (expiry, chain, protocol, key strength), HTTP security headers (HSTS, CSP, framing, referrer, permissions), cookie flags, redirects to HTTPS, and DNS (SPF, DMARC, CAA, DNSSEC). Each finding stores what was seen, why it matters and the fix.
- **A score you can explain.** 100 minus a fixed deduction per finding (critical 40, high 15, medium 6, low 2), mapped to a letter grade. The analytics page shows where points are lost.
- **Diffs and alerts.** Each scan is compared with the previous one: new issues, fixed issues, headers that disappeared, score drops, certificates nearing expiry, new vulnerabilities. Each condition alerts once, in the app and (if SMTP is configured) by email.
- **Dependency check.** Upload `package-lock.json`, `requirements.txt`, `Pipfile.lock`, `poetry.lock`, `Cargo.lock` or `composer.lock`. Pinned packages are looked up on OSV.dev; severity comes from the CVSS vector, with fixed versions listed. Only names and versions are sent.
- **Teams.** Owner, editor and viewer roles enforced on the server, email invitations with single-use links, scheduled scans (6 hours to weekly).

| Domain scan | Alerts |
| --- | --- |
| <img src="docs/screenshots/domain.png" alt="A domain with findings, evidence and scan history" /> | <img src="docs/screenshots/alerts.png" alt="Alerts for new issues and a score drop" /> |
| **Dependencies** | **Analytics** |
| <img src="docs/screenshots/dependencies.png" alt="Vulnerable dependencies from a lockfile with CVSS and fixed versions" /> | <img src="docs/screenshots/analytics.png" alt="Score history and points lost by area" /> |

## Safety of the scanner itself

A scanner is a tempting SSRF tool, so the network layer is built defensively:

- Hostnames only (no IP literals, ports, credentials). Each name is resolved once, every address is checked against private, loopback, link-local, metadata and reserved ranges, and the connection is pinned to the vetted address, so DNS rebinding can't swap it afterwards.
- Redirects are followed manually and each hop is validated again. Response size, time and redirect count are capped.
- Ports are limited to 80 and 443. Scans, verifications and uploads are rate limited in PostgreSQL.
- Secrets seen during a scan (cookie values) are redacted before storage.

## Architecture

- **Next.js 16 App Router** with Server Components and Server Actions; permissions are checked in every action and route, and a workspace you don't belong to is a 404.
- **Prisma 7 + PostgreSQL.** A partial unique index allows only one running scan per domain, so concurrent requests can't double-scan.
- **Scheduler.** `npm run worker` runs due scans every minute, or call `POST /api/cron/tick` with `Authorization: Bearer $CRON_SECRET` from any scheduler. Scans stuck for 15 minutes are failed automatically.

## Getting started

Requires Node.js 20.9+ and PostgreSQL 15+.

```bash
git clone https://github.com/rohit1914e/aegis-security.git
cd aegis-security
npm install
cp .env.example .env     # set DATABASE_URL, APP_URL, CRON_SECRET
npm run db:deploy
npm run db:seed          # optional demo workspace (needs internet for the OSV lookup)
npm run dev              # http://localhost:3150
npm run worker           # optional: scheduled scans
```

Demo accounts, password `aegis-demo-2026`: `nisha@example.com` (owner) and `dev@example.com` (viewer). The seed runs the real scanner against two small local servers (one hardened, one deliberately weak), so the findings, score history and diff are genuine scan output; the demo domains are marked verified directly because the ownership check itself is covered by tests.

## Testing

```bash
npm test             # Vitest, real PostgreSQL and local TLS/HTTP servers
npm run test:e2e     # Playwright against a production build
npm run typecheck && npm run lint
```

- **Unit and integration (236 tests):** SSRF policy and safe requests, TLS and certificate checks against generated certificates, header, cookie and DNS analysis, scoring, diffs and alerts, the full scan pipeline, ownership verification, scheduler claiming, dependency parsing, CVSS scoring and OSV handling.
- **End to end (4 tests):** workspace creation, adding a domain and its verification instructions, refusal of internal targets, invitations with role limits and single-use links, 404 for outsiders, cron secret, security headers, phone layout.

CI runs all of it on every push.

## Known limitations

- Scans are black-box and shallow: no crawling, no authenticated scanning, no active exploitation. It reports configuration, not application bugs.
- Dependency checks cover pinned versions in lockfiles; unpinned requirements are skipped and counted.
- Email needs an SMTP URL; without it alerts are recorded in an outbox instead.
- No billing, SSO or API tokens.

## License

[MIT](LICENSE) © 2026 Rohit A
