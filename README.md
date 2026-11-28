# Aegis

> **Work in progress.** This project is being built and is not finished yet. Features described below are planned until this notice is removed.

Aegis is a security monitoring platform for domains you own. It verifies ownership (DNS TXT record or a file under `/.well-known/`) before it will scan anything, then checks HTTP security headers, cookies, TLS certificates and protocol, DNS records (CAA, SPF, DMARC, MX, DNSSEC) and uploaded dependency lockfiles against OSV.dev. Scans are scored with a documented rubric, kept as history with diffs, scheduled, and turned into alerts and PDF reports.

All outbound requests go through an SSRF-safe network layer that resolves once, rejects private and reserved address ranges, pins the connection to the vetted address and re-validates every redirect.

## License

MIT © 2026 Rohit A
