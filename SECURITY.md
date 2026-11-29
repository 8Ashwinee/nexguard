# Security Policy

## Supported Versions

Security updates are applied directly to the `main` branch of NexGuard.

## Security Model

NexGuard is designed to run locally on a single host (`127.0.0.1` by default) and should be exposed remotely only through an authenticated SSH tunnel or an explicit reverse proxy with TLS. The web panel runs unprivileged and delegates privileged operations (packet capture via `CAP_NET_RAW`, `nftables` actions, and service state toggles) to minimal, dedicated helper units.

## Reporting a Vulnerability

Please do not open public GitHub issues for undisclosed security vulnerabilities (such as authentication bypass, CSRF bypass, privilege escalation, or HTML/XSS injection in untrusted log fields).

Instead, report vulnerabilities via [GitHub Private Vulnerability Reporting](https://github.com/m3lonxd/nexguard/security/advisories/new) with reproduction steps, affected component paths, and potential impact. Reports are reviewed promptly and credited upon remediation if desired.
