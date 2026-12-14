# Security Policy (`pc-sentinel`)

## Supported Scope
`pc-sentinel` is a local-only, zero-dependency Windows 10 Blue Team endpoint auditing and hardening toolkit.

## Operational Safety
- `sentinel_audit.py` operates strictly in read-only mode and never reads the contents of `.env` or credential files (metadata inventory only).
- `harden_windows_blueteam.ps1` defaults to `-AuditOnly` (dry-run) and never applies system changes unless `-Apply` is passed explicitly from an elevated Administrator PowerShell.
- All local telemetry (`local_state/baseline.json`, `local_state/reports/`, `local_state/dashboard.html`) is excluded via `.gitignore` so workstation-specific IPs, paths, or usernames are never committed.
