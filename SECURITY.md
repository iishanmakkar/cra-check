# Security Policy — cra-check

## Reporting a vulnerability

- **Contact:** open a private GitHub security advisory on this repository (Security → Report a vulnerability), or email the maintainer listed on the profile.
- **Acknowledgement:** within 72 hours.
- `cra_check.py` itself is static and makes **no network calls** — it only reads local files. Optional Syft, Trivy or Grype scans, if you have those binaries installed and the tool invokes them, may independently fetch vulnerability databases from the internet; that traffic is initiated by those third-party scanners, not by cra-check. cra-check sends nothing anywhere on its own.

## Scope

Vulnerabilities in `cra_check.py` itself (e.g., command injection via crafted filenames, path traversal in output handling). Not in scope: findings the tool reports about *your* repositories.

## Safe harbor

Good-faith research reported privately before public disclosure will not be met with legal action.
