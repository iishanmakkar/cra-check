# Security Policy — cra-check

## Reporting a vulnerability

- **Contact:** open a private GitHub security advisory on this repository (Security → Report a vulnerability), or email the maintainer listed on the profile.
- **Acknowledgement:** within 72 hours.
- This tool is a static, offline auditor: it reads local files and (optionally) invokes Syft/Trivy already installed on your PATH. It sends nothing anywhere.

## Scope

Vulnerabilities in `cra_check.py` itself (e.g., command injection via crafted filenames, path traversal in output handling). Not in scope: findings the tool reports about *your* repositories.

## Safe harbor

Good-faith research reported privately before public disclosure will not be met with legal action.
