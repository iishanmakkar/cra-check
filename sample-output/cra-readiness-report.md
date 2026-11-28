# EU CRA Technical Readiness Audit — cra-check (`v1.1.0`)
**Generated:** 2026-11-28 08:29 UTC | **Readiness Score:** `60/100`
**Classification hint:** `DEFAULT_CATEGORY (likely)`

> *Disclaimer: Engineering readiness assessment only; does not constitute legal advice under Regulation (EU) 2024/2847.*

## Audit Summary
| Check | Status | Details |
| :--- | :--- | :--- |
| Coordinated Vulnerability Disclosure Contact | **PASS** | SECURITY.md / security.txt found |
| Deterministic Dependency Lockfiles | **PASS** | Found: pyproject.toml |
| Machine-Readable SBOM (CycloneDX/SPDX) | **FAIL** | No SBOM found and `syft` not installed on PATH |
| Automated CI/CD Pipeline | **PASS** | CI configuration detected for automated release SBOMs |
| Known Exploitable Vulnerabilities Check | **SKIP** | Install `trivy` or `grype` for automated CVE triage |

## Immediate Action Items Before EU Shipment
1. **Article 14 Reporting (Binding Now):** Ensure an on-call runbook exists to file an ENISA early warning within **24 hours** of any actively exploited vulnerability.
2. **SBOM Automation:** Attach CycloneDX SBOM generation to every release tag in CI/CD.
3. **Disclosure Policy:** Host `SECURITY.md` and `/.well-known/security.txt` with a monitored security inbox.
