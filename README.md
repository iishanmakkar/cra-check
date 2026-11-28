# cra-check

**EU Cyber Resilience Act (Regulation (EU) 2024/2847) — Scope Classifier & Repository Readiness Auditor.**

Zero-dependency Python CLI. Answers two questions in under a minute:

1. **Is my product in CRA scope — and at what risk class?** (`scope`)
2. **Is my repository ready: SBOM, disclosure policy, CVE posture?** (`scan`)

> Reporting duties under CRA Article 14 are binding **since 11 September 2026** (24-hour ENISA early warning). Full conformity applies **11 December 2027**. Not legal advice — engineering readiness only.
>
> Legal basis: Regulation (EU) 2024/2847, **OJ L, 2024/2847, 20.11.2024** (ELI: http://data.europa.eu/eli/reg/2024/2847/oj). For Annex III Class I, self-assessment (internal control, module A) is only available where harmonised standards, common specifications, or a European cybersecurity certification scheme at assurance level at least "substantial" are applied in full; otherwise notified-body module B+C or module H applies (Art. 32(2)).

## Install

```bash
pip install cra-check        # if published
# or just:
python cra_check.py --help
```

Requirements: Python 3.9+. Optional but recommended for `scan`: [Syft](https://github.com/anchore/syft) and [Trivy](https://github.com/aquasecurity/trivy) on PATH.

## Usage

**Scope wizard** — interactive classification (Annex III/IV) + non-EU CSIRT routing:

```bash
python cra_check.py scope -o my-scope.json
```

**Repository audit** — generates a readiness score (0–100), a classification hint, and a markdown report:

```bash
python cra_check.py scan --path . --name "Acme Gateway" --version 2.4.1
```

**Machine-readable output + CI gate** (exit 1 below threshold — drop into any pipeline):

```bash
python cra_check.py scan --path . --format json --min-score 40
```

## Sample output

```text
=== CRA Repository Audit Complete: Acme Gateway (Score: 40/100) ===
  [PASS] Coordinated Vulnerability Disclosure Contact: SECURITY.md / security.txt found
  [WARN] Deterministic Dependency Lockfiles: No standard lockfile detected at repo root
  [FAIL] Machine-Readable SBOM (CycloneDX/SPDX): No SBOM found; syft did not produce an SBOM (syft not installed on PATH)
  [PASS] Automated CI/CD Pipeline: CI configuration detected for automated release SBOMs
  [SKIP] Known Exploitable Vulnerabilities Check: Install `trivy` or `grype` for automated CVE triage
```

A generated SBOM is only accepted as evidence when it parses and contains at least one component; a stale SBOM left in a reused `--out-dir` is never scanned or reported as current. An empty or failed vulnerability scan is reported as `SKIP` with the reason — never as "0 CVEs PASS". `grype` is tried whenever `trivy` produces no usable scan result.

## What it checks

| Check | Why (CRA basis) |
| :--- | :--- |
| Coordinated vulnerability disclosure contact | Annex I Part II — vulnerability handling + published contact |
| Machine-readable SBOM (CycloneDX/SPDX) | Annex I Part I — SBOM in a commonly used format |
| Deterministic dependency lockfiles | Reproducible builds → accurate SBOM |
| CI/CD pipeline | Automated per-release SBOM generation |
| Known exploitable CVEs | Art. 14 — actively exploited vulnerabilities trigger the 24h clock |
| Classification hint (Annex III/IV) | Keyword heuristic over product/repo/README — possible category, not a determination |

## Non-EU manufacturers

If you sell connected hardware/software into the EU/EEA, the CRA applies to you even with no EU office. Reports route through the statutory fallback: EU Authorised Representative → Importer → Distributor → Member State with the most users.

## Disclaimer

This tool performs a point-in-time engineering readiness assessment. It does not constitute legal advice and does not guarantee compliance with Regulation (EU) 2024/2847.

## License

MIT — see [LICENSE](LICENSE).
