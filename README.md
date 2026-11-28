# cra-check

**EU Cyber Resilience Act (Regulation (EU) 2024/2847) — Scope Classifier & Repository Readiness Auditor.**

Zero-dependency Python CLI. Answers two questions in under a minute:

1. **Is my product in CRA scope — and at what risk class?** (`scope`)
2. **Is my repository ready: SBOM, disclosure policy, CVE posture?** (`scan`)

## What makes cra-check different (competitors don't do these)

| Feature | cra-check | Template kits | SaaS scanners | Consultancies |
| :--- | :--- | :--- | :--- | :--- |
| **5-day delivery simulator** | ✅ `simulate` | ❌ | ❌ | ❌ |
| **EU importer readiness letter** | ✅ `letter` | ❌ | ❌ | ❌ |
| **EU SECURE grant checker (50% up to €30k)** | ✅ `grant` | ❌ | ❌ | ❌ |
| **Competitor price comparison** | ✅ `compare` | ❌ | ❌ | ❌ |
| **ENISA Article 14 runbook generator** | ✅ `runbook` | ❌ | ❌ | ❌ |
| **"Ready for EU Importer" README badge** | ✅ `badge` | ❌ | ❌ | ❌ |
| **CI wiring verified (not just file exists)** | ✅ | ❌ | ❌ | ❌ |
| **security.txt serving path validated** | ✅ | ❌ | ❌ | ❌ |
| **Declared support period detected** | ✅ | ❌ | ❌ | ❌ |
| **18-regime cross-regime matrix** | ✅ | ❌ | ❌ | ❌ |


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

**Repository audit** — generates a readiness score (0–100), a classification hint, CI-wiring verification, security.txt serving validation, support-period detection, and an 18-regime cross-regime matrix:

```bash
python cra_check.py scan --path . --name "Acme Gateway" --version 2.4.1
```

**Machine-readable output + CI gate** (exit 1 below threshold — drop into any pipeline):

```bash
python cra_check.py scan --path . --format json --min-score 40
```

### Pre-sales engine (unique to cra-check)

**`simulate`** — Show exactly what gets built for your repo, day by day, in a 5-day delivery:

```bash
python cra_check.py simulate --path . --name "Acme Gateway"
```

**`letter`** — Generate a Supplier Readiness Confirmation letter you can forward to EU importers:

```bash
python cra_check.py letter --product "Acme Gateway" --company "Acme Corp" --domain acme.example
```

**`grant`** — Check EU SECURE grant eligibility (50% co-financing up to €30,000):

```bash
python cra_check.py grant --eu-established --sme --in-scope
```

**`compare`** — See our €750 pack vs consultancies (€8,900–€26,000) and SaaS tools:

```bash
python cra_check.py compare
```

**`runbook`** — Generate an ENISA Article 14 incident runbook with your CSIRT route pre-filled:

```bash
python cra_check.py runbook --csirt "National CSIRT of Germany" --oncall "+49-170-1234567"
```

**`badge`** — Generate a "Ready for EU Importer" markdown badge for your README:

```bash
python cra_check.py badge --product "Acme Gateway"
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
| CI wiring — SBOM on push/release | CI actually runs syft/trivy on every release, not just a workflow file existing |
| security.txt serving path | RFC 9116 — file must be at `/.well-known/security.txt` |
| Declared support period | CRA requires a stated, proportionate security-update support period |
| Known exploitable CVEs | Art. 14 — actively exploited vulnerabilities trigger the 24h clock |
| Classification hint (Annex III/IV) | Keyword heuristic over product/repo/README — possible category, not a determination |
| Cross-regime matrix (18 regimes) | Shows readiness across EU CRA, UK PSTI, Australia, Singapore, Japan, Korea, UAE, China, US FDA, US IoT, Brazil, India, and more |

## Non-EU manufacturers

If you sell connected hardware/software into the EU/EEA, the CRA applies to you even with no EU office. Reports route through the statutory fallback: EU Authorised Representative → Importer → Distributor → Member State with the most users.

## Disclaimer

This tool performs a point-in-time engineering readiness assessment. It does not constitute legal advice and does not guarantee compliance with Regulation (EU) 2024/2847.

## License

MIT — see [LICENSE](LICENSE).
