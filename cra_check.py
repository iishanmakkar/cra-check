#!/usr/bin/env python3
"""
cra-check: EU Cyber Resilience Act (Regulation (EU) 2024/2847)
Scope Classifier & Repository Readiness Auditor.

Zero third-party Python dependencies required.
Integrates automatically with `syft` and `trivy` / `grype` if installed on PATH.
"""

import argparse
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

VERSION = "1.1.0"
OJ_CITATION = "Regulation (EU) 2024/2847, OJ L, 2024/2847, 20.11.2024 (ELI: http://data.europa.eu/eli/reg/2024/2847/oj)"
DISCLAIMER = "Engineering readiness assessment only; not legal advice under " + OJ_CITATION

LOCKFILES = [
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "requirements.txt",
    "poetry.lock", "Pipfile.lock", "Cargo.lock", "go.mod",
    "pom.xml", "build.gradle", "build.gradle.kts", "composer.json", "Gemfile.lock",
]

EXISTING_SBOM_PATTERNS = [
    "sbom.json", "sbom.cdx.json", "sbom.spdx.json", "bom.json",
    "cyclonedx.json", "spdx.json",
]

CLASS_I_KEYWORDS = [
    "iam", "identity", "password-manager", "vpn", "firewall", "siem",
    "browser", "router", "modem", "bootloader", "boot-manager",
    "network-management", "microcontroller", "os", "operating-system",
]

CLASS_II_KEYWORDS = ["hypervisor", "container-runtime", "industrial-firewall", "ids", "ips", "tamper-resistant"]

CRITICAL_KEYWORDS = ["hsm", "hardware-security-module", "smartcard", "smart-meter-gateway"]


def ask_bool(prompt: str) -> bool:
    while True:
        ans = input(f"{prompt} [y/n]: ").strip().lower()
        if ans in ("y", "yes"):
            return True
        if ans in ("n", "no"):
            return False
        print("  Please enter 'y' or 'n'.")


def run_scope_wizard(output_path: str) -> Dict[str, Any]:
    print("\n=== EU Cyber Resilience Act (CRA) Scope & Classification Wizard ===")
    print("Regulation (EU) 2024/2847 | Article 14 Reporting Live Since 11 Sept 2026\n")

    product_name = input("Product / Firmware / Software Name: ").strip() or "Unnamed Product"
    sold_in_eu = ask_bool("1. Is this product made available (paid or free) to users/businesses in the EU/EEA?")
    if not sold_in_eu:
        result = {
            "product": product_name,
            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "in_scope": False,
            "reason": "Product is not placed on the EU/EEA market.",
            "classification": "OUT_OF_SCOPE",
        }
        Path(output_path).write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(f"\n[RESULT] {product_name}: OUT OF SCOPE (not placed on EU market). Saved to {output_path}\n")
        return result

    sector_exempt = ask_bool(
        "2. Is it exclusively regulated as a Medical Device, Motor Vehicle, Civil Aviation, Marine, or National Defense product?"
    )
    if sector_exempt:
        result = {
            "product": product_name,
            "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "in_scope": False,
            "reason": "Excluded under Article 2 sector-specific EU legislation.",
            "classification": "OUT_OF_SCOPE_SECTOR_EXEMPT",
        }
        Path(output_path).write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(f"\n[RESULT] {product_name}: OUT OF SCOPE (sector exemption). Saved to {output_path}\n")
        return result

    pure_saas = ask_bool(
        "3. Is it a pure cloud SaaS with NO local binary, desktop/mobile app, browser extension, SDK, or hardware device?"
    )
    if pure_saas:
        essential_remote = ask_bool(
            "   3b. Does it act as a remote data processing backend without which a connected device cannot perform a core function?"
        )
        if not essential_remote:
            result = {
                "product": product_name,
                "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "in_scope": False,
                "reason": "Pure SaaS without client-side digital elements or essential remote processing dependency.",
                "classification": "OUT_OF_SCOPE_PURE_SAAS",
            }
            Path(output_path).write_text(json.dumps(result, indent=2), encoding="utf-8")
            print(f"\n[RESULT] {product_name}: OUT OF SCOPE (pure SaaS). Saved to {output_path}\n")
            return result

    is_foss = ask_bool("4. Is this Free and Open-Source Software (FOSS)?")
    if is_foss:
        monetized = ask_bool(
            "   4b. Is it monetized via paid support, SLA hosting, dual licensing, or commercial add-ons?"
        )
        if not monetized:
            result = {
                "product": product_name,
                "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "in_scope": False,
                "reason": "Non-commercial open-source software outside commercial activity (Recital 18).",
                "classification": "OUT_OF_SCOPE_NON_COMMERCIAL_FOSS",
            }
            Path(output_path).write_text(json.dumps(result, indent=2), encoding="utf-8")
            print(f"\n[RESULT] {product_name}: OUT OF SCOPE (non-commercial FOSS). Saved to {output_path}\n")
            return result

    print("\n--- Risk Category Classification (Annex III & Annex IV) ---")
    is_critical = ask_bool("5. Is it an HSM, smartcard, or smart meter gateway (Annex IV)?")
    is_class_ii = False if is_critical else ask_bool(
        "6. Is it a hypervisor, container runtime, industrial firewall, IDS/IPS, or tamper-resistant microprocessor (Annex III Class II)?"
    )
    is_class_i = False if (is_critical or is_class_ii) else ask_bool(
        "7. Is it IAM/auth software, VPN, browser, password manager, router/modem, SIEM, bootloader, OS, or security microcontroller (Annex III Class I)?"
    )

    if is_critical:
        category = "CRITICAL_ANNEX_IV"
        conformity = "Mandatory European Cybersecurity Certification / Notified Body"
    elif is_class_ii:
        category = "IMPORTANT_CLASS_II_ANNEX_III"
        conformity = "Mandatory Third-Party Notified Body Assessment (Module B+C or H)"
    elif is_class_i:
        category = "IMPORTANT_CLASS_I_ANNEX_III"
        conformity = (
            "Internal control (module A) only if harmonised standards, common specifications, or a "
            "European cybersecurity certification scheme at assurance level at least 'substantial' "
            "(Art. 27) are applied in full; otherwise notified-body module B+C or module H (Art. 32(2))"
        )
    else:
        category = "DEFAULT_CATEGORY"
        conformity = "Internal Control / Self-Declaration of Conformity (Module A)"

    print("\n--- Non-EU Manufacturer CSIRT Routing (Article 14) ---")
    eu_established = ask_bool("8. Does your company have a legal establishment inside the EU?")
    if eu_established:
        csirt_route = "National CSIRT of your EU Member State of main establishment"
    else:
        has_ar = ask_bool("   8b. Have you appointed an EU Authorised Representative (written mandate)?")
        if has_ar:
            csirt_route = "National CSIRT where your Authorised Representative is established"
        else:
            has_importer = ask_bool("   8c. Do you sell via an EU-based Importer or Distributor?")
            if has_importer:
                csirt_route = "National CSIRT of your primary EU Importer (or Distributor if no Importer)"
            else:
                csirt_route = "National CSIRT of the EU Member State with the largest number of your users"

    result = {
        "product": product_name,
        "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "in_scope": True,
        "legal_basis": OJ_CITATION,
        "classification": category,
        "conformity_pathway": conformity,
        "reporting_deadlines": {
            "active_since": "2026-09-11",
            "early_warning": "Within 24 hours of awareness via ENISA Single Reporting Platform",
            "notification": "Within 72 hours of awareness",
            "final_report": "Within 14 days of patch/mitigation (vulnerability) or 1 month (severe incident)",
        },
        "competent_csirt_routing": csirt_route,
        "full_conformity_deadline": "2027-12-11",
    }

    Path(output_path).write_text(json.dumps(result, indent=2), encoding="utf-8")
    print("\n==================== CRA SCOPE SUMMARY ====================")
    print(f"Product          : {product_name}")
    print("Status           : IN SCOPE (Regulation (EU) 2024/2847)")
    print(f"Legal basis      : {OJ_CITATION}")
    print(f"Category         : {category}")
    print(f"Conformity Path  : {conformity}")
    print(f"CSIRT Route      : {csirt_route}")
    print(f"Saved JSON       : {output_path}")
    print("===========================================================\n")
    return result


def detect_files(repo_path: Path, candidates: List[str]) -> List[str]:
    return [name for name in candidates if (repo_path / name).exists()]


def classify_hint(repo_path: Path, product_name: str) -> Dict[str, Any]:
    """Best-effort Annex III/IV classification hint from product/repo/README text.

    Heuristic only — a possible category, never a determination. Word-boundary
    matching so 'os' doesn't match 'those'.
    """
    text = f"{product_name} {repo_path.name}".lower()
    for readme in ["README.md", "readme.md", "README.rst"]:
        rp = repo_path / readme
        if rp.exists():
            try:
                text += " " + rp.read_text(encoding="utf-8", errors="ignore")[:4000].lower()
            except OSError:
                pass

    def hits(kws: List[str]) -> List[str]:
        return [k for k in kws if re.search(rf"\b{re.escape(k)}\b", text)]

    crit, c2, c1 = hits(CRITICAL_KEYWORDS), hits(CLASS_II_KEYWORDS), hits(CLASS_I_KEYWORDS)
    if crit:
        return {"hint": "CRITICAL_ANNEX_IV (possible)", "matched": crit}
    if c2:
        return {"hint": "IMPORTANT_CLASS_II_ANNEX_III (possible)", "matched": c2}
    if c1:
        return {"hint": "IMPORTANT_CLASS_I_ANNEX_III (possible)", "matched": c1}
    return {"hint": "DEFAULT_CATEGORY (likely)", "matched": []}


def run_external_sbom_and_scan(repo_path: Path, out_dir: Path) -> Dict[str, Any]:
    sbom_file = out_dir / "cra-sbom.cdx.json"
    tool_status: Dict[str, Any] = {
        "syft_installed": shutil.which("syft") is not None,
        "trivy_installed": shutil.which("trivy") is not None,
        "grype_installed": shutil.which("grype") is not None,
        "generated_sbom": None,
        "component_count": 0,
        "sbom_generated_this_run": False,
        "vuln_summary": None,
        "vuln_scan_note": None,
    }

    if tool_status["syft_installed"]:
        try:
            subprocess.run(
                ["syft", f"dir:{repo_path}", "-o", f"cyclonedx-json={sbom_file}"],
                check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            # Only trust the file if it parses; report the component count from it.
            sbom_data = json.loads(sbom_file.read_text(encoding="utf-8"))
            components = sbom_data.get("components", []) if isinstance(sbom_data, dict) else []
            tool_status["component_count"] = len(components) if isinstance(components, list) else 0
            tool_status["generated_sbom"] = str(sbom_file)
            tool_status["sbom_generated_this_run"] = True
        except subprocess.CalledProcessError as exc:
            tool_status["component_count"] = 0
            tool_status["syft_error"] = (exc.stderr or exc.stdout or str(exc)).strip()
        except Exception as exc:
            tool_status["component_count"] = 0
            tool_status["syft_error"] = str(exc)

    # A stale SBOM left in a reused --out-dir is never scanned or reported as current.
    sbom_target = str(sbom_file) if tool_status["sbom_generated_this_run"] else None

    if tool_status["trivy_installed"]:
        try:
            target = sbom_target or str(repo_path)
            cmd = ["trivy", "sbom" if sbom_target else "fs", "--format", "json", "--quiet", target]
            proc = subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            trivy_data = json.loads(proc.stdout)
            results = trivy_data.get("Results", []) if isinstance(trivy_data, dict) else []
            results = results if isinstance(results, list) else []
            counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
            for res in results:
                if not isinstance(res, dict):
                    continue
                for vuln in res.get("Vulnerabilities", []) or []:
                    sev = vuln.get("Severity", "UNKNOWN").upper()
                    if sev in counts:
                        counts[sev] += 1
            if results:
                tool_status["vuln_summary"] = {"scanner": "trivy", "counts": counts}
            else:
                tool_status["vuln_scan_note"] = "trivy returned no scan results (empty output) — cannot claim 0 CVEs"
        except Exception as exc:
            tool_status["trivy_error"] = str(exc)

    # Fall back to grype whenever trivy produced no usable scan (not just when trivy is absent).
    if not tool_status.get("vuln_summary") and tool_status["grype_installed"]:
        try:
            target = f"sbom:{sbom_file}" if sbom_target else f"dir:{repo_path}"
            proc = subprocess.run(
                ["grype", target, "-o", "json"],
                check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            grype_data = json.loads(proc.stdout)
            matches = grype_data.get("matches", []) if isinstance(grype_data, dict) else []
            matches = matches if isinstance(matches, list) else []
            counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
            for match in matches:
                sev = match.get("vulnerability", {}).get("severity", "UNKNOWN").upper()
                if sev in counts:
                    counts[sev] += 1
            if matches:
                tool_status["vuln_summary"] = {"scanner": "grype", "counts": counts}
                tool_status["vuln_scan_note"] = None
            else:
                tool_status["vuln_scan_note"] = "grype returned no scan results (empty output) — cannot claim 0 CVEs"
        except Exception as exc:
            tool_status["grype_error"] = str(exc)

    if not tool_status.get("vuln_summary") and not tool_status.get("vuln_scan_note"):
        if tool_status.get("trivy_error"):
            tool_status["vuln_scan_note"] = f"trivy scan failed: {tool_status['trivy_error']} — CVE posture not verified"
        elif tool_status.get("grype_error"):
            tool_status["vuln_scan_note"] = f"grype scan failed: {tool_status['grype_error']} — CVE posture not verified"
        elif not tool_status["trivy_installed"] and not tool_status["grype_installed"]:
            tool_status["vuln_scan_note"] = "Install `trivy` or `grype` for automated CVE triage"
        else:
            tool_status["vuln_scan_note"] = "vulnerability scanner produced no usable result — CVE posture not verified"

    return tool_status


def run_repo_audit(repo_dir: str, product_name: str, version: str, out_dir_str: str,
                   fmt: str = "md", min_score: int = None) -> int:
    repo_path = Path(repo_dir).resolve()
    out_dir = Path(out_dir_str).resolve()
    try:
        out_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        print(f"Error: cannot create output directory '{out_dir}': {exc}", file=sys.stderr)
        sys.exit(2)

    if not repo_path.exists():
        print(f"Error: Path '{repo_path}' does not exist.", file=sys.stderr)
        sys.exit(1)

    has_security_md = any((repo_path / p).exists() for p in ["SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"])
    has_security_txt = any(
        (repo_path / p).exists() for p in ["security.txt", ".well-known/security.txt", "public/.well-known/security.txt"]
    )
    workflows = repo_path / ".github" / "workflows"
    has_gh_workflow = workflows.is_dir() and any(
        p.is_file() and p.suffix.lower() in (".yml", ".yaml") for p in workflows.iterdir()
    )
    gitlab_ci = repo_path / ".gitlab-ci.yml"
    has_gitlab_ci = gitlab_ci.is_file() and gitlab_ci.stat().st_size > 0
    has_ci_workflow = has_gh_workflow or has_gitlab_ci
    found_lockfiles = detect_files(repo_path, LOCKFILES)
    found_sboms = detect_files(repo_path, EXISTING_SBOM_PATTERNS)

    ext = run_external_sbom_and_scan(repo_path, out_dir)
    hint = classify_hint(repo_path, product_name)

    score = 0
    findings: List[Dict[str, str]] = []

    if has_security_md or has_security_txt:
        score += 25
        findings.append({"check": "Coordinated Vulnerability Disclosure Contact", "status": "PASS", "detail": "SECURITY.md / security.txt found"})
    else:
        findings.append({"check": "Coordinated Vulnerability Disclosure Contact", "status": "FAIL", "detail": "Missing SECURITY.md and .well-known/security.txt (CRA Annex I Part II)"})

    if found_lockfiles:
        score += 20
        findings.append({"check": "Deterministic Dependency Lockfiles", "status": "PASS", "detail": f"Found: {', '.join(found_lockfiles)}"})
    else:
        findings.append({"check": "Deterministic Dependency Lockfiles", "status": "WARN", "detail": "No standard lockfile detected at repo root"})

    generated_ok = ext["sbom_generated_this_run"] and ext["component_count"] > 0
    if found_sboms or generated_ok:
        score += 30
        if generated_ok:
            detail = f"Generated {ext['generated_sbom']} ({ext['component_count']} components)"
        else:
            detail = f"Existing SBOM: {', '.join(found_sboms)}"
        findings.append({"check": "Machine-Readable SBOM (CycloneDX/SPDX)", "status": "PASS", "detail": detail})
    else:
        detail = "No SBOM found; syft did not produce an SBOM"
        if ext.get("generated_sbom") and ext["component_count"] == 0:
            detail = "SBOM generated but contains 0 components — not accepted as evidence"
        elif not ext.get("syft_installed"):
            detail += " (syft not installed on PATH)"
        elif ext.get("syft_error"):
            detail += f" — syft error: {ext['syft_error']}"
        findings.append({"check": "Machine-Readable SBOM (CycloneDX/SPDX)", "status": "FAIL", "detail": detail})

    if has_ci_workflow:
        score += 15
        findings.append({"check": "Automated CI/CD Pipeline", "status": "PASS", "detail": "CI configuration detected for automated release SBOMs"})
    else:
        findings.append({"check": "Automated CI/CD Pipeline", "status": "WARN", "detail": "No GitHub Actions / GitLab CI detected"})

    vuln_summary = ext.get("vuln_summary")
    if vuln_summary:
        crit = vuln_summary["counts"]["CRITICAL"]
        high = vuln_summary["counts"]["HIGH"]
        if crit == 0 and high == 0:
            score += 10
            findings.append({"check": "Known Exploitable Vulnerabilities Check", "status": "PASS", "detail": f"0 Critical, 0 High CVEs ({vuln_summary['scanner']})"})
        else:
            findings.append({"check": "Known Exploitable Vulnerabilities Check", "status": "FAIL", "detail": f"{crit} Critical, {high} High CVEs detected ({vuln_summary['scanner']})"})
    else:
        # An empty/failed scan must not be reported as "0 CVEs PASS".
        reason = ext.get("vuln_scan_note") or "Vulnerability scan did not produce a usable result — CVE posture not verified"
        findings.append({"check": "Known Exploitable Vulnerabilities Check", "status": "SKIP", "detail": reason})

    report_md = out_dir / "cra-readiness-report.md"
    now_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    if fmt == "json":
        payload = {
            "tool": "cra-check", "tool_version": VERSION,
            "product": product_name, "version": version,
            "timestamp_utc": now_str, "readiness_score": score,
            "classification_hint": hint,
            "legal_basis": OJ_CITATION,
            "external_tools": ext,
            "findings": findings,
            "disclaimer": DISCLAIMER,
        }
        (out_dir / "cra-readiness-report.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
        print(json.dumps(payload, indent=2))
        if min_score is not None and score < min_score:
            print(f"[cra-check] Score {score} < required {min_score} — failing (CI gate).", file=sys.stderr)
            sys.exit(1)
        return score

    lines = [
        f"# EU CRA Technical Readiness Audit — {product_name} (`v{version}`)",
        f"**Generated:** {now_str} | **Readiness Score:** `{score}/100`",
        f"**Classification hint:** `{hint['hint']}`"
        + (f" — matched signals: {', '.join(hint['matched'])}" if hint["matched"] else ""),
        f"**Legal basis:** {OJ_CITATION}",
        "",
        f"> *Disclaimer: {DISCLAIMER}*",
        "",
        "## Audit Summary",
        "| Check | Status | Details |",
        "| :--- | :--- | :--- |",
    ]
    for f in findings:
        lines.append(f"| {f['check']} | **{f['status']}** | {f['detail']} |")

    lines.extend([
        "",
        "## Immediate Action Items Before EU Shipment",
        "1. **Article 14 Reporting (Binding Now):** Ensure an on-call runbook exists to file an ENISA early warning within **24 hours** of any actively exploited vulnerability.",
        "2. **SBOM Automation:** Attach CycloneDX SBOM generation to every release tag in CI/CD.",
        "3. **Disclosure Policy:** Host `SECURITY.md` and `/.well-known/security.txt` with a monitored security inbox.",
    ])

    report_md.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\n=== CRA Repository Audit Complete: {product_name} (Score: {score}/100) ===")
    for f in findings:
        print(f"  [{f['status']}] {f['check']}: {f['detail']}")
    print(f"\nMarkdown report written to: {report_md}\n")

    if min_score is not None and score < min_score:
        print(f"[cra-check] Score {score} < required {min_score} — failing (CI gate).", file=sys.stderr)
        sys.exit(1)
    return score


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="cra-check",
        description="EU Cyber Resilience Act (CRA) Scope Classifier & SBOM Readiness Auditor",
    )
    parser.add_argument("--version", action="version", version=f"cra-check {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    scope_p = sub.add_parser("scope", help="Interactive CRA scope, Annex III/IV classification, and CSIRT routing wizard")
    scope_p.add_argument("-o", "--output", default="cra-scope-report.json", help="Output JSON path")

    scan_p = sub.add_parser("scan", help="Audit repository for CRA SBOM, disclosure policy, and CVE readiness")
    scan_p.add_argument("--path", default=".", help="Repository directory to scan")
    scan_p.add_argument("--name", default="Product", help="Product name")
    scan_p.add_argument("--version", default="1.0.0", help="Product release version")
    scan_p.add_argument("--out-dir", default="./cra-audit-output", help="Directory for SBOM and Markdown report")
    scan_p.add_argument("--format", choices=["md", "json"], default="md", help="Report format (json is machine-readable for CI)")
    scan_p.add_argument("--min-score", type=int, default=None, metavar="N", help="Exit 1 if readiness score < N (use as a CI gate)")

    args = parser.parse_args()
    if args.command == "scope":
        run_scope_wizard(args.output)
    elif args.command == "scan":
        run_repo_audit(args.path, args.name, args.version, args.out_dir, args.format, args.min_score)


if __name__ == "__main__":
    main()
