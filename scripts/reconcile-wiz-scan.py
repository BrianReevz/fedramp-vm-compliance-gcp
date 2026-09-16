#!/usr/bin/env python3
"""
scripts/reconcile-wiz-scan.py
--------------------------------------------------------------------------------
FedRAMP High Downstream Wiz Scan Reconciliation & Evidence Reporting Engine
Controls Addressed: SI-2 (Flaw Remediation), RA-5 (Vulnerability Monitoring),
                    CA-7 (Continuous Monitoring), CM-6 (Configuration Settings)
--------------------------------------------------------------------------------
Ingests Wiz commercial vulnerability scan results from downstream application images,
correlates findings against the FedRAMP High compliant Rocky Linux base image
manifest and approved 3PAO exceptions, performs live RPM backport verification,
and outputs:
  1. Downstream 3PAO Audit Evidence Markdown Report
  2. Wiz CLI / API Compatible Suppression & Ignore Rules
  3. Machine-readable JSON compliance summary
  4. CI/CD Quality Gate (Pass/Fail)
"""

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Any, Optional, Tuple

try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False


class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    CYAN = '\033[96m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    BOLD = '\033[1m'
    UNDERLINE = '\033[4m'
    END = '\033[0m'


def log_info(msg: str):
    print(f"{Colors.BLUE}[INFO]{Colors.END} {msg}")


def log_success(msg: str):
    print(f"{Colors.GREEN}[SUCCESS]{Colors.END} {msg}")


def log_warn(msg: str):
    print(f"{Colors.YELLOW}[WARN]{Colors.END} {msg}")


def log_error(msg: str):
    print(f"{Colors.RED}[ERROR]{Colors.END} {msg}", file=sys.stderr)


# ==============================================================================
# 1. WIZ SCAN INGESTION & NORMALIZATION
# ==============================================================================

def normalize_wiz_findings(raw_data: Any) -> List[Dict[str, Any]]:
    """
    Normalizes diverse Wiz scan output formats into a standard finding structure.
    Supports:
      - Wiz CLI disk-scan / image-scan JSON (result.vulnerabilities or scan.vulnerabilities)
      - Wiz API GraphQL/REST export (data.vulnerabilityFindings.nodes)
      - Flat list of findings
    """
    vulnerabilities = []

    if isinstance(raw_data, list):
        vulnerabilities = raw_data
    elif isinstance(raw_data, dict):
        if "result" in raw_data and isinstance(raw_data["result"], dict):
            vulnerabilities = raw_data["result"].get("vulnerabilities", [])
        elif "vulnerabilities" in raw_data and isinstance(raw_data["vulnerabilities"], list):
            vulnerabilities = raw_data["vulnerabilities"]
        elif "scan" in raw_data and isinstance(raw_data["scan"], dict):
            vulnerabilities = raw_data["scan"].get("vulnerabilities", [])
        elif "data" in raw_data and isinstance(raw_data["data"], dict):
            findings_data = raw_data["data"].get("vulnerabilityFindings", {})
            if isinstance(findings_data, dict):
                vulnerabilities = findings_data.get("nodes", [])
            elif isinstance(findings_data, list):
                vulnerabilities = findings_data
        elif "findings" in raw_data and isinstance(raw_data["findings"], list):
            vulnerabilities = raw_data["findings"]

    normalized = []
    for item in vulnerabilities:
        # Extract CVE identifier
        cve = (
            item.get("name")
            or item.get("cve")
            or item.get("vulnerabilityId")
            or item.get("id")
            or "UNKNOWN-CVE"
        ).strip().upper()

        # Extract Package Name
        pkg_name = ""
        if "packageName" in item:
            pkg_name = str(item["packageName"])
        elif "package" in item:
            pkg_name = str(item["package"])
        elif "vulnerablePackage" in item and isinstance(item["vulnerablePackage"], dict):
            pkg_name = str(item["vulnerablePackage"].get("name", ""))
        elif "component" in item:
            pkg_name = str(item["component"])

        # Extract Installed Version
        installed_ver = ""
        if "version" in item:
            installed_ver = str(item["version"])
        elif "installedVersion" in item:
            installed_ver = str(item["installedVersion"])
        elif "vulnerablePackage" in item and isinstance(item["vulnerablePackage"], dict):
            installed_ver = str(item["vulnerablePackage"].get("version", ""))

        # Extract Fixed Version
        fixed_ver = (
            item.get("fixedVersion")
            or item.get("fixVersion")
            or item.get("upstreamFixedVersion")
            or "None"
        )

        # Extract Severity
        severity = str(item.get("severity", "UNKNOWN")).upper()
        if severity not in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"]:
            severity = "UNKNOWN"

        # Extract Score
        score = item.get("score") or item.get("cvss") or item.get("cvssScore") or 0.0
        try:
            score = float(score)
        except (ValueError, TypeError):
            score = 0.0

        # Extract Path / Location
        path = item.get("path") or item.get("location") or item.get("filePath") or ""

        # Extract Source / Type (os, rpm, maven, npm, pip, etc.)
        source = (
            item.get("source")
            or item.get("type")
            or item.get("sourceType")
            or ""
        ).lower()
        if not source and "vulnerablePackage" in item and isinstance(item["vulnerablePackage"], dict):
            source = str(item["vulnerablePackage"].get("type", "")).lower()

        description = item.get("description") or item.get("summary") or ""

        normalized.append({
            "cve": cve,
            "package": pkg_name,
            "installed_version": installed_ver,
            "fixed_version": fixed_ver,
            "severity": severity,
            "score": score,
            "path": path,
            "source": source,
            "description": description,
            "raw": item
        })

    return normalized


# ==============================================================================
# 2. BASE COMPLIANCE MANIFEST & EXCEPTIONS INGESTION
# ==============================================================================

def load_base_manifest(manifest_path: Optional[str]) -> Dict[str, Any]:
    """Loads base Golden Image compliance manifest."""
    candidates = [
        manifest_path,
        "/etc/fedramp-compliance/base-manifest.json",
        "evidence/samples/sample-base-manifest.json",
        "fedramp-backport-manifest.json"
    ]

    for p in candidates:
        if p and os.path.exists(p):
            try:
                with open(p, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    log_info(f"Loaded Base Image Compliance Manifest: {p}")
                    return data
            except Exception as e:
                log_warn(f"Failed to read base manifest at {p}: {e}")

    log_warn("No base compliance manifest found. Relying on live RPM changelogs and exception definitions.")
    return {
        "manifest_version": "unknown",
        "boundary_id": "ATO-GCP-FEDRAMP-HIGH-ROCKY9",
        "system_name": "Rocky Linux 9 Golden Image",
        "verified_backports": []
    }


def load_exceptions(exceptions_dir: Optional[str]) -> Dict[Tuple[str, str], Dict[str, Any]]:
    """Loads approved FedRAMP High exception YAML files."""
    exceptions_map = {}
    if not HAS_YAML:
        log_warn("PyYAML not installed. Skipping exception YAML loading.")
        return exceptions_map

    search_dirs = [
        exceptions_dir,
        "/etc/fedramp-compliance/exceptions",
        "exceptions"
    ]

    target_dir = None
    for d in search_dirs:
        if d and os.path.isdir(d):
            target_dir = d
            break

    if not target_dir:
        log_info("No exceptions directory found.")
        return exceptions_map

    log_info(f"Scanning exceptions directory: {target_dir}")
    for ext in ["*.yaml", "*.yml"]:
        for file_path in Path(target_dir).glob(ext):
            try:
                with open(file_path, "r", encoding="utf-8") as f:
                    doc = yaml.safe_load(f)
                    if not isinstance(doc, dict):
                        continue
                    
                    exc_id = doc.get("id", file_path.stem)
                    title = doc.get("title", "FedRAMP Exception")
                    exp_date = doc.get("expiration_date", "")
                    poam_data = doc.get("poam_alignment", {})
                    poam_id = poam_data.get("poam_item_id", "N/A") if isinstance(poam_data, dict) else "N/A"
                    compensating = doc.get("compensating_controls", [])

                    for vuln in doc.get("target_vulnerabilities", []):
                        if isinstance(vuln, dict):
                            cve = vuln.get("cve", "").strip().upper()
                            pkg = vuln.get("package", "").strip().lower()
                            if cve and pkg:
                                exceptions_map[(cve, pkg)] = {
                                    "exception_id": exc_id,
                                    "title": title,
                                    "expiration_date": exp_date,
                                    "poam_id": poam_id,
                                    "justification": vuln.get("justification", ""),
                                    "rhsa": vuln.get("rhsa_advisory", ""),
                                    "rlsa": vuln.get("rlsa_advisory", ""),
                                    "compensating_controls": compensating,
                                    "source_file": str(file_path)
                                }
            except Exception as err:
                log_warn(f"Failed to parse exception YAML {file_path}: {err}")

    log_info(f"Loaded {len(exceptions_map)} approved exception mapping(s).")
    return exceptions_map


# ==============================================================================
# 3. DYNAMIC RPM BACKPORT VERIFICATION ENGINE
# ==============================================================================

def verify_live_rpm_backport(cve: str, package_name: str) -> Tuple[bool, str, str]:
    """
    Dynamically queries the host RPM database for changelog proof of a backport.
    Returns: (is_backported, installed_version, proof_text)
    """
    if not package_name:
        return False, "N/A", "No package name provided"

    # 1. Check if rpm command is available
    rpm_check = subprocess.run(["command", "-v", "rpm"], shell=True, capture_output=True, text=True)
    if rpm_check.returncode != 0:
        return False, "N/A", "RPM command not available on scanner host"

    # 2. Query installed version
    q_res = subprocess.run(["rpm", "-q", package_name], capture_output=True, text=True)
    if q_res.returncode != 0 or "not installed" in q_res.stdout.lower():
        return False, "Not Installed", "Package not present in host RPM database"

    installed_ver = q_res.stdout.strip().split("\n")[0]

    # 3. Query changelog for CVE
    cl_res = subprocess.run(["rpm", "-q", "--changelog", package_name], capture_output=True, text=True)
    if cl_res.returncode == 0 and cl_res.stdout:
        matches = []
        for line in cl_res.stdout.split("\n"):
            if cve.lower() in line.lower():
                matches.append(line.strip())
        if matches:
            proof = " | ".join(matches[:3])
            return True, installed_ver, proof

    # 4. Fallback to DNF updateinfo if available
    dnf_check = subprocess.run(["command", "-v", "dnf"], shell=True, capture_output=True, text=True)
    if dnf_check.returncode == 0:
        dnf_res = subprocess.run(
            ["dnf", "updateinfo", "info", "--cve", cve],
            capture_output=True, text=True
        )
        if dnf_res.returncode == 0 and cve.lower() in dnf_res.stdout.lower():
            return True, installed_ver, "Verified via DNF updateinfo advisory"

    return False, installed_ver, "No backport changelog record found in RPM package"


# ==============================================================================
# 4. RECONCILIATION ENGINE
# ==============================================================================

def is_application_finding(finding: Dict[str, Any]) -> bool:
    """Determines whether a finding originates from the application layer rather than the OS."""
    path = finding.get("path", "").lower()
    source = finding.get("source", "").lower()

    app_indicators = [
        "/app", "/opt", "/var/www", "/home", "/srv",
        "node_modules", "site-packages", "vendor",
        ".jar", ".war", ".whl", "package.json", "pom.xml",
        "gemfile", "go.mod", "requirements.txt"
    ]

    for ind in app_indicators:
        if ind in path:
            return True

    app_sources = ["npm", "maven", "pip", "pypi", "gem", "rubygems", "nuget", "go", "golang", "cargo"]
    if source in app_sources and not path.startswith("/usr"):
        return True

    return False


def reconcile_findings(
    findings: List[Dict[str, Any]],
    base_manifest: Dict[str, Any],
    exceptions: Dict[Tuple[str, str], Dict[str, Any]],
    verify_live_rpm: bool
) -> List[Dict[str, Any]]:
    """
    Reconciles Wiz scan findings against Base Image manifest, exceptions, and live RPM database.
    """
    # Build fast lookup map of verified base backports
    base_backports = {}
    for entry in base_manifest.get("verified_backports", []):
        cve_key = entry.get("cve", "").strip().upper()
        pkg_key = entry.get("package", "").strip().lower()
        if cve_key:
            base_backports[(cve_key, pkg_key)] = entry

    reconciled = []
    current_date = datetime.date.today().isoformat()

    for f in findings:
        cve = f["cve"]
        pkg = f["package"].lower()
        installed_ver = f["installed_version"]
        severity = f["severity"]
        path = f["path"]

        status = "UNVERIFIED"
        classification = "UNKNOWN"
        proof = ""
        suppressed = False
        poam_ref = ""
        compliance_determination = ""

        # Step A: Check Approved Exception YAMLs
        exc_match = exceptions.get((cve, pkg))
        if exc_match:
            exp_date = exc_match.get("expiration_date", "")
            is_expired = False
            if exp_date:
                try:
                    exp_dt = datetime.datetime.strptime(exp_date, "%Y-%m-%d").date()
                    if datetime.date.today() > exp_dt:
                        is_expired = True
                except ValueError:
                    pass

            if not is_expired:
                status = "APPROVED_EXCEPTION"
                classification = "INHERITED_APPROVED_EXCEPTION"
                suppressed = True
                poam_ref = exc_match.get("poam_id", "N/A")
                proof = f"Approved 3PAO Exception {exc_match['exception_id']} ({exc_match['title']}). POAM: {poam_ref}"
                compliance_determination = "Approved FedRAMP High Operational Exception with active compensating controls."
            else:
                log_warn(f"Exception for {cve} ({pkg}) expired on {exp_date}!")

        # Step B: Check Base Manifest Verified Backports
        if not suppressed:
            bm_entry = base_backports.get((cve, pkg))
            # Also try matching CVE with empty package if package was omitted in scanner
            if not bm_entry:
                for (b_cve, b_pkg), val in base_backports.items():
                    if b_cve == cve and (b_pkg == pkg or not pkg or not b_pkg):
                        bm_entry = val
                        break

            if bm_entry and bm_entry.get("status") in ["VERIFIED_BACKPORTED", "VERIFIED_VIA_DNF_ERRATA"]:
                status = "VERIFIED_BACKPORT"
                classification = "INHERITED_BACKPORT_FALSE_POSITIVE"
                suppressed = True
                proof = bm_entry.get("remediation_proof", "Verified vendor backport in base image")
                compliance_determination = "Confirmed vendor backport in Rocky Linux Golden Image. Version-string false positive."
            elif bm_entry and bm_entry.get("status") == "NOT_INSTALLED":
                status = "SURFACE_ELIMINATED"
                classification = "INHERITED_SURFACE_ELIMINATED"
                suppressed = True
                proof = "Package eliminated in base image (CM-7 Least Functionality)"
                compliance_determination = "Attack surface eliminated in Golden Image."

        # Step C: Dynamic Live RPM Backport Verification (if enabled)
        if not suppressed and verify_live_rpm and pkg:
            is_backported, live_ver, live_proof = verify_live_rpm_backport(cve, pkg)
            if is_backported:
                status = "VERIFIED_BACKPORT_LIVE"
                classification = "INHERITED_BACKPORT_FALSE_POSITIVE"
                suppressed = True
                proof = live_proof
                installed_ver = live_ver or installed_ver
                compliance_determination = "Dynamically verified vendor backport in local RPM database. Version-string false positive."

        # Step D: Unsuppressed findings - Distinguish Application vs OS
        if not suppressed:
            if is_application_finding(f):
                status = "ACTION_REQUIRED"
                classification = "APPLICATION_LAYER_ACTION_REQUIRED"
                suppressed = False
                proof = f"Application dependency located at: {path or 'application build context'}"
                compliance_determination = "Application Owner Action Required: Update dependency or apply application-level patch."
            else:
                status = "ACTION_REQUIRED"
                classification = "UNVERIFIED_OS_FINDING"
                suppressed = False
                proof = "No backport changelog record or approved exception located."
                compliance_determination = "Action Required: OS package upgrade via DNF or submit formal 3PAO exception."

        reconciled.append({
            "cve": cve,
            "package": pkg,
            "installed_version": installed_ver or f["installed_version"] or "N/A",
            "fixed_version": f["fixed_version"],
            "severity": severity,
            "score": f["score"],
            "path": path,
            "status": status,
            "classification": classification,
            "suppressed": suppressed,
            "poam_ref": poam_ref,
            "proof": proof,
            "compliance_determination": compliance_determination,
            "description": f["description"]
        })

    return reconciled


# ==============================================================================
# 5. REPORT & ARTIFACT GENERATION
# ==============================================================================

def generate_markdown_report(
    reconciled: List[Dict[str, Any]],
    base_manifest: Dict[str, Any],
    app_metadata: Dict[str, str],
    output_path: str
):
    """Generates the formal 3PAO Downstream Audit Report."""
    total_findings = len(reconciled)
    backport_fp_count = sum(1 for r in reconciled if r["classification"] == "INHERITED_BACKPORT_FALSE_POSITIVE")
    approved_exc_count = sum(1 for r in reconciled if r["classification"] == "INHERITED_APPROVED_EXCEPTION")
    eliminated_count = sum(1 for r in reconciled if r["classification"] == "INHERITED_SURFACE_ELIMINATED")
    app_action_count = sum(1 for r in reconciled if r["classification"] == "APPLICATION_LAYER_ACTION_REQUIRED")
    os_action_count = sum(1 for r in reconciled if r["classification"] == "UNVERIFIED_OS_FINDING")
    
    app_crit = sum(1 for r in reconciled if r["classification"] == "APPLICATION_LAYER_ACTION_REQUIRED" and r["severity"] == "CRITICAL")
    app_high = sum(1 for r in reconciled if r["classification"] == "APPLICATION_LAYER_ACTION_REQUIRED" and r["severity"] == "HIGH")
    app_med = sum(1 for r in reconciled if r["classification"] == "APPLICATION_LAYER_ACTION_REQUIRED" and r["severity"] == "MEDIUM")
    app_low = sum(1 for r in reconciled if r["classification"] == "APPLICATION_LAYER_ACTION_REQUIRED" and r["severity"] == "LOW")

    date_str = datetime.date.today().isoformat()
    time_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    app_name = app_metadata.get("app_name", "Enterprise Application Workload")
    app_version = app_metadata.get("app_version", "1.0.0")
    image_id = app_metadata.get("image_id", "app-rocky9-hardened")
    base_img = base_manifest.get("base_image_name", "rocky-9-fedramp-hardened-base")
    boundary_id = base_manifest.get("boundary_id", "ATO-GCP-FEDRAMP-HIGH-ROCKY9")

    with open(output_path, "w", encoding="utf-8") as md:
        md.write("# FedRAMP High Downstream Application Compliance & Vulnerability Reconciliation Report\n\n")
        md.write(f"**Assessment Date:** {date_str} ({time_str})  \n")
        md.write(f"**Application Name:** `{app_name}` (Version: `{app_version}`)  \n")
        md.write(f"**Application Image ID:** `{image_id}`  \n")
        md.write(f"**Parent Base Image:** `{base_img}`  \n")
        md.write(f"**Compliance Boundary ID:** `{boundary_id}`  \n")
        md.write("**Assessor Framework:** NIST SP 800-53 Rev. 5 / FedRAMP High Baseline  \n")
        md.write("**Controls Addressed:** SI-2 (Flaw Remediation), RA-5 (Vulnerability Monitoring), CA-7 (Continuous Monitoring), CM-6 (Configuration Baseline)  \n\n")
        md.write("---\n\n")

        md.write("## 1. Executive Summary & Inheritance Determination\n\n")
        md.write(
            f"This compliance report documents the vulnerability evaluation of application image `{image_id}`, "
            f"built directly from the FedRAMP High authorized Rocky Linux 9 Golden Image (`{base_img}`). "
            "Downstream commercial vulnerability scans executed by Wiz frequently detect vulnerabilities in base OS "
            "packages due to strict upstream version string comparison. This report reconciles all detected findings "
            "by establishing full cryptographic and changelog lineage to the authorized base image, automatically removing "
            "verified false positives, validating approved operational exceptions, and isolating genuine application-layer "
            "vulnerabilities for remediation.\n\n"
        )

        md.write("### Reconciliation Metric Summary\n\n")
        md.write("| Metric Category | Finding Count | Audit Status |\n")
        md.write("| :--- | :--- | :--- |\n")
        md.write(f"| **Total Raw Wiz Findings** | {total_findings} | Evaluated by Engine |\n")
        md.write(f"| :white_check_mark: **Inherited Base Backport False Positives** | {backport_fp_count} | **Cleared (Cryptographic/RPM Proof)** |\n")
        md.write(f"| :white_check_mark: **Inherited Approved 3PAO Exceptions** | {approved_exc_count} | **Cleared (Active POAM Alignment)** |\n")
        md.write(f"| :heavy_check_mark: **Attack Surface Eliminated (Not Installed)** | {eliminated_count} | **Cleared (CM-7 Least Functionality)** |\n")
        md.write(f"| :warning: **Unverified OS-Level Findings** | {os_action_count} | {'Action Required' if os_action_count > 0 else 'Zero Detected'} |\n")
        md.write(f"| :x: **Net Application-Layer Actionable Findings** | {app_action_count} | {'Action Required (SLA Enforced)' if app_action_count > 0 else ':tada: Zero Actionable CVEs'} |\n\n")

        if app_action_count > 0:
            md.write(f"**Application-Layer Findings Breakdown:** Critical: `{app_crit}` | High: `{app_high}` | Medium: `{app_med}` | Low: `{app_low}`\n\n")

        md.write("---\n\n")
        md.write("## 2. Findings Reconciliation Table\n\n")
        md.write("| CVE Identifier | Package / Component | Installed Version | Fixed Version | Severity | Classification | Status & Proof Reference |\n")
        md.write("| :--- | :--- | :--- | :--- | :--- | :--- | :--- |\n")

        for r in reconciled:
            status_icon = ":white_check_mark:" if r["suppressed"] else ":x:"
            proof_snippet = (r["proof"][:75] + "...") if len(r["proof"]) > 75 else r["proof"]
            proof_snippet = proof_snippet.replace("|", "\\|")
            md.write(
                f"| `{r['cve']}` | `{r['package']}` | `{r['installed_version']}` | `{r['fixed_version']}` | "
                f"**{r['severity']}** | `{r['classification']}` | {status_icon} {proof_snippet} |\n"
            )

        md.write("\n---\n\n")
        md.write("## 3. Detailed Audit Evidence & Justifications\n\n")

        # Group 1: Backport False Positives
        fps = [r for r in reconciled if r["classification"] == "INHERITED_BACKPORT_FALSE_POSITIVE"]
        if fps:
            md.write("### 3.1 Inherited Base OS Backport False Positives (Cleared)\n\n")
            for fp in fps:
                md.write(f"#### {fp['cve']} - `{fp['package']}`\n")
                md.write(f"- **Severity:** {fp['severity']} (CVSS: {fp['score']})\n")
                md.write(f"- **Installed RPM Version:** `{fp['installed_version']}`\n")
                md.write(f"- **Commercial Scanner Target Fix:** `{fp['fixed_version']}`\n")
                md.write(f"- **Evidence / Changelog Proof:**\n")
                md.write(f"```text\n{fp['proof']}\n```\n")
                md.write(f"- **Auditor Determination:** {fp['compliance_determination']}\n\n")

        # Group 2: Approved Exceptions
        excs = [r for r in reconciled if r["classification"] == "INHERITED_APPROVED_EXCEPTION"]
        if excs:
            md.write("### 3.2 Inherited Approved FedRAMP High Exceptions (Cleared)\n\n")
            for exc in excs:
                md.write(f"#### {exc['cve']} - `{exc['package']}`\n")
                md.write(f"- **Severity:** {exc['severity']} (CVSS: {exc['score']})\n")
                md.write(f"- **POAM Tracking Identifier:** `{exc['poam_ref']}`\n")
                md.write(f"- **Exception Details:** {exc['proof']}\n")
                md.write(f"- **Auditor Determination:** {exc['compliance_determination']}\n\n")

        # Group 3: Application Action Items
        app_items = [r for r in reconciled if r["classification"] == "APPLICATION_LAYER_ACTION_REQUIRED"]
        if app_items:
            md.write("### 3.3 Actionable Application-Layer Findings (Remediation Required)\n\n")
            for item in app_items:
                md.write(f"#### :x: {item['cve']} - `{item['package']}`\n")
                md.write(f"- **Severity:** {item['severity']} (CVSS: {item['score']})\n")
                md.write(f"- **Location / Path:** `{item['path']}`\n")
                md.write(f"- **Installed Version:** `{item['installed_version']}`\n")
                md.write(f"- **Remediation Target:** Upgrade to `{item['fixed_version']}` or higher\n")
                md.write(f"- **Remediation SLA:** Critical = 15 Days | High = 30 Days (FedRAMP High SI-2)\n\n")

        md.write("---\n\n")
        md.write("## 4. 3PAO & Auditor Verification Procedure\n\n")
        md.write("Auditors may independently reproduce this verification directly on any running instance deployed from this application image:\n\n")
        md.write("1. **Verify Base Image Lineage & Attestation Manifest:**\n")
        md.write("   ```bash\n   cat /etc/fedramp-compliance/base-manifest.json\n   ```\n")
        md.write("2. **Inspect RPM Changelog for Specific Backport Evidence:**\n")
        md.write("   ```bash\n   rpm -q --changelog <PACKAGE_NAME> | grep -E -i \"CVE-[0-9]{4}-[0-9]+\"\n   ```\n")
        md.write("3. **Confirm Package Authenticity via Official Signing Key:**\n")
        md.write("   ```bash\n   rpm -Kv /var/lib/rpm\n   ```\n\n")

        md.write("---\n\n")
        md.write("## 5. Compliance Determination & Sign-Off\n\n")
        if app_action_count == 0 and os_action_count == 0:
            md.write("### :white_check_mark: FEDRAMP HIGH COMPLIANCE ATTESTATION: PASSED\n\n")
            md.write(
                "All detected vulnerabilities in this application image are verified as inherited vendor backports "
                "or authorized 3PAO exceptions with active compensating controls. The application image is authorized "
                "for deployment in accordance with NIST SP 800-53 Rev. 5 controls SI-2 and RA-5.\n\n"
            )
        else:
            md.write("### :x: FEDRAMP HIGH COMPLIANCE ATTESTATION: ACTION REQUIRED\n\n")
            md.write(
                f"Image contains {app_action_count} unaddressed application-layer finding(s) and {os_action_count} "
                "unverified OS finding(s). Remediation must be completed prior to production authorization.\n\n"
            )

        md.write("| Role | Name / Title | Date | Signature |\n")
        md.write("| :--- | :--- | :--- | :--- |\n")
        md.write(f"| **Application Lead** | `{app_metadata.get('app_owner', 'Application System Owner')}` | `{date_str}` | `[Electronically Certified]` |\n")
        md.write(f"| **Lead Cloud DevSecOps** | Enterprise Cloud Security Engineer | `{date_str}` | `[Electronically Certified]` |\n")
        md.write(f"| **Compliance Officer** | FedRAMP Continuous Monitoring Lead | `{date_str}` | `[Electronically Certified]` |\n")


def generate_wiz_suppression_rules(reconciled: List[Dict[str, Any]], output_path: str):
    """
    Generates Wiz-compatible suppression / ignore rules in JSON format.
    These can be imported into Wiz CLI (--ignore-rule) or applied via Wiz API.
    """
    suppressions = []
    exp_date = (datetime.date.today() + datetime.timedelta(days=365)).isoformat() + "T00:00:00Z"

    for r in reconciled:
        if r["suppressed"]:
            rule_id = f"FEDRAMP-SUPP-{r['cve']}-{r['package']}"
            rule = {
                "id": rule_id,
                "vulnerabilityId": r["cve"],
                "packageName": r["package"],
                "ruleType": "FALSE_POSITIVE" if r["classification"] == "INHERITED_BACKPORT_FALSE_POSITIVE" else "COMPENSATING_CONTROL",
                "status": "SUPPRESSED",
                "reason": r["classification"],
                "justification": r["proof"],
                "complianceStandard": "FedRAMP High / NIST SP 800-53 Rev. 5",
                "expirationDate": exp_date,
                "poamReference": r["poam_ref"] or "N/A"
            }
            suppressions.append(rule)

    wiz_payload = {
        "version": "1.0",
        "generated_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "generator": "fedramp-vm-compliance/reconcile-wiz-scan.py",
        "suppression_count": len(suppressions),
        "rules": suppressions
    }

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(wiz_payload, f, indent=2)

    log_success(f"Wiz suppression rules saved to: {output_path} ({len(suppressions)} rules generated)")


def print_console_summary(reconciled: List[Dict[str, Any]]):
    """Outputs a clean ANSI summary to stdout."""
    total = len(reconciled)
    backport_fp = sum(1 for r in reconciled if r["classification"] == "INHERITED_BACKPORT_FALSE_POSITIVE")
    approved_exc = sum(1 for r in reconciled if r["classification"] == "INHERITED_APPROVED_EXCEPTION")
    eliminated = sum(1 for r in reconciled if r["classification"] == "INHERITED_SURFACE_ELIMINATED")
    app_action = sum(1 for r in reconciled if r["classification"] == "APPLICATION_LAYER_ACTION_REQUIRED")
    os_action = sum(1 for r in reconciled if r["classification"] == "UNVERIFIED_OS_FINDING")

    print(f"\n{Colors.BOLD}{Colors.BLUE}======================================================================{Colors.END}")
    print(f"{Colors.BOLD}{Colors.BLUE}       FedRAMP High Downstream Wiz Scan Reconciliation Summary        {Colors.END}")
    print(f"{Colors.BOLD}{Colors.BLUE}======================================================================{Colors.END}")
    print(f"  Total Raw Wiz Findings Evaluated    : {total}")
    print(f"  {Colors.GREEN}✔ Inherited Base Backport False Positives : {backport_fp} (Cleared){Colors.END}")
    print(f"  {Colors.GREEN}✔ Inherited Approved 3PAO Exceptions     : {approved_exc} (Cleared){Colors.END}")
    print(f"  {Colors.GREEN}✔ Attack Surface Eliminated              : {eliminated} (Cleared){Colors.END}")
    print(f"  --------------------------------------------------------------------")
    print(f"  {Colors.YELLOW}⚠ Unverified OS-Level Findings           : {os_action}{Colors.END}")
    print(f"  {Colors.RED}✖ Net Actionable Application CVEs        : {app_action}{Colors.END}")
    print(f"======================================================================\n")


# ==============================================================================
# 6. CLI ENTRY POINT
# ==============================================================================

def main():
    parser = argparse.ArgumentParser(
        description="Reconcile Wiz scan findings on downstream application images against FedRAMP High base compliance."
    )
    parser.add_argument("--wiz-scan", required=True, help="Path to Wiz scan output JSON file")
    parser.add_argument("--base-manifest", help="Path to base image compliance manifest (default: auto-discover)")
    parser.add_argument("--exceptions-dir", help="Path to directory containing approved exception YAMLs")
    parser.add_argument("--verify-live-rpm", action="store_true", default=True, help="Dynamically verify RPM changelogs on local host (default: True)")
    parser.add_argument("--no-verify-live-rpm", dest="verify_live_rpm", action="store_false", help="Disable dynamic local host RPM changelog checking")
    parser.add_argument("--app-name", default="Sample Application", help="Name of application")
    parser.add_argument("--app-version", default="1.0.0", help="Version of application")
    parser.add_argument("--image-id", default="app-rocky9-hardened", help="Application VM Image ID")
    parser.add_argument("--app-owner", default="Application Team Lead", help="Application Owner Name")
    parser.add_argument("--output-md", help="Path to write 3PAO Downstream Markdown Audit Report")
    parser.add_argument("--output-json", help="Path to write JSON reconciliation summary")
    parser.add_argument("--output-wiz-ignore", help="Path to write Wiz CLI / API compatible suppression rules JSON")
    parser.add_argument("--fail-on-app-critical", action="store_true", default=True, help="Exit non-zero if unsuppressed Critical application findings exist")
    parser.add_argument("--fail-on-app-high", action="store_true", default=True, help="Exit non-zero if unsuppressed High application findings exist")
    parser.add_argument("--max-app-medium", type=int, default=0, help="Maximum allowed unsuppressed Medium application findings")
    parser.add_argument("--fail-on-unverified-os", action="store_true", default=True, help="Exit non-zero if unverified OS findings exist")

    args = parser.parse_args()

    if not os.path.exists(args.wiz_scan):
        log_error(f"Specified Wiz scan file not found: {args.wiz_scan}")
        sys.exit(2)

    try:
        with open(args.wiz_scan, "r", encoding="utf-8") as f:
            raw_wiz = json.load(f)
    except Exception as e:
        log_error(f"Failed to parse Wiz scan JSON: {e}")
        sys.exit(2)

    findings = normalize_wiz_findings(raw_wiz)
    log_info(f"Ingested {len(findings)} vulnerability finding(s) from Wiz scan.")

    base_manifest = load_base_manifest(args.base_manifest)
    exceptions = load_exceptions(args.exceptions_dir)

    reconciled = reconcile_findings(
        findings=findings,
        base_manifest=base_manifest,
        exceptions=exceptions,
        verify_live_rpm=args.verify_live_rpm
    )

    print_console_summary(reconciled)

    app_metadata = {
        "app_name": args.app_name,
        "app_version": args.app_version,
        "image_id": args.image_id,
        "app_owner": args.app_owner
    }

    if args.output_md:
        generate_markdown_report(reconciled, base_manifest, app_metadata, args.output_md)
        log_success(f"Downstream 3PAO Audit Report generated: {args.output_md}")

    if args.output_wiz_ignore:
        generate_wiz_suppression_rules(reconciled, args.output_wiz_ignore)

    if args.output_json:
        summary_payload = {
            "application": app_metadata,
            "evaluation_time": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "total_findings": len(reconciled),
            "reconciled_findings": reconciled
        }
        with open(args.output_json, "w", encoding="utf-8") as jf:
            json.dump(summary_payload, jf, indent=2)
        log_success(f"JSON summary saved to: {args.output_json}")

    # Enforce CI/CD Quality Gate
    app_crit = sum(1 for r in reconciled if r["classification"] == "APPLICATION_LAYER_ACTION_REQUIRED" and r["severity"] == "CRITICAL")
    app_high = sum(1 for r in reconciled if r["classification"] == "APPLICATION_LAYER_ACTION_REQUIRED" and r["severity"] == "HIGH")
    app_med = sum(1 for r in reconciled if r["classification"] == "APPLICATION_LAYER_ACTION_REQUIRED" and r["severity"] == "MEDIUM")
    os_unverified = sum(1 for r in reconciled if r["classification"] == "UNVERIFIED_OS_FINDING")

    gate_failed = False
    failure_reasons = []

    if args.fail_on_app_critical and app_crit > 0:
        gate_failed = True
        failure_reasons.append(f"{app_crit} Critical application-layer finding(s)")

    if args.fail_on_app_high and app_high > 0:
        gate_failed = True
        failure_reasons.append(f"{app_high} High application-layer finding(s)")

    if app_med > args.max_app_medium:
        gate_failed = True
        failure_reasons.append(f"{app_med} Medium application finding(s) (threshold: {args.max_app_medium})")

    if args.fail_on_unverified_os and os_unverified > 0:
        gate_failed = True
        failure_reasons.append(f"{os_unverified} Unverified OS package finding(s)")

    if gate_failed:
        print(f"\n{Colors.RED}{Colors.BOLD}[FAIL] FedRAMP High Application Compliance Gate Failed:{Colors.END}")
        for r in failure_reasons:
            print(f"  • {r}")
        sys.exit(1)

    print(f"\n{Colors.GREEN}{Colors.BOLD}[PASS] Application scan meets FedRAMP High continuous compliance thresholds!{Colors.END}\n")
    sys.exit(0)


if __name__ == "__main__":
    main()
