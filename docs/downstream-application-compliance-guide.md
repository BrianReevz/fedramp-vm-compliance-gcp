# Downstream Application Image Compliance & Wiz False Positive Management Guide

**Document ID:** GUIDE-APP-FEDRAMP-ROCKY9-WIZ  
**Target Audience:** Application Teams, Core DevOps Engineers, DevSecOps Leads, FedRAMP Compliance Officers, 3PAO Assessors  
**Compliance Baseline:** FedRAMP High / NIST SP 800-53 Rev. 5 (Controls: SI-2, RA-5, CA-7, CM-6, CM-7, SC-28)  
**Target Cloud Platform:** Google Cloud Platform (GCP) Compute Engine  

---

## 1. The Challenge: Commercial Scanners & Downstream Application Images

Core DevOps teams successfully produce **FedRAMP High-compliant Rocky Linux 9 Golden Images** that have undergone DISA STIG remediation and backport verification. However, when **Application Teams** use these base images to build their workload VM images, commercial vulnerability scanners—specifically **Wiz**—frequently flag dozens of High and Critical CVEs on the resulting application images.

```
+───────────────────────────────────────────────────────────────────────────+
│                        THE SCANNER DISCONNECT                             │
│                                                                           │
│  Base Golden Image (Core DevOps)                                          │
│  • Rocky Linux 9 Hardened via OpenSCAP STIG                              │
│  • Vendor Backports Verified via RPM Changelog (RHBZ/RLSA)                │
│  • 3PAO Approved Findings Report Generated                                │
│                               ▲                                           │
│                               │  Application Team builds: FROM base image │
│                               ▼                                           │
│  Application Image (App Team: /opt/my-app)                                │
│  • Application binaries & dependencies added                              │
│  • Scanned by Wiz CLI / Wiz CSPM Disk Scanner                             │
│  • Scanner flags: "OpenSSH 8.7 < 9.6", "Golang 1.20 < 1.22", "Curl < 8.4" │
│  • Scanner DOES NOT know that patches were backported into the base image │
│  • PIPELINE BLOCKED: App team penalized for base OS false positives       │
+───────────────────────────────────────────────────────────────────────────+
```

### Why Commercial Scanners Flag Base Images
1. **Upstream Version Comparison vs Enterprise Backporting:** Commercial scanners like Wiz match version banners against the National Vulnerability Database (NVD). In Enterprise Linux (RHEL and Rocky Linux), security patches are **backported** into stable release versions without bumping upstream major/minor numbers.
2. **Loss of Context in Downstream Images:** When Wiz scans the flattened application VM disk, it evaluates the entire filesystem. Without an automated reconciliation engine, it cannot differentiate between:
   - Pre-cleared base OS packages with vendor-backported patches.
   - Pre-approved 3PAO operational exceptions under active POAM items.
   - Genuine application-layer vulnerabilities introduced by the application team.

---

## 2. The Solution: The Inherited Compliance Model

This repository implements an end-to-end **Inherited Compliance Architecture** that bridges Core DevOps and Application Teams:

```mermaid
sequenceDiagram
    autonumber
    participant CoreDevOps as Core DevOps Team
    participant BaseImage as Rocky 9 Golden Image
    participant AppTeam as Application Team Pipeline
    participant Wiz as Wiz Vulnerability Scanner
    participant Engine as reconcile-wiz-scan.py
    participant 3PAO as 3PAO Auditor / AO

    CoreDevOps->>BaseImage: 1. Build Base Image & Hardening
    CoreDevOps->>BaseImage: 2. Bake /etc/fedramp-compliance/base-manifest.json
    BaseImage->>AppTeam: 3. Derive Application Image (Packer source_image_family)
    AppTeam->>AppTeam: 4. Deploy Application Workload to /opt/application
    AppTeam->>Wiz: 5. Execute Static Vulnerability Scan (Wiz CLI / API)
    Wiz-->>AppTeam: 6. Raw Scan Output (wiz-results.json)
    AppTeam->>Engine: 7. Run reconcile-wiz-scan.py --wiz-scan wiz-results.json
    Engine->>Engine: 8. Correlate with Base Manifest, Exceptions & Host RPM Changelogs
    Engine-->>AppTeam: 9. Filtered Results & CI/CD Quality Gate (Pass/Fail)
    Engine-->>Wiz: 10. Wiz Suppression Rules (wiz-suppressions.json)
    Engine-->>3PAO: 11. Downstream 3PAO Audit Report (Markdown/JSON)
```

### Key Pillars:
1. **Embedded Base Manifest (`/etc/fedramp-compliance/base-manifest.json`):** Every base image carries a machine-readable bill of materials containing verified backports, changelog snippets, and OpenSCAP compliance scores.
2. **Dynamic Live RPM Verification:** If Wiz flags an OS CVE that was not in the original base manifest list, the reconciliation engine dynamically queries the local RPM changelog (`rpm -q --changelog`) to prove whether Rocky Linux backported the fix.
3. **Automated Wiz Suppression Generation (`wiz-suppressions.json`):** Generates Wiz-compatible ignore rules with auditor justifications and POAM IDs to silence false positives in Wiz dashboards.
4. **Segregated Downstream Audit Reporting (`fedramp-application-compliance-report.md`):** Generates 3PAO-ready reports separating base OS inheritances from net application dependencies.

---

## 3. Customer Responsibility Matrix (CRM) for Images

| Layer | Responsibility | Owner | Evaluated By |
| :--- | :--- | :--- | :--- |
| **Physical / Hypervisor** | Physical host, KVM hypervisor, platform FIPS storage encryption | Google Cloud Platform | FedRAMP High JAB P-ATO |
| **Base OS Layer** | Rocky Linux 9 STIG hardening, kernel patches, base RPM backports, OpenSCAP, SSH, Auditd | Core DevOps / Cloud SecOps | `verify-backports.sh`, `parse-oscap-results.py` |
| **Application Layer** | JVM / Node / Python runtime dependencies, app libraries, config files, app ports | Application / Workload Owner | `reconcile-wiz-scan.py`, Wiz CLI |

---

## 4. Step-by-Step Implementation Guide for Application Teams

### Step 1: Derive From the Authorized Base Image

In your HashiCorp Packer configuration, reference the official base image family:

```hcl
variable "source_image_family" {
  type    = string
  default = "rocky-9-fedramp-hardened"
}

source "googlecompute" "app_image" {
  source_image_family = var.source_image_family
  image_family        = "my-app-hardened"
  image_name          = "my-app-v1-0-0-${formatdate("YYYYMMDDhhmmss", timestamp())}"
  
  # Crucial for 3PAO Lineage:
  image_labels = {
    compliance_framework     = "fedramp-high"
    parent_base_image_family = var.source_image_family
    application_name         = "my-app"
    application_version      = "1-0-0"
  }
}
```

### Step 2: Ensure Hardening & Directory Integrity

During application build:
- Verify `/etc/fedramp-compliance/base-manifest.json` exists.
- Install application dependencies under dedicated directories (e.g. `/opt/my-app`).
- Execute the application under a dedicated, unprivileged service account (CM-7).
- Do **not** install prohibited packages (`package_exclusions.txt` such as `telnet`, `tcpdump`, `git`).

### Step 3: Run Wiz Vulnerability Scan

In your CI/CD pipeline (GitHub Actions, Cloud Build, GitLab CI), execute Wiz against the built image or temporary VM:

```bash
# Example: Wiz CLI disk or VM scan
wizcli disk-scan \
  --image-id "my-app-v1-0-0-20260916" \
  --output wiz-results.json \
  --format json
```

### Step 4: Execute Downstream Reconciliation Engine

Run `scripts/reconcile-wiz-scan.py` to reconcile Wiz findings:

```bash
python3 scripts/reconcile-wiz-scan.py \
  --wiz-scan wiz-results.json \
  --base-manifest /etc/fedramp-compliance/base-manifest.json \
  --exceptions-dir /etc/fedramp-compliance/exceptions \
  --app-name "Payment Gateway" \
  --app-version "2.4.1" \
  --image-id "my-app-v1-0-0-20260916" \
  --output-md evidence/fedramp-application-compliance-report.md \
  --output-wiz-ignore evidence/wiz-suppressions.json \
  --output-json evidence/reconciliation-summary.json \
  --fail-on-app-critical \
  --fail-on-app-high
```

### Step 5: Feed Suppressions into Wiz

You can automatically apply the generated suppressions to your Wiz project or CLI scan:

```bash
# Option A: In Wiz CLI using ignore rules
wizcli disk-scan \
  --ignore-rule-file evidence/wiz-suppressions.json \
  ...

# Option B: Wiz API Integration
# The generated wiz-suppressions.json conforms to Wiz Exception Graph mutations,
# attaching the 3PAO backport justification directly to each finding.
```

---

## 5. Understanding the Reconciliation Classifications

When `reconcile-wiz-scan.py` processes findings, each vulnerability is categorized:

| Classification | Meaning | Action Taken | Pipeline Gate Impact |
| :--- | :--- | :--- | :--- |
| `INHERITED_BACKPORT_FALSE_POSITIVE` | Package is a base OS RPM where the CVE fix was backported by Rocky Linux/Red Hat. Verified via RPM changelog. | Automatically Suppressed. Changelog snippet embedded in 3PAO report. | **PASS** (Does not block pipeline) |
| `INHERITED_APPROVED_EXCEPTION` | CVE is covered under an approved 3PAO Exception YAML with active compensating controls and POAM tracking. | Suppressed with POAM reference. Expiration date checked. | **PASS** (Does not block pipeline) |
| `INHERITED_SURFACE_ELIMINATED` | Package flagged by scanner is confirmed not installed in the image (CM-7). | Suppressed. | **PASS** (Does not block pipeline) |
| `APPLICATION_LAYER_ACTION_REQUIRED` | Vulnerability resides in an application library (e.g. Maven, npm, PyPI, Go module) or custom binary. | **Flagged for Remediation.** SLA enforced: Critical = 15 days, High = 30 days. | **FAIL** (Blocks CI/CD if Critical/High) |
| `UNVERIFIED_OS_FINDING` | OS package finding with neither backport evidence nor approved exception. | Flagged for package update (`dnf update`) or formal exception filing. | **FAIL** (Blocks CI/CD) |

---

## 6. Sample Application CI/CD Workflow (GitHub Actions)

Here is a production-ready CI/CD job demonstrating the complete workflow:

```yaml
name: Application Image Build & FedRAMP ConAuth Gate

on:
  push:
    branches: [ main ]
  schedule:
    - cron: '0 8 * * 1' # Weekly ConAuth check

jobs:
  build-and-certify:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout Application Code
        uses: actions/checkout@v4

      - name: Setup Packer & Python
        uses: hashicorp/setup-packer@main
      - uses: actions/setup-python@v5
        with:
          python-version: '3.11'

      - name: Build Application Image with Packer
        run: |
          packer init packer/application-rocky-gcp.pkr.hcl
          packer build packer/application-rocky-gcp.pkr.hcl

      - name: Run Wiz Vulnerability Scan
        run: |
          # Simulating Wiz CLI scan output (or execute wizcli directly)
          wizcli disk-scan \
            --image-id "${{ steps.packer.outputs.image_name }}" \
            --output wiz-results.json

      - name: Reconcile Wiz Scan & Generate 3PAO Evidence
        run: |
          python3 scripts/reconcile-wiz-scan.py \
            --wiz-scan wiz-results.json \
            --base-manifest /etc/fedramp-compliance/base-manifest.json \
            --exceptions-dir exceptions \
            --app-name "Payment Gateway" \
            --app-version "${{ github.sha }}" \
            --output-md evidence/fedramp-app-compliance-report.md \
            --output-wiz-ignore evidence/wiz-suppressions.json \
            --output-json evidence/reconciliation-summary.json \
            --fail-on-app-critical \
            --fail-on-app-high

      - name: Archive Compliance Artifacts for 3PAO
        uses: actions/upload-artifact@v4
        if: always()
        with:
          name: fedramp-app-compliance-package
          path: |
            evidence/fedramp-app-compliance-report.md
            evidence/wiz-suppressions.json
            evidence/reconciliation-summary.json
```

---

## 7. 3PAO & Auditor Verification Instructions

Auditors can independently reproduce and verify this evidence on any deployed application instance:

1. **Verify Base Image Lineage:**
   ```bash
   cat /etc/fedramp-compliance/base-manifest.json
   ```
2. **Inspect Specific Backport Changelog:**
   ```bash
   rpm -q --changelog golang | grep -i -C 2 "CVE-2024-24786"
   rpm -q --changelog openssh | grep -i -C 2 "CVE-2023-48795"
   ```
3. **Verify RPM Package Signatures (Integrity & Origin):**
   ```bash
   rpm -Kv /var/lib/rpm
   ```
4. **Verify Application Manifest:**
   ```bash
   cat /etc/fedramp-compliance/application/app-manifest.json
   ```

---
*Maintained by Enterprise Cloud Security & DevSecOps Compliance Engineering.*
