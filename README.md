# FedRAMP High Playbook: OS Vulnerability & Backport Management for GCP-Optimized Rocky Linux Images

[![FedRAMP-Image-ConAuth](https://github.com/BrianReevz/fedramp-vm-compliance-gcp/actions/workflows/conauth.yaml/badge.svg)](https://github.com/BrianReevz/fedramp-vm-compliance-gcp/actions/workflows/conauth.yaml)
[![Compliance: FedRAMP High](https://img.shields.io/badge/FedRAMP%20High-NIST%20SP%20800--53%20Rev.%205-blue.svg)](https://www.fedramp.gov/)
[![Target OS: Rocky Linux 9](https://img.shields.io/badge/OS-Rocky%20Linux%209%20(x86__64)-green.svg)](https://rockylinux.org/)
[![Cloud Provider: Google Cloud](https://img.shields.io/badge/Cloud-Google%20Cloud%20Platform-4285F4.svg)](https://cloud.google.com/)

---

## 1. Executive Summary & Objective

This repository provides the production-ready automation framework, continuous authorization (ConAuth) pipelines, hardening scripts, and audit artifact generators for building and maintaining **FedRAMP High / NIST SP 800-53 Rev. 5** compliant **Rocky Linux 9** Golden Images within Google Cloud Platform (GCP).

A critical operational challenge in enterprise FedRAMP compliance is managing **vulnerability scanning false positives** caused by the Enterprise Linux **backport security model**. Commercial CVE scanners often flag RPM packages on Rocky Linux as vulnerable by strictly comparing upstream software version strings (e.g., Golang, OpenSSH, OpenSSL, Glibc), without recognizing vendor-backported security patches. 

This playbook defines:
1. Automated Golden Image creation via HashiCorp Packer and OpenSCAP DISA STIG remediation.
2. The mechanical justification and automated verification of backported CVEs to satisfy Third-Party Assessment Organizations (3PAO) and Designated Authorizing Officials (AO).
3. Machine-readable continuous monitoring evidence generation.
4. A formal Customer Responsibility Matrix (CRM) across GCP, OS image pipelines, and tenant workloads.

---

## 2. Customer Responsibility Matrix (CRM)

Under the FedRAMP Shared Responsibility Model, controls are partitioned between Google Cloud Platform (FedRAMP High JAB P-ATO), the Platform / Golden Image Pipeline, and the Customer / Application Owner.

| Control Identifier | NIST SP 800-53 Rev. 5 Control Name | Google Cloud Platform Responsibility | OS Image & Pipeline Responsibility (This Repo) | Customer / Application Owner Responsibility |
| :--- | :--- | :--- | :--- | :--- |
| **SC-28** | **Protection of Information at Rest** | Physical data center storage media encryption (AES-256 default); Cloud KMS HSM Level 3 infrastructure backed by FIPS 140 BoringCrypto (NIST CMVP #5104). | Enforces filesystem permissions (UMASK 077) and secure swap/temp configuration. Note: Guest-level volume encryption is optional defense-in-depth per [FIPS Compliance Guide](gcp-fedramp-high-fips-140-compliance-guide.md). | Configures customer-managed encryption keys (CMEK) on Compute Engine persistent disks and encrypts application-level databases/secrets. |
| **SC-8 / SC-8(1)** | **Transmission Confidentiality & Integrity** | Non-bypassable intra-cloud VM-to-VM and inter-data-center mesh encryption using FIPS 140 BoringCrypto underlay. | Hardens OpenSSH daemon with modern high-strength cipher suites (AES-GCM, AES-CTR, ECDH). | Configures Google Cloud External Application Load Balancers with FIPS-compliant SSL policies (`FIPS-2022-05`, `FIPS-2023-11`, `RESTRICTED`) and ensures client egress uses TLS 1.2/1.3. |
| **SC-13 / IA-7** | **Cryptographic Protection & Module Authentication** | Platform-level cryptographic boundary validation (Google BoringCrypto validated under FIPS 140-2 / FIPS 140-3, NIST CMVP #5104). | Inherits platform FIPS 140 validation. Guest OS FIPS mode is optional and configurable via `ENABLE_GUEST_FIPS` ([FIPS Compliance Guide](gcp-fedramp-high-fips-140-compliance-guide.md)). | Ensures customer applications and microservices use FIPS-validated cryptographic libraries where required for unmanaged external operations. |
| **SI-2** | **Flaw Remediation** | Patching of underlying host hypervisors, physical firmware, Google Cloud infrastructure, and managed control planes. | Automates weekly/monthly DNF security upgrades, OpenSCAP remediation, RPM changelog backport verification, and generates 3PAO evidence packages. | Schedules regular VM replacement / rolling instance group updates from new Golden Images within FedRAMP High SLA (30 days for High, 15 days for Critical). |
| **AC-2** | **Account Management** | IAM platform directory, single sign-on (SSO), and Cloud Identity boundary controls. | Purges default/insecure accounts, enforces PAM password policies (`libpwquality` minlen 15), configures OS Login, and disables direct root SSH login. | Manages project-level IAM bindings, conducts quarterly user access reviews, and enforces multi-factor authentication (MFA). |
| **CM-6** | **Configuration Settings** | Baseline configuration and isolation of physical hardware and SDN hypervisors. | Automates DISA STIG profile remediation (`ssg-rl9-ds.xml`), enforces auditd rules, and sets security sysctls. | Maintains application configuration baselines in accordance with least privilege. |
| **CM-7** | **Least Functionality** | Disables unnecessary physical ports, management interfaces, and hypervisor services. | Masks and disables unnecessary daemons (`avahi-daemon`, `cups`, `rpcbind`) and uninstalls prohibited utilities (`telnet`, `rsh`, `tftp`, `tcpdump`, `git`). | Ensures containerized applications and services only expose necessary network ports on VPC interfaces. |
| **AU-2 / AU-12** | **Audit Events & Generation** | Cloud Audit Logs (Admin Activity, Data Access) across GCP API control planes. | Implements `/etc/audit/rules.d/fedramp.rules` with immutable kernel audit flags (`-e 2`), tracking identity modifications, privileged executions, and DAC changes. | Configures Google Cloud Ops Agent to ship local `/var/log/audit/audit.log` and syslog streams to Cloud Logging / central SIEM. |

---

## 3. Cryptographic Boundary & FIPS 140 Compliance Summary

For complete regulatory analysis, boundary diagrams, and 3PAO audit language, refer to the dedicated playbook:  
🔗 **[Cryptographic Boundary and FIPS 140 Implementation Guide](gcp-fedramp-high-fips-140-compliance-guide.md)**

### Key Takeaways:
1. **Scope of FIPS 140 Protection:** Under NIST SP 800-53, mandatory cryptographic protections apply to **Data at Rest (`SC-28`)** and **Data in Transit (`SC-8`)**. Dynamic "Data in Use" (ephemeral RAM, CPU registers) is not mandated to be encrypted.
2. **Platform-Layer Enforcement:** Google Cloud natively enforces FIPS 140-validated encryption across all physical persistent storage media (AES-256 default) and intra-cloud network underlay transport using [Google BoringCrypto (NIST CMVP Cert #5104)](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5104).
3. **Guest OS Decoupling (FIPS Mode Optional):** Because cryptographic protections are non-bypassable and handled at the GCP platform foundation, enabling guest OS-level "FIPS Mode" (`fips=1` / `update-crypto-policies --set FIPS`) is **optional** and **not an architectural prerequisite** for FedRAMP High compliance. See the [FIPS Compliance Guide](gcp-fedramp-high-fips-140-compliance-guide.md) and [GKE FIPS Compliance Architecture](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/gke-fips-compliance) for full details.

---

## 4. Understanding Enterprise Linux Backport Security

### The Problem: Vulnerability Scanner False Positives

Commercial vulnerability scanners (e.g., Wiz, Tenable Nessus, Qualys Cloud Agent, Rapid7 InsightVM, Palo Alto Prisma Cloud) typically evaluate risk by matching the version banner returned by an application or package against the National Vulnerability Database (NVD).

* **Upstream Model (e.g., Apache, Go, Python, OpenSSH):** A vulnerability is fixed in version `1.22.4`. All versions `< 1.22.4` are marked vulnerable.
* **Enterprise Model (Rocky Linux 9 / RHEL 9):** Operating systems designed for stability do not introduce breaking API changes by upgrading to major new upstream versions. Instead, Red Hat / Rocky Linux engineers **extract the specific security patch** from the upstream release and **backport** it into the stable package baseline (e.g., `golang-1.20.12-5.el9_4.x86_64`).

```
Upstream Lifecycle:
  v1.20.0 ────> v1.21.0 ────> v1.22.0 ────> v1.22.4 (Upstream Patch Applied)
                                                ▲
                                                │ (Security Fix Extracted)
Rocky Linux / RHEL Lifecycle:                   │
  v1.20.12-1 ───────────────────────────────> v1.20.12-5.el9_4 (Backport Applied)
  [Maintains API/ABI Compatibility]              ▲
                                                │
                          Scanner Flags False Positive: "Version 1.20 < 1.22"
```

### The Solution: Machine-Extracted Changelog Evidence

Auditors require verifiable proof that the code remediation exists in the compiled binary. This repository automates extraction of binary changelogs via RPM:

```bash
# Query RPM changelog for specific CVE identifier
rpm -q --changelog golang | grep -i -C 2 "CVE-2024-24786"
```

Example Output:
```text
* Fri Jun 07 2024 Release Engineering <bugs@rockylinux.org> - 1.20.12-5
- Resolves: RHBZ#2290455 (CVE-2024-24786 golang: google.golang.org/protobuf: infinite loop in protojson.Unmarshal)
```

The script `scripts/verify-backports.sh` automatically evaluates target CVEs and builds audit-ready compliance reports.

---

## 5. Repository Architecture

```text
fedramp-vm-compliance/
├── .github/
│   └── workflows/
│       └── conauth.yaml                # CI/CD ConAuth build, test, and evidence packaging
├── configs/
│   ├── ato_boundary.json              # Machine-readable boundary & FIPS inheritance specification
│   ├── google-cloud.repo              # Signed Yum repository for GCP guest environment
│   ├── oscap-profile.xml              # OpenSCAP XCCDF tailoring profile
│   └── package_exclusions.txt         # Prohibited packages list (CM-7 / NIST 800-53)
├── docs/
│   └── downstream-application-compliance-guide.md # Complete guide for application teams & Wiz scans
├── evidence/
│   └── samples/
│       ├── sample-base-manifest.json          # Mock /etc/fedramp-compliance/base-manifest.json
│       ├── sample-downstream-app-compliance-report.md # Mock downstream 3PAO reconciliation report
│       ├── sample-fedramp-backport-evidence.md  # Mock backport verification audit report
│       ├── sample-results.xml                 # Sample OpenSCAP XCCDF 1.2 passing scan result
│       ├── sample-wiz-scan-results.json       # Sample Wiz vulnerability scan output
│       └── sample-wiz-suppressions.json       # Sample generated Wiz suppression/ignore rules
├── exceptions/
│   ├── fedramp_exception_template.md  # Formal 3PAO exception submission template
│   └── SEC-ERR-2026-001.yaml          # Approved exception declaration for backported CVEs
├── gcp-fedramp-high-fips-140-compliance-guide.md # Cryptographic boundary & FIPS 140 compliance determination guide
├── packer/
│   ├── application-rocky-gcp.pkr.hcl  # HashiCorp Packer template for downstream application images
│   └── rocky-gcp.pkr.hcl              # HashiCorp Packer configuration for GCP Compute Engine Base
├── scripts/
│   ├── harden-rocky.sh                # Hardening & STIG automated remediation script
│   ├── parse-oscap-results.py         # OpenSCAP XCCDF XML compliance & quality gate parser
│   ├── reconcile-wiz-scan.py          # Downstream Wiz scan reconciliation & false positive removal engine
│   └── verify-backports.sh            # Automated RPM backport verification engine
└── README.md                          # Master FedRAMP High Playbook & CRM Reference
```

---

## 6. Hardening & Compliance Implementation

### 6.1 Automated Hardening Script (`scripts/harden-rocky.sh`)

Executed during the Packer image build phase, this script performs:
1. **Package Updates:** Applies all available security errata via DNF.
2. **OpenSCAP STIG Remediation:** Installs `openscap-scanner` and `scap-security-guide`, executing automated remediation against the DISA STIG profile (`ssg-rl9-ds.xml`).
3. **Cryptographic Policies (Optional):** Supports optional guest OS FIPS alignment via `ENABLE_GUEST_FIPS=true` (`update-crypto-policies --set FIPS`). Baseline storage and network transit FIPS 140 protections are inherited by default from the GCP platform layer (see [`gcp-fedramp-high-fips-140-compliance-guide.md`](gcp-fedramp-high-fips-140-compliance-guide.md)).
4. **Service Minimization (CM-7):** Masks and disables `avahi-daemon`, `cups`, `rpcbind`, `snmpd`, and legacy daemons.
5. **Prohibited Package Purge (CM-7):** Removes `subscription-manager`, `postfix`, `tcpdump`, `wireless-tools`, `subversion`, `git`, `telnet`, and `rsh`.
6. **Auditd Immutability (AU-2, AU-12):** Writes FedRAMP rules to `/etc/audit/rules.d/fedramp.rules` and locks configuration with `-e 2`.
7. **Restrictive UMASK (AC-3, MP-2):** Sets default system UMASK to `077` in `/etc/bashrc`, `/etc/csh.cshrc`, `/etc/profile`, and `/etc/login.defs`.
8. **SSH Hardening (AC-3, IA-2):** Disables direct root login, enforces key-based authentication, configures 300s session timeouts, and displays federal warning banners.
9. **Inheritance Directory Staging:** Establishes `/etc/fedramp-compliance/` with boundary definitions and exception metadata for downstream workloads.

### 6.2 Backport Verification Engine (`scripts/verify-backports.sh`)

Evaluates active CVEs against the installed RPM package database:
* Iterates through target CVEs (e.g., `CVE-2024-24786:golang`, `CVE-2023-45288:golang`, `CVE-2024-24790:golang`, `CVE-2023-48795:openssh`, `CVE-2023-38545:curl`, `CVE-2024-2961:glibc`).
* Queries RPM changelog logs and DNF updateinfo errata.
* Generates a 3PAO Markdown report (`fedramp-backport-evidence-<DATE>.md`) AND a machine-readable JSON manifest (`/etc/fedramp-compliance/base-manifest.json`).

### 6.3 OpenSCAP XML Compliance Parser (`scripts/parse-oscap-results.py`)

Parses SCAP/XCCDF XML result documents (`results.xml`):
* Calculates overall compliance score.
* Filters findings by severity (`critical`, `high`, `medium`, `low`).
* Acts as a CI/CD quality gate, failing the pipeline (Exit Code 1) if unapproved Critical or High findings occur.

### 6.4 Downstream Wiz Scan Reconciliation Engine (`scripts/reconcile-wiz-scan.py`)

Solves the **downstream application false positive challenge**:
* Ingests Wiz vulnerability scan JSON output from application images.
* Correlates findings against the base image manifest (`/etc/fedramp-compliance/base-manifest.json`), approved exception YAMLs (`exceptions/*.yaml`), and live host RPM changelogs.
* Segregates findings into:
  1. `INHERITED_BACKPORT_FALSE_POSITIVE`: Cleared with RPM changelog evidence.
  2. `INHERITED_APPROVED_EXCEPTION`: Cleared with POAM reference.
  3. `INHERITED_SURFACE_ELIMINATED`: Cleared per CM-7.
  4. `APPLICATION_LAYER_ACTION_REQUIRED`: Actionable findings in app dependencies (`/opt/app`, Maven, npm, etc.).
  5. `UNVERIFIED_OS_FINDING`: Actionable OS findings requiring `dnf update` or exception.
* Generates:
  1. **Downstream 3PAO Audit Report** (`fedramp-application-compliance-report.md`).
  2. **Wiz Suppression / Ignore Rules** (`wiz-suppressions.json`) for Wiz CLI/API.
  3. **CI/CD Quality Gate**: Fails only if genuine unresolved application-layer or unverified vulnerabilities exist.

For complete application team instructions, see:  
🔗 **[Downstream Application Image Compliance & Wiz Guide](docs/downstream-application-compliance-guide.md)**

---

## 7. Continuous Authorization (ConAuth) CI/CD Pipeline

The `.github/workflows/conauth.yaml` workflow automates the weekly evaluation lifecycle required by FedRAMP Continuous Monitoring (ConAuth):

```mermaid
graph TD
    A[Trigger: Push to Main / Weekly Schedule / Dispatch] --> B[Lint & Validate Configs/Scripts]
    B --> C[Authenticate to GCP via Workload Identity Federation]
    C --> D[Packer Build: Deploy Temporary Rocky 9 VM on Compute Engine]
    D --> E[Execute scripts/harden-rocky.sh & OpenSCAP STIG Remediation]
    E --> F[Create Hardened Compute Engine Custom Image]
    F --> G[Run scripts/verify-backports.sh & parse-oscap-results.py]
    G --> H[Generate FedRAMP Evidence Bundle .tar.gz]
    H --> I[Upload Compliance Artifacts to Storage / Security SIEM]
```

### Running Locally / In Staging

#### 1. Validate Packer Template
```bash
packer init packer/rocky-gcp.pkr.hcl
packer validate packer/rocky-gcp.pkr.hcl
```

#### 2. Execute Local Backport Verification
```bash
./scripts/verify-backports.sh
```

#### 3. Parse OpenSCAP Scan Results
```bash
python3 scripts/parse-oscap-results.py evidence/samples/sample-results.xml \
    --output-json evidence/oscap-summary.json \
    --output-md evidence/oscap-report.md
```

---

## 8. Operational Exceptions & 3PAO Submission

When an automated finding cannot be immediately resolved via upstream package release or backport changelog, an official FedRAMP Operational Exception must be submitted:

1. **Copy Template:** Duplicate `exceptions/fedramp_exception_template.md` to `exceptions/SEC-ERR-YYYY-NNN.md`.
2. **Document Findings:** Fill in CVE IDs, CVSS scores, affected packages, and raw RPM changelog / vendor errata.
3. **Map Compensating Controls:** Detail defense-in-depth measures within the Google Cloud boundary (e.g., VPC Service Controls, Cloud Armor, Auditd).
4. **Create YAML Metadata:** Author corresponding `exceptions/SEC-ERR-YYYY-NNN.yaml` for automated parsing.
5. **Secure Approvals:** Route through DevSecOps Lead, FedRAMP Compliance Officer, AO / CISO, and 3PAO Lead Assessor.

---

## 9. Regulatory & Reference Documents

* **GCP FedRAMP High FIPS 140 Guide:** [Cryptographic Boundary and FIPS 140 Implementation Guide](gcp-fedramp-high-fips-140-compliance-guide.md)
* **Downstream Application Compliance & Wiz Guide:** [Downstream Application Image Compliance & Wiz Guide](docs/downstream-application-compliance-guide.md)
* **NIST CMVP Certificate #5104:** [Google BoringCrypto Cryptographic Core](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5104)
* **NIST SP 800-53 Rev. 5:** [Security and Privacy Controls for Information Systems and Organizations](https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final)
* **FedRAMP High Baseline:** [FedRAMP Rev. 5 Baseline Documents](https://www.fedramp.gov/)
* **DISA STIG Benchmark:** [DISA Red Hat Enterprise Linux 9 STIG](https://public.cyber.mil/stigs/)
* **Google Cloud GKE & Infrastructure FIPS:** [Google Cloud FIPS Concepts & Validation](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/gke-fips-compliance)
* **Rocky Linux Security Advisories:** [Rocky Linux Errata (RLSA)](https://errata.rockylinux.org/)
* **Red Hat Security Advisories:** [Red Hat Product Errata (RHSA)](https://access.redhat.com/security/updates/)

---
*Maintained by Enterprise Cloud Security & DevSecOps Compliance Engineering.*
