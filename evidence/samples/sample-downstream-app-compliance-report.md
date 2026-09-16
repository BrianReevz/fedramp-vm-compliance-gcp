# FedRAMP High Downstream Application Compliance & Vulnerability Reconciliation Report

**Assessment Date:** 2026-09-16 (2026-09-16T15:17:42Z)  
**Application Name:** `Payment Gateway Portal` (Version: `2.4.1`)  
**Application Image ID:** `app-payment-gateway-v2.4.1`  
**Parent Base Image:** `rocky-9-fedramp-high-20260814000000`  
**Compliance Boundary ID:** `ATO-GCP-FEDRAMP-HIGH-ROCKY9`  
**Assessor Framework:** NIST SP 800-53 Rev. 5 / FedRAMP High Baseline  
**Controls Addressed:** SI-2 (Flaw Remediation), RA-5 (Vulnerability Monitoring), CA-7 (Continuous Monitoring), CM-6 (Configuration Baseline)  

---

## 1. Executive Summary & Inheritance Determination

This compliance report documents the vulnerability evaluation of application image `app-payment-gateway-v2.4.1`, built directly from the FedRAMP High authorized Rocky Linux 9 Golden Image (`rocky-9-fedramp-high-20260814000000`). Downstream commercial vulnerability scans executed by Wiz frequently detect vulnerabilities in base OS packages due to strict upstream version string comparison. This report reconciles all detected findings by establishing full cryptographic and changelog lineage to the authorized base image, automatically removing verified false positives, validating approved operational exceptions, and isolating genuine application-layer vulnerabilities for remediation.

### Reconciliation Metric Summary

| Metric Category | Finding Count | Audit Status |
| :--- | :--- | :--- |
| **Total Raw Wiz Findings** | 7 | Evaluated by Engine |
| :white_check_mark: **Inherited Base Backport False Positives** | 3 | **Cleared (Cryptographic/RPM Proof)** |
| :white_check_mark: **Inherited Approved 3PAO Exceptions** | 3 | **Cleared (Active POAM Alignment)** |
| :heavy_check_mark: **Attack Surface Eliminated (Not Installed)** | 0 | **Cleared (CM-7 Least Functionality)** |
| :warning: **Unverified OS-Level Findings** | 0 | Zero Detected |
| :x: **Net Application-Layer Actionable Findings** | 1 | Action Required (SLA Enforced) |

**Application-Layer Findings Breakdown:** Critical: `0` | High: `1` | Medium: `0` | Low: `0`

---

## 2. Findings Reconciliation Table

| CVE Identifier | Package / Component | Installed Version | Fixed Version | Severity | Classification | Status & Proof Reference |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `CVE-2024-24786` | `golang` | `1.20.12-5.el9_4` | `1.22.4` | **HIGH** | `INHERITED_APPROVED_EXCEPTION` | :white_check_mark: Approved 3PAO Exception SEC-ERR-2026-001 (Golang HTTP/2 & Protobuf Backport... |
| `CVE-2023-45288` | `golang` | `1.20.12-5.el9_4` | `1.22.2` | **HIGH** | `INHERITED_APPROVED_EXCEPTION` | :white_check_mark: Approved 3PAO Exception SEC-ERR-2026-001 (Golang HTTP/2 & Protobuf Backport... |
| `CVE-2024-24790` | `golang` | `1.20.12-5.el9_4` | `1.22.4` | **HIGH** | `INHERITED_APPROVED_EXCEPTION` | :white_check_mark: Approved 3PAO Exception SEC-ERR-2026-001 (Golang HTTP/2 & Protobuf Backport... |
| `CVE-2023-48795` | `openssh` | `8.7p1-38.el9_4` | `9.6p1` | **HIGH** | `INHERITED_BACKPORT_FALSE_POSITIVE` | :white_check_mark: * Wed Dec 20 2023 CentOS Sources <bugs@rockylinux.org> - 8.7p1-38 - Resolve... |
| `CVE-2023-38545` | `curl` | `7.76.1-29.el9_4` | `8.4.0` | **HIGH** | `INHERITED_BACKPORT_FALSE_POSITIVE` | :white_check_mark: * Wed Oct 11 2023 CentOS Sources <bugs@rockylinux.org> - 7.76.1-29 - Resolv... |
| `CVE-2024-2961` | `glibc` | `2.34-100.el9_4.2` | `2.39` | **HIGH** | `INHERITED_BACKPORT_FALSE_POSITIVE` | :white_check_mark: * Thu Apr 25 2024 CentOS Sources <bugs@rockylinux.org> - 2.34-100.2 - Resol... |
| `CVE-2024-38816` | `org.springframework:spring-web` | `6.1.12` | `6.1.13` | **HIGH** | `APPLICATION_LAYER_ACTION_REQUIRED` | :x: Application dependency located at: /opt/application/lib/spring-web-6.1.12.j... |

---

## 3. Detailed Audit Evidence & Justifications

### 3.1 Inherited Base OS Backport False Positives (Cleared)

#### CVE-2023-48795 - `openssh`
- **Severity:** HIGH (CVSS: 5.9)
- **Installed RPM Version:** `8.7p1-38.el9_4`
- **Commercial Scanner Target Fix:** `9.6p1`
- **Evidence / Changelog Proof:**
```text
* Wed Dec 20 2023 CentOS Sources <bugs@rockylinux.org> - 8.7p1-38 - Resolves: RHBZ#2254995 (CVE-2023-48795 openssh: General Protocol Flaw (Terrapin attack))
```
- **Auditor Determination:** Confirmed vendor backport in Rocky Linux Golden Image. Version-string false positive.

#### CVE-2023-38545 - `curl`
- **Severity:** HIGH (CVSS: 9.8)
- **Installed RPM Version:** `7.76.1-29.el9_4`
- **Commercial Scanner Target Fix:** `8.4.0`
- **Evidence / Changelog Proof:**
```text
* Wed Oct 11 2023 CentOS Sources <bugs@rockylinux.org> - 7.76.1-29 - Resolves: RHBZ#2241951 (CVE-2023-38545 curl: SOCKS5 heap buffer overflow in connection handshake)
```
- **Auditor Determination:** Confirmed vendor backport in Rocky Linux Golden Image. Version-string false positive.

#### CVE-2024-2961 - `glibc`
- **Severity:** HIGH (CVSS: 8.4)
- **Installed RPM Version:** `2.34-100.el9_4.2`
- **Commercial Scanner Target Fix:** `2.39`
- **Evidence / Changelog Proof:**
```text
* Thu Apr 25 2024 CentOS Sources <bugs@rockylinux.org> - 2.34-100.2 - Resolves: RHBZ#2275466 (CVE-2024-2961 glibc: ISO-2022-CN-EXT iconv buffer overflow)
```
- **Auditor Determination:** Confirmed vendor backport in Rocky Linux Golden Image. Version-string false positive.

### 3.2 Inherited Approved FedRAMP High Exceptions (Cleared)

#### CVE-2024-24786 - `golang`
- **Severity:** HIGH (CVSS: 7.5)
- **POAM Tracking Identifier:** `POAM-2026-SI2-004`
- **Exception Details:** Approved 3PAO Exception SEC-ERR-2026-001 (Golang HTTP/2 & Protobuf Backport Remediations on Rocky Linux 9 Core Utilities). POAM: POAM-2026-SI2-004
- **Auditor Determination:** Approved FedRAMP High Operational Exception with active compensating controls.

#### CVE-2023-45288 - `golang`
- **Severity:** HIGH (CVSS: 7.5)
- **POAM Tracking Identifier:** `POAM-2026-SI2-004`
- **Exception Details:** Approved 3PAO Exception SEC-ERR-2026-001 (Golang HTTP/2 & Protobuf Backport Remediations on Rocky Linux 9 Core Utilities). POAM: POAM-2026-SI2-004
- **Auditor Determination:** Approved FedRAMP High Operational Exception with active compensating controls.

#### CVE-2024-24790 - `golang`
- **Severity:** HIGH (CVSS: 7.5)
- **POAM Tracking Identifier:** `POAM-2026-SI2-004`
- **Exception Details:** Approved 3PAO Exception SEC-ERR-2026-001 (Golang HTTP/2 & Protobuf Backport Remediations on Rocky Linux 9 Core Utilities). POAM: POAM-2026-SI2-004
- **Auditor Determination:** Approved FedRAMP High Operational Exception with active compensating controls.

### 3.3 Actionable Application-Layer Findings (Remediation Required)

#### :x: CVE-2024-38816 - `org.springframework:spring-web`
- **Severity:** HIGH (CVSS: 7.5)
- **Location / Path:** `/opt/application/lib/spring-web-6.1.12.jar`
- **Installed Version:** `6.1.12`
- **Remediation Target:** Upgrade to `6.1.13` or higher
- **Remediation SLA:** Critical = 15 Days | High = 30 Days (FedRAMP High SI-2)

---

## 4. 3PAO & Auditor Verification Procedure

Auditors may independently reproduce this verification directly on any running instance deployed from this application image:

1. **Verify Base Image Lineage & Attestation Manifest:**
   ```bash
   cat /etc/fedramp-compliance/base-manifest.json
   ```
2. **Inspect RPM Changelog for Specific Backport Evidence:**
   ```bash
   rpm -q --changelog <PACKAGE_NAME> | grep -E -i "CVE-[0-9]{4}-[0-9]+"
   ```
3. **Confirm Package Authenticity via Official Signing Key:**
   ```bash
   rpm -Kv /var/lib/rpm
   ```

---

## 5. Compliance Determination & Sign-Off

### :x: FEDRAMP HIGH COMPLIANCE ATTESTATION: ACTION REQUIRED

Image contains 1 unaddressed application-layer finding(s) and 0 unverified OS finding(s). Remediation must be completed prior to production authorization.

| Role | Name / Title | Date | Signature |
| :--- | :--- | :--- | :--- |
| **Application Lead** | `Application Team Lead` | `2026-09-16` | `[Electronically Certified]` |
| **Lead Cloud DevSecOps** | Enterprise Cloud Security Engineer | `2026-09-16` | `[Electronically Certified]` |
| **Compliance Officer** | FedRAMP Continuous Monitoring Lead | `2026-09-16` | `[Electronically Certified]` |
