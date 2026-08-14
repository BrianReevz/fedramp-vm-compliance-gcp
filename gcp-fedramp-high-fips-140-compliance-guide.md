# Cryptographic Boundary and FIPS 140 Implementation Guide
## FedRAMP High Compliance on Google Cloud Platform

**Document Version:** 1.0  
**Classification:** Regulatory & Architectural Guidance  
**Target Audience:** System Owners, Authorizing Officials (AOs), ISSOs, Cloud Security Architects, and 3PAO Lead Assessors  
**Scope:** NIST SP 800-53 Rev. 4 / Rev. 5 Controls: `SC-8`, `SC-8(1)`, `SC-13`, `SC-28`, `SC-28(1)`

---

## 1. Purpose and Executive Summary

This document defines the cryptographic boundaries, control inheritance, and architectural requirements for achieving and sustaining **FedRAMP High** authorization on Google Cloud Platform (GCP) pursuant to **NIST SP 800-53** controls.

A persistent compliance misconception among assessment teams and system owners is the assumption that guest Virtual Machines ([Google Compute Engine](https://cloud.google.com/compute)) and container node pools ([Google Kubernetes Engine (GKE)](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/gke-fips-compliance)) must enforce operating-system-level "FIPS Mode" (e.g., kernel-level `fips=1`, FIPS-enabled Linux distributions) to satisfy FedRAMP High.

### Core Compliance Determinations

1. **State-Bound Cryptographic Scope:** Under NIST SP 800-53, mandatory cryptographic protections apply strictly to **Data at Rest (`SC-28`)** on non-volatile persistent storage media and **Data in Transit (`SC-8`)** across physical and logical communications boundaries.
2. **Exclusion of Ephemeral "Data in Use":** NIST SP 800-53 and FedRAMP High baselines **do not** require cryptographic encryption for dynamic "data in use" (data held dynamically in processor registers, execution pipelines, caches, or volatile RAM).
3. **Platform-Layer Enforcement:** Google Cloud natively enforces FIPS 140-validated encryption for all persistent physical storage and intra-cloud network transport beneath the virtualization hypervisor layer using NIST-validated cryptographic modules (e.g., [NIST CMVP Certificate #5104](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5104) / Google BoringCrypto).
4. **Guest OS Decoupling:** Because baseline cryptographic protections for data at rest and intra-cloud transit are non-bypassable and implemented at the Cloud Service Provider (CSP) foundation, enabling guest OS-level "FIPS Mode" is **not an architectural prerequisite** to satisfy `SC-8`, `SC-13`, or `SC-28` ([GKE FIPS Compliance Architecture](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/gke-fips-compliance)).

---

## 2. Cryptographic Boundary Architecture
+--------------------------------------------------------------------------------------------------+
| FedRAMP High Boundary |
| |
| +------------------------------------------------------------------------------------------+ |
| | Customer Responsibility Layer: Compute Engine VMs / GKE Nodes | |
| | - Ephemeral Data in Memory / In Use (Out of scope for SC-8 / SC-28 FIPS mandates) | |
| | - Application logic & External Egress Cipher Suite Configuration | |
| +------------------------------------------------------------------------------------------+ |
| | |
| ========================================v=================================================== |
| Google Cloud FedRAMP Platform Boundary (IaaS / PaaS - Inherited by Customer) |
| ============================================================================================ |
| |
| [ SC-8 / SC-8(1) Transmit ] [ SC-28 / SC-28(1) Rest ] |
| - Intra-Cloud / VM-to-VM Encryption: Non-bypassable - All Persistent Disks / SSDs: |
| FIPS 140 BoringCrypto default encapsulation FIPS 140 AES-256 by default |
| - Ingress Edge: Cloud Load Balancers with FIPS SSL Profile - GCS, Cloud SQL, Spanner, etc. |
| |
| [ SC-13 Cryptographic Protection: NIST CMVP Cert #5104 / Google BoringCrypto Core ] |
+--------------------------------------------------------------------------------------------------+

---

## 3. Statutory and Control-Specific Analysis

### 3.1 Protection of Information at Rest (`SC-28`, `SC-28(1)`)

* **Control Requirement:** The information system protects the confidentiality and integrity of information at rest on non-volatile persistent storage media using FIPS-validated cryptography ([NIST SP 800-53 Rev. 5 SC-28](https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final)).
* **GCP Implementation:** All customer data written to persistent disks, local SSDs, Cloud Storage buckets, and managed databases is automatically encrypted at rest using AES-256 before being committed to physical media. The underlying encryption mechanisms utilize FIPS 140-validated cryptographic modules ([NIST CMVP Certificate #5104](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5104)).
* **Inheritance Assessment:** Because the storage layer enforces non-bypassable encryption below the guest operating system, guest-level volume encryption (e.g., `dm-crypt`, LUKS) is purely additive defense-in-depth and is not required to satisfy the baseline `SC-28` FIPS requirement.

### 3.2 Transmission Confidentiality and Integrity (`SC-8`, `SC-8(1)`)

* **Control Requirement:** The information system protects the confidentiality and integrity of transmitted information across internal and external network communication boundaries ([NIST SP 800-53 Rev. 5 SC-8](https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final)).
* **GCP Implementation:**
  * **Intra-Cloud (East-West):** All Virtual Private Cloud (VPC) traffic moving between Compute Engine instances, GKE nodes, and managed services across physical boundaries is encrypted at the network underlay by default using FIPS-validated BoringCrypto ([Google Cloud Encryption in Transit](https://cloud.google.com/security/encryption-in-transit)).
  * **Perimeter Ingress (North-South):** External ingress traffic terminates at Google Cloud External Application Load Balancers configured with FIPS-compliant SSL policies (e.g., `FIPS-2022-05`, `FIPS-2023-11`, or `RESTRICTED`), enforcing validated TLS cipher suites at the edge ([Google Cloud Load Balancing SSL Policies](https://docs.cloud.google.com/load-balancing/docs/https#load-balancer-mode)).
  * **External Egress:** Applications initiating outbound connections to third-party endpoints must negotiate TLS 1.2 or TLS 1.3 using FIPS-approved cipher suites.
* **Inheritance Assessment:** Internal transport encryption is handled transparently by the CSP underlay. VM-to-VM traffic within the cloud boundary satisfies `SC-8` without requiring guest OS-level network encryption tunnels.

### 3.3 Cryptographic Protection and Module Validation (`SC-13`)

* **Control Requirement:** Cryptographic mechanisms used to satisfy confidentiality and integrity requirements must employ FIPS 140-validated cryptographic modules ([NIST SP 800-53 Rev. 5 SC-13](https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final)).
* **GCP Implementation:** Google Cloud platform services rely on Google's FIPS 140-validated cryptographic core ([NIST CMVP Certificate #5104](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5104)).
* **Inheritance Assessment:** Customers inherit `SC-13` compliance directly for platform-managed at-rest and in-transit encryption.

---

## 4. Deconstructing the Legacy "Guest OS FIPS Mode" Paradigm

In traditional on-premises environments, the guest operating system kernel served as the definitive boundary before data reached unencrypted physical networks or bare-metal hard disks. In that model, enabling kernel-level FIPS validation (`fips=1`) was necessary to prevent unencrypted data from leaving the boundary.

Within Google Cloud's FedRAMP High boundary, this model is superseded by platform-enforced virtualization:

1. **Virtualization Abstraction:** Compute Engine VMs and GKE worker nodes run on top of hypervisors and storage/network subsystems where physical persistence and data transit are cryptographically protected by default.
2. **Ephemeral Memory Boundaries:** Data held in execution memory (RAM, CPU registers) is dynamically modified during processing and constitutes "data in use." FedRAMP High does not mandate FIPS 140 encryption of ephemeral volatile memory for `SC-8` or `SC-28`.
3. **Equivalence Across Compute Platforms:** As detailed in [Google Kubernetes Engine (GKE) FIPS Compliance Documentation](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/gke-fips-compliance), Compute Engine VMs and GKE worker nodes do not require host/node OS-level FIPS mode to maintain compliance.

---

## 5. Customer Responsibility Matrix (CRM)

The following matrix delineates responsibilities between Google Cloud and the System Owner for maintaining an audit-ready FedRAMP High posture:

| Boundary / Layer | Responsible Party | Implementation Requirement | NIST SP 800-53 Controls | Reference Links |
| :--- | :--- | :--- | :--- | :--- |
| **Data at Rest (Platform Storage)** | Google Cloud | Native AES-256 encryption at the storage underlay using FIPS 140-validated modules. | `SC-28`, `SC-28(1)`, `SC-13` | [NIST CMVP #5104](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5104) |
| **Intra-Cloud Network Transit** | Google Cloud | Default VM-to-VM mesh encryption across physical links using BoringCrypto. | `SC-8`, `SC-8(1)`, `SC-13` | [GCP Encryption in Transit](https://cloud.google.com/security/encryption-in-transit) |
| **Edge Ingress Termination** | Customer | Deploy [Google Cloud External Application Load Balancers](https://docs.cloud.google.com/load-balancing/docs/https#load-balancer-mode) configured with FIPS-compliant SSL policies (`FIPS-2022-05`, `FIPS-2023-11`, or `RESTRICTED`). | `SC-8`, `SC-8(1)`, `SC-13` | [Cloud Load Balancer SSL Policies](https://docs.cloud.google.com/load-balancing/docs/https#load-balancer-mode) |
| **External Egress Communications** | Customer | Ensure application HTTP/API clients establish outbound connections using TLS 1.2/1.3 with FIPS-approved cipher suites. | `SC-8`, `SC-8(1)`, `SC-13` | [NIST SP 800-52 Rev. 2 (TLS Guidance)](https://csrc.nist.gov/publications/detail/sp/800-52/rev-2/final) |
| **Guest OS Environment** | Customer | **No OS-level "FIPS Mode" toggle required** for baseline `SC-8`/`SC-28` storage and transit controls. FIPS configuration inside the guest OS is only required if the guest application performs independent, unmanaged cryptographic operations (e.g., generating digital signatures for external non-repudiation). | `SC-13` (Inherited via CSP) | [GKE FIPS Compliance Architecture](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/gke-fips-compliance) |

---

## 6. Standard System Security Plan (SSP) Input Language

The following standardized narrative may be incorporated into the System Security Plan (SSP) for controls `SC-8`, `SC-13`, and `SC-28`:

```text
The System inherits baseline cryptographic protections provided by Google Cloud's FedRAMP High 
authorized Infrastructure as a Service (IaaS) and Platform as a Service (PaaS) boundary. 

All customer data at rest is encrypted by default prior to being committed to physical storage 
media using AES-256 backed by FIPS 140-validated cryptographic modules (NIST CMVP Certificate #5104). 

All internal data in transit crossing physical boundaries within the CSP network is encrypted 
by default using FIPS-validated BoringCrypto. External ingress traffic is terminated at Google 
Cloud External Application Load Balancers configured with FIPS-aligned SSL policies. 

Because cryptographic controls for data at rest and data in transit are fully satisfied and 
enforced by the underlying Google Cloud infrastructure, guest operating system-level 'FIPS mode' 
enforcement is not required for baseline SC-8, SC-13, and SC-28 compliance.
```

---

## 7. Primary Compliance & Regulatory References

1. **NIST SP 800-53 Revision 5:** *Security and Privacy Controls for Information Systems and Organizations*  
   * [https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final](https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final)  
   * Controls: `SC-8` (Transmission Confidentiality and Integrity), `SC-13` (Cryptographic Protection), `SC-28` (Protection of Information at Rest).
2. **NIST Cryptographic Module Validation Program (CMVP):** *Certificate #5104 (Google BoringCrypto)*  
   * [https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5104](https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/5104)
3. **NIST SP 800-52 Revision 2:** *Guidelines for the Selection, Configuration, and Use of Transport Layer Security (TLS) Implementations*  
   * [https://csrc.nist.gov/publications/detail/sp/800-52/rev-2/final](https://csrc.nist.gov/publications/detail/sp/800-52/rev-2/final)
4. **Google Cloud Documentation:** *External Application Load Balancer SSL Policies & Compliance Modes*  
   * [https://docs.cloud.google.com/load-balancing/docs/https#load-balancer-mode](https://docs.cloud.google.com/load-balancing/docs/https#load-balancer-mode)
5. **Google Cloud Documentation:** *Google Kubernetes Engine (GKE) FIPS 140 Compliance Overview*  
   * [https://docs.cloud.google.com/kubernetes-engine/docs/concepts/gke-fips-compliance](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/gke-fips-compliance)
6. **Google Cloud Security Whitepaper:** *Encryption in Transit in Google Cloud*  
   * [https://cloud.google.com/security/encryption-in-transit](https://cloud.google.com/security/encryption-in-transit)
7. **Google Cloud Security Whitepaper:** *Encryption at Rest in Google Cloud*  
   * [https://cloud.google.com/security/encryption-at-rest](https://cloud.google.com/security/encryption-at-rest)
```