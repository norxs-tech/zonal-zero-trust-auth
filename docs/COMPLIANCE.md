# Compliance Statement — OpenChain ISO/IEC 5230 · ISO/IEC 18974 · NIST CSF

**Document ID:** ZZTA-CMP-001
**Revision:** 2.0.0
**Date:** 2026-12-22
**Project:** zonal-zero-trust-authenticator v2.0.0
**Related:** ZZTA-VTR-001 (Test Report) · ZZTA-RTM-001 (Traceability) · ZZTA-TARA-001 (TARA)
**Author:** norxs-lab
**(c) 2026 norxs Technology LLC. All rights reserved.**

---

## 1. Purpose

norxs Technology LLC operates an open source program conformant with
**OpenChain ISO/IEC 5230:2020** (open source license compliance) and
**OpenChain ISO/IEC 18974:2023** (open source security assurance), aligned
with the **NIST Cybersecurity Framework**. This document maps each
specification's key requirements to the concrete, verifiable artifacts in
this repository — so a procurement or compliance reviewer can audit the
evidence without contacting norxs.

## 2. OpenChain ISO/IEC 5230 — License Compliance Mapping

| ISO/IEC 5230 requirement | Repository Evidence |
|-------------------|---------------------|
| 3.1.1 Policy | norxs Open Source Policy (program level); per-repo summary in [`NOTICE`](../NOTICE) |
| 3.2.1 Access (external inquiries) | Dedicated contact: contact@norxs.com, subject `[OSS-COMPLIANCE]` — published in [`NOTICE`](../NOTICE) and on https://www.norxs.com/ |
| 3.3.1 Bill of materials | SPDX 2.3 SBOM: [`sbom/zonal-zero-trust-authenticator.spdx.json`](../sbom/zonal-zero-trust-authenticator.spdx.json), written by `tools/generate_sbom.py`; CI fails when it does not match the source tree |
| 3.4.1 Compliance artifacts | [`LICENSE`](../LICENSE) (norxs RI v1.0), [`NOTICE`](../NOTICE) (component inventory + copyright notices), SBOM — all in-repo |
| 3.1.5 License obligations | One third-party component (GoogleTest, BSD-3-Clause): build-time test dependency only, not redistributed, never linked into `zzta_core` — obligation analysis recorded in [`NOTICE`](../NOTICE) and the SBOM `TEST_DEPENDENCY_OF` relationship |

**License identification convention:** all repository content is
`LicenseRef-norxs-RI-1.0` (declared in the SBOM's
`hasExtractedLicensingInfos`); the production library has **zero** third-party
code, which keeps the obligation surface empty by construction.

## 3. OpenChain ISO/IEC 18974 — Security Assurance Mapping

| ISO/IEC 18974 requirement | Repository Evidence |
|--------------------|---------------------|
| 4.1.1 Policy | This document + [`SECURITY.md`](../SECURITY.md) |
| 4.2.1 Access, 4.1.5 Standard practice implementation | [`SECURITY.md`](../SECURITY.md): private reporting channel, acknowledgement ≤ 2 business days, CVSS v3.1 triage ≤ 7 days, remediation ≤ 90 days, coordinated disclosure |
| 4.3.1 Software bill of materials | SPDX SBOM with commit-hash-pinned dependency coordinates |
| 4.3.2 Security assurance: detection of known vulnerabilities | Single test-only dependency (GoogleTest) pinned by **commit hash** in `CMakeLists.txt`; dependency review on every version change (PR template checklist); Dependabot keeps the workflow actions current |
| 4.3.2 Security assurance: treatment before a release | Release gate: all CI jobs pass, including CodeQL, cppcheck, the tests with ASan and UBSan, and the pattern scan — see [`TEST_REPORT.md`](TEST_REPORT.md) |

**Further evidence:** threat analysis ([`TARA.md`](TARA.md)) and traceability from threat to
test ([`TRACEABILITY.md`](TRACEABILITY.md)).

## 4. NIST Cybersecurity Framework Alignment

| CSF Function | Category | Repository Practice |
|--------------|----------|---------------------|
| **IDENTIFY** | ID.AM (Asset Management) | SPDX SBOM enumerates all software assets and dependency relationships |
| | ID.RA (Risk Assessment) | ISO/SAE 21434 TARA ([`TARA.md`](TARA.md)) and ISO 26262-3 HARA ([`HARA_zonal_zero_trust.md`](HARA_zonal_zero_trust.md)) |
| | ID.SC (Supply Chain) | Commit-hash-pinned dependency; no vendored third-party code; SBOM with download coordinates |
| **PROTECT** | PR.AC (Access Control) | The component authenticates nodes by challenge and response, limits a session to 30 s and locks a node out after three reported anomalies |
| | PR.DS (Data Security) | Keys and nonces are overwritten at the end of a session (`ZeroSlotSecrets()`); no heap |
| | PR.IP (Protective Processes) | CI with sanitizers, static analysis, CodeQL, coverage limits, pattern scan and stack limit |
| **DETECT** | DE.CM (Continuous Monitoring) | Component: periodic check of the sessions (`EvaluateTokenExpiry()`). Process: CI on every push and pull request, CodeQL every week |
| | DE.DP (Detection Processes) | Counter of refused handshakes for an intrusion detection system (`GetFailedHandshakeCount()`) |
| **RESPOND** | RS.RP / RS.CO (Response & Communications) | Vulnerability response process and timelines in [`SECURITY.md`](../SECURITY.md); coordinated disclosure with reporter credit |
| | RS.MI (Mitigation) | Component: `RevokeSession()` ends a session at once and reports it through the callback |
| **RECOVER** | RC.RP (Recovery Planning) | Component: a node authenticates again after expiry, verified by `IntegrationTest.FullCycle_Handshake_Expire_Reauth`; Process: fixes delivered as patch releases per SemVer with CHANGELOG disclosure |

## 5. Scope and Limitations

- ISO/IEC 5230 and 18974 are **program-level** specifications: conformance is
  a property of the norxs open source program. This document demonstrates how
  this specific repository implements the program's required processes.
- NIST CSF alignment is a self-assessment mapping, not a third-party
  certification.
- The dependency-vulnerability monitoring obligation (ISO/IEC 18974, 4.3.2) is
  lightweight here by design: the production library has zero third-party
  dependencies, and the single test dependency is hash-pinned and reviewed on
  every bump.

---

*(c) 2026 norxs Technology LLC. All rights reserved.*
