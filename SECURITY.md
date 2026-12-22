# Security Policy

norxs Technology LLC

This policy covers the zonal-zero-trust-authenticator reference implementation. It
follows the **OpenChain Security Assurance Specification (ISO/IEC 18974)** and the
**NIST Cybersecurity Framework**.

The mapping to the requirements is in [`docs/COMPLIANCE.md`](docs/COMPLIANCE.md), the SPDX
bill of materials in
[`sbom/zonal-zero-trust-authenticator.spdx.json`](sbom/zonal-zero-trust-authenticator.spdx.json).

---

## Supported Versions

| Version | Supported |
|---------|-----------|
| 2.0.x   | Yes |
| 1.0.x   | No. Please update: version 2.0.0 closes two ways to disturb sessions with forged frames, see [CHANGELOG.md](CHANGELOG.md) |

---

## Reporting a Vulnerability

If you discover a security vulnerability in this repository, please report it
**privately** — do not open a public GitHub issue.

- **Email:** security@norxs.com (subject line: `[SECURITY] zonal-zero-trust-authenticator`)
- **Web:** https://www.norxs.com/ — contact form (select security topic)

Please include:

1. Affected file(s) and commit hash or release version
2. A description of the vulnerability and its potential impact
3. Steps to reproduce (proof-of-concept code is welcome)
4. Any suggested remediation, if available

### What to expect

| Stage | Target |
|-------|--------|
| Acknowledgement of report | within 2 business days |
| Initial triage and severity assessment (CVSS v3.1) | within 7 business days |
| Remediation plan or fix for confirmed issues | within 90 days, severity-dependent |
| Coordinated disclosure | after fix is released, credit given unless anonymity requested |

---

## Scope Notes for This Reference Implementation

This repository is a **reference implementation**. The following properties are known and
documented in the README under "Status and Limitations":

- **`SoftwareCryptoProvider` is a mock for the tests.** Its random numbers are predictable
  and anybody can compute its signatures. A build with `ZZTA_PRODUCTION_BUILD=ON` does not
  contain it.
- **The peer table is passed by the integration.** Provisioning, storage and change of
  the keys are not part of this repository.
- **The gateway does not authenticate itself, and there is no forward secrecy.**

A way to get the mock into a production build, to get a session without a valid signature,
or to end the session of another node with forged frames is in scope and very welcome.

---

## Security Verification Applied to This Repository

- AddressSanitizer and UndefinedBehaviorSanitizer on all 99 tests
- CodeQL, cppcheck and clang-tidy (`bugprone`, `cert`, `clang-analyzer`) on every push
- Scan for heap allocation, exceptions and dynamic containers
- Actions of the workflows and GoogleTest pinned to a commit
- Threat analysis: [`docs/TARA.md`](docs/TARA.md) (ISO/SAE 21434, clause 15)
- Threat-to-test traceability: [`docs/TRACEABILITY.md`](docs/TRACEABILITY.md)

---

*(c) 2026 norxs Technology LLC. All rights reserved.*
