# Security Policy

norxs Technology LLC

This policy covers the zonal-zero-trust-authenticator reference implementation. It
follows the **OpenChain Security Assurance Specification (ISO/IEC 18974)** and the
**NIST Cybersecurity Framework**.

The mapping to the requirements is in [`docs/COMPLIANCE.md`](docs/COMPLIANCE.md), the SPDX
bill of materials in
[`sbom/zonal-zero-trust-authenticator.spdx.json`](sbom/zonal-zero-trust-authenticator.spdx.json).

## Supported Versions

| Version | Supported |
|---------|-----------|
| 2.1.6 and later | Yes |
| before 2.1.6 | No. These versions are withdrawn, see [CHANGELOG.md](CHANGELOG.md) |

## Reporting a Vulnerability

If you discover a security vulnerability in this repository, please report it
**privately**. Please do not open a public issue.

- **Email:** security@norxs.com (subject line: `[SECURITY] zonal-zero-trust-authenticator`)
- **Web:** https://www.norxs.com/, contact form (select security topic)

Please include:

1. Affected file(s) and commit hash or release version
2. A description of the vulnerability and its potential impact
3. Steps to reproduce (proof-of-concept code is welcome)
4. Any suggested remediation, if available

### What to expect

| Stage | Target |
|-------|--------|
| Acknowledgement of report | within 2 business days |
| Initial triage and severity assessment (CVSS v3.1) | within 10 business days |
| Status updates to the reporter | at least every 14 days |
| Remediation plan or fix for confirmed issues | within 90 days, severity-dependent |
| Coordinated disclosure | after fix is released, credit given unless anonymity requested |

## Scope Notes for This Reference Implementation

This repository is a **reference implementation**. The following properties are part of its
design and documented in the README under "Status and limitations":

- **`SoftwareCryptoProvider` is a mock for the tests.** Its random numbers are predictable
  and anybody can compute its signatures. A build with `ZZTA_PRODUCTION_BUILD=ON` does not
  contain it.
- **The peer table is passed by the integration.** It provisions, stores and changes the
  keys.
- **The node authenticates itself to the gateway, in one direction, and the session keys
  have no forward secrecy.** A project that needs more adds it, see `docs/TARA.md`, section 4.

A way to get the mock into a production build, to get a session without a valid signature,
or to end the session of another node with forged frames is in scope and very welcome.

## Security Verification Applied to This Repository

- AddressSanitizer and UndefinedBehaviorSanitizer on all tests
- CodeQL, cppcheck and clang-tidy (`bugprone`, `cert`, `clang-analyzer`) on every push
- Scan for heap allocation, exceptions and dynamic containers
- Actions of the workflows and GoogleTest pinned to a commit
- Threat analysis: [`docs/TARA.md`](docs/TARA.md) (ISO/SAE 21434, clause 15)
- Threat-to-test traceability: [`docs/TRACEABILITY.md`](docs/TRACEABILITY.md)

(c) 2026 norxs Technology LLC
