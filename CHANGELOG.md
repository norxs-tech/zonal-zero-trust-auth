# Changelog

The versions follow [Semantic Versioning](https://semver.org/).

## [2.1.6] - 2026-12-29

This release replaces all earlier ones.

- Challenge and response with ECDSA P-256, session keys with HKDF-SHA-256, and sessions of 30 seconds
  that a node renews by a new handshake.
- A forged frame does not end the session of a node, and an identifier that is not in the peer table
  gets no slot.
- Keys and challenges are erased when a session ends, when a handshake fails and when the objects are
  destroyed, in the objects and in local copies.
- `ZZTA_PRODUCTION_BUILD=ON` builds the library without the mock crypto provider.
- 129 tests on x86_64 and aarch64, MC/DC for 12 of 12 conditions in decisions with several conditions,
  and builds for the Cortex-A53 and the Cortex-M7.
- Source archive, SPDX bill of materials, results of the tests, SHA-256 checksums, and signed
  attestations of the origin and of the tests.

## Earlier versions

Versions before 2.1.6 are withdrawn and must not be used: some of them contain defects in safety and
security functions.
