# Changelog

All notable changes are listed here. The versions follow
[Semantic Versioning](https://semver.org/).

## [2.1.2] - 2026-12-24

### Fixed

- `RevokeToken()` and `RevokeSession()` refuse an all-zero client identifier. Before, three anomalies
  reported for it locked an empty slot, and seven of the eight sessions remained until the next power
  cycle.

### Added

- 11 tests, among them the limit of the anomaly count (the condition that did not have MC/DC), a peer
  count above the size of the table, faults of the crypto provider in every step, and a session table
  that refuses a client after a valid response.
- `tools/check_mcdc.py` and the CI job `mcdc`: MC/DC with GCC 14, open decisions in
  `docs/COVERAGE_RECORD.md`.

### Changed

- Terms for contributions in `CONTRIBUTING.md`: norxs may also pass contributions on under other
  terms, including those of a commercial license.
- `NOTICE`: trademarks, and the rights of others that the license does not cover.
- The release workflow can also be started by hand; it then creates the tag of the version.

## [2.0.1] - 2026-12-22

- Documents and comments revised, drawing of the structure added. The behaviour is unchanged.

## [2.0.0] - 2026-12-22

### Security

- A failed handshake has no effect on the live session of a node. Failures are counted for
  diagnosis (`GetFailedHandshakeCount()`).
- An offer occupies a slot only when its identifier is in the peer table.
- Anomalies are counted per client.
- Local copies of the session key are overwritten after use.
- `ZZTA_PRODUCTION_BUILD=ON` builds the library without the mock crypto provider.

### Added

- `tools/generate_sbom.py` writes and checks the bill of materials.
- Threats 11 (gateway not authenticated) and 12 (no forward secrecy) in the threat analysis.
- CI: production build, CodeQL and clang-tidy. Actions are pinned to a commit.
- Releases with source archive, bill of materials, checksums and an attestation of origin.
- SPDX license identifier in every source file, checked in CI.

### Changed

- A node may repeat its request when the challenge was lost and receives the same challenge.
- A node renews its session by a new handshake. The old key is valid until the new one is
  registered.
- After the end of its session a node can authenticate again without a new offer.
- Frames must have the exact length. `OnAuthRequest()` without a transmit callback returns
  `kInvalidParam`.
- When the table is full, the oldest session ends with its callback; `kTableFull` when every slot
  is locked out.
- SHA-256 is tested against the example values of FIPS 180-4, HKDF against an independently
  calculated value.
- Documents revised, ASIL of two hazards corrected according to ISO 26262-3.

## Withdrawn versions

Version 1.0.0 (June 2026) contains defects in safety and security functions and must not
be used.
