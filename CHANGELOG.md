# Changelog

All notable changes to the **norxs zonal-zero-trust-authenticator** are documented here.
This project follows [Semantic Versioning](https://semver.org/).

---

## [2.0.0] — 2026-12-22

### Security

- A forged response with a known identifier no longer ends the live session of that node.
  Three of them used to lock the node out until the next power cycle. Failed handshakes
  are now counted for diagnosis (`GetFailedHandshakeCount()`) and have no other effect.
- An offer gets a slot only when the identifier is in the peer table. Eight invented
  offers used to take all slots.
- An anomaly count stays with its client. It used to pass to the next client of the slot
  and could lock out a node that had done nothing.
- The local copies of the session key are overwritten after use.
- `ZZTA_PRODUCTION_BUILD=ON` builds a library without the mock crypto provider. The
  option used to stop every build.

### Changed

- A node may repeat its request when the challenge was lost; it gets the same challenge.
- A node renews its session by a new handshake. The old key is valid until the new one is
  registered, and the revocation callback does not run.
- After the end of its session a node can authenticate again without a new offer.
- Frames must have the exact length. `OnAuthRequest()` without a transmit callback returns
  `kInvalidParam`.
- When the table is full, the session that was registered first ends, with callback;
  `kTableFull` when every slot is locked out.

### Corrected

- Documentation: the handshake is modelled on SPDM and is not the message format of
  DSP0274; references to clauses that do not exist, compliance statements and figures
  without a measurement removed; ASIL of two hazards corrected according to ISO 26262-3;
  threats 11 (gateway not authenticated) and 12 (no forward secrecy) added.
- SHA-256 tests compare with the example values of FIPS 180-4, HKDF with an independently
  computed value.

### Added

- `tools/generate_sbom.py` writes and checks the bill of materials.
- CI: production build, CodeQL, clang-tidy with errors for the bug-finding groups, actions
  pinned to a commit, Dependabot.
- A tag creates a release with source archive, bill of materials, checksums and an attestation of
  their origin (`.github/workflows/release.yml`).
- Every source file states its license with an SPDX identifier; CI checks it.

---

## [1.0.0] — 2026-06-02

### Initial public release — norxs Technology LLC

This release delivers the foundational three-module core of the zonal-zero-trust-authenticator
framework: a platform-agnostic SPDM Challenge-Response authentication engine for Zonal ECUs
over SOME/IP, completely eliminating the vulnerability of static symmetric keys used in
traditional SecOC. All modules are implemented in zero-heap, zero-exception AUTOSAR C++14
and are verified by an 81-case GoogleTest suite (7 suites), measured at 95.2 % line /
88.8 % branch coverage.

### Added — CryptoPlatformInterface

#### `CryptoPlatformInterface` — Cryptographic Platform Abstraction Layer (PAL)
- Pure-virtual abstract interface decoupling all crypto from OS and hardware
- Statically-sized `std::array` DTOs: `Nonce` (32B), `Sha256Digest` (32B), `CryptoSignature` (64B), `SessionKey` (32B), `EccPublicKey` (33B), `ClientId` (8B)
- `[[nodiscard]]` `CryptoStatus` error code on all four PAL operations
- Compile-time policy constants in `.rodata`: `kNonceLen`, `kSha256DigestLen`, `kEccSignatureLen`, `kSessionKeyLen`

#### `SoftwareCryptoProvider` — Deterministic Software Mock
- FIPS PUB 180-4 SHA-256 implementation (no heap, stack-local W[64] message schedule)
- Galois LFSR-32 PRNG for nonce generation (primitive polynomial 0xB4000000, maximal-length)
- HMAC-SHA-256 HKDF-expand (RFC 5869) for session key derivation
- Constant-time ECC mock using volatile accumulator comparison to prevent timing oracle attacks
- Compile-time `static_assert` production-build guard — blocks linkage into ASIL-D release

### Added — SpdmProtocolEngine

#### `SpdmProtocolEngine` — SPDM v1.1 Zero-Trust Handshake State Machine
- Four-state FSM: `kUnauthenticated → kChallengeSent → kAuthenticated → kRevoked`
- `ProcessAuthRequest()`: version gate, peer table lookup (constant-time), 256-bit nonce generation
- `ProcessAuthResponse()`: client ID continuity check, ECC-P256 signature verification, HKDF key derivation
- `Revoke()` / `Reset()`: volatile byte-write secret sanitisation on all exit paths
- Constant-time client ID comparison in `FindPeerPublicKey()` to prevent enumeration attacks (THREAT-07)
- Compile-time `.rodata` peer public key table (`KnownPeerEntry`, max 8 entries)
- DMTF DSP0274 v1.1 version check: `{0x01, 0x10, 0x00, 0x00}`

### Added — TokenLifecycleManager

#### `TokenLifecycleManager` — Zero-Heap Session Lifecycle Governance
- Fixed-capacity session table: `std::array<TokenSlot, kMaxActiveSessions>` (8 slots, 128B/slot)
- `StaticCircularBuffer<N>`: zero-allocation FIFO for LRU slot eviction with O(1) Push/Pop
- `RegisterToken()`: duplicate detection, locked-out client rejection, LRU eviction on full table
- `ValidateToken()`: lazy expiry on access, optional session key copy-out
- `RevokeToken()`: anomaly counter increment, permanent lockout after `kMaxAnomalyCount` (3) failures
- `EvaluateTokenExpiry()`: O(kMaxActiveSessions) bounded periodic scan
- `RevocationCallback` function-pointer notification: zero dynamic dispatch overhead
- 30-second compile-time token lifetime (`kTokenLifetimeMs`) with `static_assert` minimum bound

### Added — SomeIpAdaptor

#### `SomeIpAdaptor` — SOME/IP Transport Integration Layer
- Pool of up to `kMaxZoneSlots` `SpdmProtocolEngine` instances + one shared `TokenLifecycleManager`
- Four SD lifecycle hooks: `OnPeerOffered()`, `OnAuthRequest()`, `OnAuthResponse()`, `OnSessionTick()`
- Bounds-checked SPDM frame validation: short-frame, null-payload, unknown-peer, and version-mismatch rejection with distinct status codes
- Zero-Trust frame gating: `IsSessionActive()` must report an authenticated live token before any application frame is forwarded
- Re-offer of a known peer resets the slot and forces re-authentication
- 17 dedicated test cases (`SomeIpAdaptorTest`)

### Added — ZztaVersion

#### `ZztaVersion.hpp` — AUTOSAR-Style Version Identification
- `kSwMajorVersion` / `kSwMinorVersion` / `kSwPatchVersion` constants (SemVer 2.0)
- Packed 32-bit version word for single-register BSW compatibility checks (AUTOSAR SWS_BSWGeneral §7.3)
- Vendor ID / module ID constants in the AUTOSAR private range

### Added — Verification & Security Documentation

- `docs/TEST_REPORT.md` (ZZTA-VTR-001): full verification report — 81/81 tests passed under ASan + UBSan, per-file coverage table, static-analysis results, uncovered-code disposition
- `docs/TRACEABILITY.md` (ZZTA-RTM-001): bidirectional threat → countermeasure → implementation → test-case matrix; 100 % of "reduce"-treated TARA threats traced
- `SECURITY.md`: coordinated vulnerability disclosure policy aligned with OpenChain ISO/IEC 18974
- `scripts/autosar_scan.sh`: standalone local runner for the AUTOSAR forbidden-pattern scan (replaces the removed `compliance` CMake target)

### Added — Supply Chain & OSS Compliance (OpenChain ISO/IEC 5230 · 18974 · NIST CSF)

- `docs/COMPLIANCE.md` (ZZTA-CMP-001): requirement-by-requirement conformance mapping for OpenChain ISO/IEC 5230 (license compliance), ISO/IEC 18974 (security assurance), and NIST Cybersecurity Framework (Identify/Protect/Detect/Respond/Recover)
- `sbom/zzta-1.0.0.spdx.json`: SPDX 2.3 Software Bill of Materials — zzta_core has zero third-party dependencies; GoogleTest declared as `TEST_DEPENDENCY_OF` only
- `NOTICE`: third-party component inventory, license obligation analysis, and dedicated FOSS compliance contact (ISO/IEC 5230 §3.1.4)
- GoogleTest FetchContent pin changed from mutable tag `v1.14.0` to immutable commit hash `f8d7d77c` (ISO/IEC 18974 §3.3 / NIST CSF ID.SC supply-chain integrity)
- Pull request template extended with a Supply Chain / OSS Compliance checklist

### Added — Build System & CI

- CMake 3.20+ build system with `ZZTA_BUILD_TESTS`, `ZZTA_PRODUCTION_BUILD`, `ZZTA_ENABLE_ASAN`, `ZZTA_ENABLE_UBSAN` options
- `cmake/Toolchain-A53.cmake`: Cortex-A53/AArch64 with `-fno-exceptions -fno-rtti -Os`
- `cmake/Toolchain-M7.cmake`: Cortex-M7 bare-metal `arm-none-eabi` with `-fstack-usage`, nano.specs
- 7-job CI pipeline: build-and-test (GCC + Clang, ASan + UBSan), cross-compile (A53 + M7), stack-analysis, compliance-scan, doxygen-check, static-analysis (clang-tidy + cppcheck), coverage (gcovr gates: line >= 90 %, branch >= 85 %)
- AUTOSAR compliance scan: grep-based, fails CI on any `try/catch/throw`, `new/malloc`, `std::vector/map/string/shared_ptr/mutex`
- GoogleTest v1.14.0 via FetchContent: 81 test cases covering all nominal, error-injection, and integration paths

---

*(c) 2026 norxs Technology LLC. All rights reserved.*
