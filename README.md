# Zonal Zero-Trust Authenticator

Authentication of zone ECUs at a zonal gateway over SOME/IP, by challenge and response.
A reference implementation by [norxs Technology LLC](https://www.norxs.com/).

[![CI](https://github.com/norxs-tech/zonal-zero-trust-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/norxs-tech/zonal-zero-trust-auth/actions/workflows/ci.yml)
[![CodeQL](https://github.com/norxs-tech/zonal-zero-trust-auth/actions/workflows/codeql.yml/badge.svg)](https://github.com/norxs-tech/zonal-zero-trust-auth/actions/workflows/codeql.yml)

| | |
|---|---|
| **Version** | 2.1.6 · [Releases](https://github.com/norxs-tech/zonal-zero-trust-auth/releases) · [Changes](CHANGELOG.md) |
| **Language** | C++14, AUTOSAR C++14 guidelines |
| **Target** | Cortex-A53 and Cortex-M7 |
| **Designed for** | ISO/SAE 21434, UN R155, ISO 26262 (ASIL D) |
| **Compliance** | [ISO/IEC 5230, ISO/IEC 18974 and NIST CSF](docs/COMPLIANCE.md) |
| **Part of** | [Zonal E/E reference stack](https://www.norxs.com/capability/zonal#zonal-zero-trust-auth), www.norxs.com |
| **Bill of materials** | [SPDX 2.3](sbom/zonal-zero-trust-authenticator.spdx.json) |
| **License** | [norxs Reference Implementation License v1.0](LICENSE) |

## Overview

A zonal gateway has to decide whether a zone ECU may take part in the vehicle network. A node
proves with a signature over a random challenge that it holds its private key. It then gets a
session of 30 seconds, which it renews by a new handshake. The gateway asks for every
application frame whether the sender has a live session.

The handshake is modeled on SPDM (DMTF DSP0274) and uses the frame format of this repository.
The code has no heap allocation, no exceptions and no dependency on an operating system.
Cryptography is behind an interface; the integration connects it to the hardware security
engine of its controller.

The tasks of the integrator are listed under [Status and limitations](#status-and-limitations).

![Structure of the authenticator: adaptor, handshake engine, session manager and crypto interface](docs/img/structure.svg)

## Verification

| Check | Result |
|-------|--------|
| Unit and integration tests (GoogleTest, ASan and UBSan) | **129 of 129 passed** |
| Line / function / branch coverage | **100 % / 100 % / 100 %** (gcovr) |
| MC/DC | **12 of 12** conditions in decisions with several conditions; all **104** decisions with one condition have been true and false |
| Every condition replaced by true and by false, one at a time | **226 of 226** errors found by the tests ([coverage record](docs/COVERAGE_RECORD.md)) |
| Erasure of keys and challenges | tests search the objects and the stack after the end of a session and after a failed handshake |
| SHA-256 and HKDF | example values of FIPS 180-4 and an independently computed HKDF value |
| cppcheck (`--enable=all`) | 0 findings, 3 inline suppressions with reasons |
| CodeQL (`security-and-quality`) | no open finding, checked with every push |
| Cortex-M7, GCC 13.2, `-Os` | 2,804 bytes without crypto provider; largest stack frame 176 bytes |
| Pattern scan: exceptions, heap allocation, dynamic containers, mutexes | 0 occurrences |

Method and full results: [test report](docs/TEST_REPORT.md). From threat to test:
[traceability](docs/TRACEABILITY.md).

### Platforms

The following platforms (OS/CPU combinations) are tested in CI with every change. The tests of a
release run on its source archive, on x86_64 and aarch64.

| OS | CPU | Compiler |
|---|---|---|
| Linux | x86_64 | GCC 13 and Clang 18 with ASan and UBSan; GCC 13, optimized |
| Linux | aarch64 | GCC 13, optimized for the Cortex-A53 |

## Handshake

```mermaid
sequenceDiagram
    participant N as Zone node
    participant G as Zonal gateway
    N->>G: request (client_id, version)
    Note right of G: node in the peer table?
    G->>N: challenge, 256 bit random number
    Note left of N: ECDSA P-256 over<br/>SHA-256(challenge, client_id)
    N->>G: response (client_id, signature)
    Note right of G: verify with the public key of the peer table,<br/>derive the session key with HKDF-SHA-256
    Note over N,G: session valid for 30 s
```

| Property | Behavior |
|---|---|
| Lost challenge | The node repeats its request and gets the same challenge again |
| Renewal | A new handshake during a session; the old key is valid until the new one is registered |
| Forged response | Ends at most the handshake in progress; a live session goes on |
| Invented offers | Get no slot, because the identifier is not in the peer table |
| Lockout | After 3 anomalies that the integration reports, for example from an IDS; until the next power cycle. Failed handshakes are counted for diagnosis and do not lock a node out, since anybody could send them in its name |
| End of a session | Key and nonce are overwritten through `volatile` pointers, then the callback runs. The same holds for a failed handshake and for the destruction of the objects |

## Modules

| Module | File(s) | Purpose |
|--------|---------|---------|
| **SomeIpAdaptor** | `SomeIpAdaptor.hpp/cpp` | Hooks for the SOME/IP stack: offer, request, response, timer, session check. Checks the frame length, gives slots to nodes of the peer table only, counts refused responses |
| **SpdmProtocolEngine** | `SpdmProtocolEngine.hpp/cpp` | Handshake of one node as a state machine with four states |
| **TokenLifecycleManager** | `TokenLifecycleManager.hpp/cpp` | Up to 8 sessions: registration, renewal in place, expiry, revocation, lockout after reported anomalies |
| **CryptoPlatformInterface** | `CryptoPlatformInterface.hpp/cpp` | Interface for random numbers, SHA-256, ECDSA P-256 verification and HKDF; contains the mock for the tests |
| **ZztaVersion** | `ZztaVersion.hpp` | Version constants |

## Status and limitations

- **Frame format.** The frames are those of this repository: request, challenge, response.
  A project that needs capability negotiation, certificate retrieval, measurements or a
  signature over the transcript uses the messages of DSP0274.
- **One direction.** The node proves its identity to the gateway. A project that needs
  mutual authentication adds a signature of the gateway.
- **Session key.** The key is derived from the challenge, the client identifier and a
  master secret that gateway and nodes share. The first two are sent in clear, so whoever
  learns the master secret can compute every session key, past ones included. A project
  that needs forward secrecy adds an ephemeral key exchange (ECDHE).
- **Payload protection.** The repository supplies the key. The integration encrypts and
  authenticates the SOME/IP payload with it.
- **Crypto provider.** `SoftwareCryptoProvider` is a mock for the tests: its random
  numbers are predictable and anybody can compute its "signatures". A build with
  `ZZTA_PRODUCTION_BUILD=ON` does not contain it, and the integration implements
  `CryptoPlatformInterface` for its hardware security engine.
- **Peer table.** Public keys are passed as a table. The integration checks the certificate
  chain and provisions the keys.
- **Availability.** Somebody who can send frames on the network can disturb a handshake
  in progress. Rate limiting and switch rules (port, VLAN, MAC address) belong in front of
  this component.
- **Threads.** The classes are for one thread. The integration serializes the calls.
- **Analyses.** The analyses in `docs/` cover this component as a generic element. The vehicle
  programme repeats them for its own architecture, and adds the qualification of the tools
  (ISO 26262-8, clause 11), the safety case and the certification.

## Build and test

Requirements: CMake 3.20 or later, a C++14 compiler (CI uses GCC 13 and Clang 18), Ninja
or Make. The tests fetch GoogleTest at a pinned commit.

### Tests on the host

```bash
cmake -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DZZTA_BUILD_TESTS=ON \
  -DZZTA_ENABLE_ASAN=ON \
  -DZZTA_ENABLE_UBSAN=ON
cmake --build build --target zzta_tests
ctest --test-dir build --output-on-failure
```

### Library for a target

```bash
cmake -B build-m7 -G Ninja \
  -DCMAKE_TOOLCHAIN_FILE=cmake/Toolchain-M7.cmake \
  -DCMAKE_BUILD_TYPE=Release \
  -DZZTA_BUILD_TESTS=OFF \
  -DZZTA_PRODUCTION_BUILD=ON
cmake --build build-m7 --target zzta_core
```

`cmake/Toolchain-A53.cmake` does the same for a Cortex-A53 with Linux.

### Scan and bill of materials

```bash
./scripts/autosar_scan.sh
python3 tools/generate_sbom.py --check
```

## Integration

```cpp
class HsmProvider final : public zzta::CryptoPlatformInterface { /* four functions */ };

HsmProvider           crypto;
zzta::SomeIpAdaptor   gate{crypto, kPeerTable.data(), kPeerTable.size(), &SendToNode, &OnSessionEnd};

// SOME/IP stack                         →  hook
// service offer of a node               →  gate.OnPeerOffered(client_id)
// request frame                         →  gate.OnAuthRequest(payload, length)
// response frame                        →  gate.OnAuthResponse(payload, length, now_ms)
// timer, every 15 s or faster           →  gate.OnSessionTick(now_ms)
// application frame, before passing on  →  gate.IsSessionActive(client_id, now_ms, &key)
```

The full guide is in the [architecture document](docs/architecture.md), section 7.

## Documentation

| Document | Content |
|---|---|
| [Architecture](docs/architecture.md) | Structure, protocol, memory, integration |
| [Threat analysis](docs/TARA.md) | ISO/SAE 21434, clause 15 |
| [Hazard analysis](docs/HARA_zonal_zero_trust.md) | ISO 26262-3 |
| [Traceability](docs/TRACEABILITY.md) | Threat, code and test |
| [Test report](docs/TEST_REPORT.md) | Tests, coverage, static analysis |
| [Coverage record](docs/COVERAGE_RECORD.md) | MC/DC, fault injection, check of the tests |
| [Compliance](docs/COMPLIANCE.md) | ISO/IEC 5230, ISO/IEC 18974, NIST CSF 2.0 |
| [Changelog](CHANGELOG.md) | Content of the version |

## Releases

Every release is built by GitHub Actions from a tagged commit whose checks have passed. It
contains the source archive, the bill of materials, the results of the tests, SHA-256 checksums,
and signed attestations of the origin and of the tests. To check a download:

```bash
sha256sum --check SHA256SUMS
gh attestation verify zonal-zero-trust-auth-2.1.6.tar.gz --repo norxs-tech/zonal-zero-trust-auth
gh attestation verify zonal-zero-trust-auth-2.1.6.tar.gz --repo norxs-tech/zonal-zero-trust-auth \
  --predicate-type https://in-toto.io/attestation/test-result/v0.1
```

The releases meet [SLSA Build Level 2](https://slsa.dev/spec/v1.2/build-track-basics#build-l2-hosted-build-platform)
through [GitHub artifact attestations](https://docs.github.com/en/actions/concepts/security/artifact-attestations).

## Support and security

| Subject | Contact |
|---|---|
| Question, defect, proposal | [Issues](https://github.com/norxs-tech/zonal-zero-trust-auth/issues) |
| Vulnerability | security@norxs.com, in private. See [SECURITY.md](SECURITY.md) |
| License, integration, work products | contact@norxs.com |

[CONTRIBUTING.md](CONTRIBUTING.md) describes the rules for changes.

## License

[norxs Reference Implementation License v1.0](LICENSE). The source can be read, compiled and
run for evaluation; use in a product requires a [commercial license](https://www.norxs.com/licensing).

norxs supplies the license together with the work that a vehicle programme needs:
connection to the hardware security engine, ISO/SAE 21434 and UN R155 work products, ISO 26262
analyses (FMEA, FTA, DFA), integration and maintenance.

(c) 2026 norxs Technology LLC
