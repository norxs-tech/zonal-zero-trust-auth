# Zonal Zero-Trust Authenticator

Authentication of zone ECUs at a zonal gateway over SOME/IP, by challenge and response.
A reference implementation by [norxs Technology LLC](https://www.norxs.com/).

[![CI](https://github.com/norxs-tech/zonal-zero-trust-auth/actions/workflows/ci.yml/badge.svg)](https://github.com/norxs-tech/zonal-zero-trust-auth/actions/workflows/ci.yml)
[![CodeQL](https://github.com/norxs-tech/zonal-zero-trust-auth/actions/workflows/codeql.yml/badge.svg)](https://github.com/norxs-tech/zonal-zero-trust-auth/actions/workflows/codeql.yml)

| | |
|---|---|
| **Version** | 2.0.0 · [Releases](https://github.com/norxs-tech/zonal-zero-trust-auth/releases) · [Changes](CHANGELOG.md) |
| **Language** | C++14, AUTOSAR C++14 guidelines |
| **Target** | Cortex-A53 and Cortex-M7 |
| **Designed for** | ISO/SAE 21434, UN R155, ISO 26262 (ASIL D) |
| **Compliance** | [ISO/IEC 5230, ISO/IEC 18974 and NIST CSF](docs/COMPLIANCE.md) |
| **Bill of materials** | [SPDX 2.3](sbom/zonal-zero-trust-authenticator.spdx.json) |
| **License** | [norxs Reference Implementation License v1.0](LICENSE) |

---

## What This Is

A C++14 reference implementation of the software with which a zonal gateway decides
whether a zone ECU may take part in the vehicle network. A node proves with a signature
over a random challenge that it holds its private key. It then gets a session of 30
seconds, which it renews by a new handshake. The gateway asks for every application frame
whether the sender has a live session.

The handshake is modelled on SPDM (DMTF DSP0274) and uses the frame format of this
repository. The code has no heap allocation, no exceptions and no dependency on an
operating system. Cryptography is behind an interface; the integration connects it to the
hardware security engine of its controller.

It shows how we build this kind of software. It is not a production release; what an
integrator has to add is listed under [Status and Limitations](#status-and-limitations).

---

## System Architecture

```
┌──────────────────────────────────────────────────────────────────────────┐
│  Zonal gateway (for example NXP S32G, Cortex-A53 or Cortex-M7)           │
│                                                                          │
│   SOME/IP stack of the integration                                       │
│        │ offer · request · response · timer        ▲ challenge           │
│        │ "may this frame pass?"                    │                     │
│   ┌────▼───────────────────────────────────────────┴──────────────────┐  │
│   │ SomeIpAdaptor           frame checks, one slot per known node     │  │
│   └────┬───────────────────────────────────────────┬──────────────────┘  │
│   ┌────▼──────────────────────────┐   ┌────────────▼──────────────────┐  │
│   │ SpdmProtocolEngine  × 8       │   │ TokenLifecycleManager         │  │
│   │ handshake, four states        │   │ sessions, lifetime, lockout   │  │
│   └────┬──────────────────────────┘   └────────────┬──────────────────┘  │
│        │ random number, SHA-256,                   │ callback at the     │
│        │ signature check, key derivation           ▼ end of a session    │
│   ┌────▼──────────────────────────┐                                      │
│   │ CryptoPlatformInterface       │  implemented by the integration      │
│   └───────────────────────────────┘  (tests: SoftwareCryptoProvider)     │
└──────────────────────────────────────────────────────────────────────────┘
          ▲ SOME/IP over 100/1000BASE-T1
   Zone nodes, each with its own P-256 key pair
```

---

## Module Inventory

| Module | File(s) | Purpose |
|--------|---------|---------|
| **SomeIpAdaptor** | `SomeIpAdaptor.hpp/cpp` | Hooks for the SOME/IP stack: offer, request, response, timer, session check. Checks the frame length, gives slots to nodes of the peer table only, counts refused responses |
| **SpdmProtocolEngine** | `SpdmProtocolEngine.hpp/cpp` | Handshake of one node as a state machine with four states |
| **TokenLifecycleManager** | `TokenLifecycleManager.hpp/cpp` | Up to 8 sessions: registration, renewal in place, expiry, revocation, lockout after reported anomalies |
| **CryptoPlatformInterface** | `CryptoPlatformInterface.hpp/cpp` | Interface for random numbers, SHA-256, ECDSA P-256 verification and HKDF; contains the mock for the tests |
| **ZztaVersion** | `ZztaVersion.hpp` | Version constants |

---

## Handshake

```
Zone node                                      Zonal gateway
    │  request (client_id, version)                  │
    ├───────────────────────────────────────────────►│  known node? then a random
    │                                challenge (32 B)│  number of 256 bit
    │◄───────────────────────────────────────────────┤
    │  signature = ECDSA-P256 over                   │
    │  SHA-256(challenge ∥ client_id)                │
    │  response (client_id, signature)               │
    ├───────────────────────────────────────────────►│  verify with the public key
    │                                                │  of the peer table
    │                                                │  session key = HKDF-SHA-256,
    │                                                │  session valid for 30 s
```

| Property | Behaviour |
|---|---|
| Lost challenge | The node repeats its request and gets the same challenge again |
| Renewal | A new handshake during a session; the old key is valid until the new one is registered |
| Forged response | Ends at most the handshake in progress; a live session goes on |
| Invented offers | Get no slot, because the identifier is not in the peer table |
| Lockout | After 3 anomalies that the integration reports, for example from an IDS; until the next power cycle. Failed handshakes are counted for diagnosis and do not lock a node out, since anybody could send them in its name |
| End of a session | Key and nonce are overwritten through `volatile` pointers, then the callback runs |

---

## Verification

| Check | Result (host build) |
|-------|--------|
| Unit and integration tests (GoogleTest, ASan and UBSan) | **99 of 99 passed** |
| Line / function / branch coverage | **97.8 % / 100 % / 92.6 %** (gcovr) |
| SHA-256 and HKDF | example values of FIPS 180-4 and an independently computed HKDF value |
| cppcheck (`--enable=all`) | 0 findings, 3 inline suppressions with reasons |
| Cortex-M7, GCC 12.2, `-Os` | 8,060 bytes without crypto provider; largest stack frame 192 bytes |
| Pattern scan: exceptions, heap allocation, dynamic containers, mutexes | 0 occurrences |

Details: [docs/TEST_REPORT.md](docs/TEST_REPORT.md), from threat to test:
[docs/TRACEABILITY.md](docs/TRACEABILITY.md)

---

## Status and Limitations

- **Frame format.** The frames are those of this repository. They are not compatible with
  the messages of DSP0274; capability negotiation, certificate retrieval, measurements
  and a signature over the transcript are not included.
- **One direction.** The node proves its identity to the gateway. The gateway does not
  prove its identity to the node.
- **Session key.** The key is derived from the challenge, the client identifier and a
  master secret that gateway and nodes share. The first two are sent in clear, so whoever
  learns the master secret can compute every session key, past ones included. A project
  that needs forward secrecy adds an ephemeral key exchange (ECDHE).
- **Payload protection.** The repository supplies the key. Encryption and authentication
  of the SOME/IP payload are part of the integration.
- **Crypto provider.** `SoftwareCryptoProvider` is a mock for the tests: its random
  numbers are predictable and anybody can compute its "signatures". A build with
  `ZZTA_PRODUCTION_BUILD=ON` does not contain it, and the integration implements
  `CryptoPlatformInterface` for its hardware security engine.
- **Peer table.** Public keys are passed as a table. Checking a certificate chain and
  provisioning the keys are part of the integration.
- **Availability.** Somebody who can send frames on the network can disturb a handshake
  in progress. Rate limiting and switch rules (port, VLAN, MAC address) belong in front of
  this component.
- **Threads.** The classes are not thread-safe. The integration serialises the calls.
- Coverage is measured as line, function and branch coverage. MC/DC has not been
  measured. The analyses in `docs/` cover this component as a generic element; they do
  not replace the analyses of a vehicle project. There is no safety case and no
  certification for this code.

---

## Build Instructions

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

---

## Integration in Short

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

The full guide is in [docs/architecture.md](docs/architecture.md), section 7.

---

## Repository Structure

```
zonal-zero-trust-auth/
├── include/zzta/            Interfaces of the five modules
├── src/                     Implementation
├── tests/test_zzta_core.cpp 99 test cases in 7 suites
├── docs/
│   ├── architecture.md      Structure, protocol, memory, integration
│   ├── TARA.md              Threat analysis (ISO/SAE 21434, clause 15)
│   ├── HARA_zonal_zero_trust.md  Hazard analysis (ISO 26262-3)
│   ├── TRACEABILITY.md      Threat → code → test
│   ├── TEST_REPORT.md       Test, coverage and analysis results
│   └── COMPLIANCE.md        ISO/IEC 5230, ISO/IEC 18974, NIST CSF
├── cmake/                   Toolchain files and package configuration
├── sbom/                    SPDX 2.3 bill of materials
├── scripts/autosar_scan.sh  Scan for forbidden language constructs
├── tools/generate_sbom.py   Writes and checks the bill of materials
├── .github/                 CI, CodeQL, release, Dependabot, template
├── CHANGELOG.md · CONTRIBUTING.md · SECURITY.md · NOTICE · LICENSE
```

---

## Security

Please report vulnerabilities in private, see [SECURITY.md](SECURITY.md). The library has
no third-party dependency; GoogleTest is used by the tests only.

---

## Support

| Subject | Way |
|---------|-----|
| Question, defect, proposal | [Issues](https://github.com/norxs-tech/zonal-zero-trust-auth/issues) |
| Vulnerability | In private to security@norxs.com, see [SECURITY.md](SECURITY.md) |
| License, integration, work products | contact@norxs.com |

[CONTRIBUTING.md](CONTRIBUTING.md) describes the rules for changes.

---

## License and Commercial Use

This reference implementation is published under the
[norxs Reference Implementation License v1.0](LICENSE). Commercial use requires a separate license
agreement, see [licensing](https://www.norxs.com/licensing).

norxs Technology LLC offers:

- Source rights for use in products
- Connection to the hardware security engine of the target controller
- UN R155 / ISO/SAE 21434 cybersecurity work products
- ISO 26262 safety work products (FMEA, FTA, DFA)
- ASPICE process documentation
- Long-term engineering support and maintenance

**Contact:** [www.norxs.com](https://www.norxs.com/) · contact@norxs.com

---

## Standards

AUTOSAR C++14 · ISO/SAE 21434 · UN R155 · ISO 26262 · FIPS 180-4 · FIPS 186-5 · RFC 5869 · SPDX 2.3

---

*(c) 2026 norxs Technology LLC. All rights reserved.*
