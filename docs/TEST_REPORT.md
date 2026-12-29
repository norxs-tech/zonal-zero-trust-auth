# Test Report: norxs zonal-zero-trust-authenticator

**Document ID:** ZZTA-VTR-001
**Revision:** 2.1.6
**Date:** 2026-12-29
**Project:** zonal-zero-trust-authenticator v2.1.6
**Related:** ZZTA-TARA-001 · ZZTA-HARA-001 · ZZTA-RTM-001
**(c) 2026 norxs Technology LLC. All rights reserved.**

## 1. Environment

Tests and coverage were measured on Ubuntu 24.04 (x86-64) with GCC 13.3, Clang 18, GoogleTest
1.14.0 and gcovr 7.0, MC/DC with GCC 14.2. The static checks were run with cppcheck 2.13 and
clang-tidy 18, the target builds with GCC 13.2 (Cortex-M7) and GCC 13.3 (Cortex-A53). CI repeats all
of them for every push.

The tests also run on Ubuntu 24.04 on a 64-bit Arm processor (AArch64) with GCC 13.3, optimized for
the Cortex-A53. Every release contains the results of both platforms.

## 2. Tests

**129 of 129 passed**, with AddressSanitizer and UndefinedBehaviorSanitizer, no reports.

| Suite | Cases | Content |
|-------|------:|---------|
| `SoftwareCryptoProviderTest` | 20 | SHA-256 against two example values of FIPS 180-4, HKDF against an independently computed value, shift register against values calculated by hand, invalid parameters, one changed bit in every byte of the signature and of the public key |
| `SpdmProtocolEngineTest` | 22 | States and transitions, version, unknown node, repeated request, wrong identifier, invalid signature, new handshake after reset, size of the peer table |
| `TokenLifecycleManagerTest` | 28 | Registration, renewal, expiry, clock running backwards, revocation, lockout, limit of the anomaly count, reports about an identifier of zeros, full table, ring buffer |
| `SomeIpAdaptorTest` | 37 | Hooks, frame length, size of the peer table, forged offers and responses, lost challenge, replay, renewal without a gap, revocation, lockout after reported anomalies, faults in the tables |
| `FaultInjectionTest` | 6 | Errors of the crypto provider in every step, node removed during the handshake, key no longer returned after revocation |
| `ZztaVersionTest` | 3 | Version constants |
| `IntegrationTest` | 4 | Two sessions, separate keys, separate revocation, full cycle with expiry |
| `ErasureTest` | 9 | Search for key and challenge in the objects and on the stack, after expiry, revocation, a fault in every step of the handshake, and the destruction of the objects |

```bash
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo \
      -DZZTA_BUILD_TESTS=ON -DZZTA_ENABLE_ASAN=ON -DZZTA_ENABLE_UBSAN=ON
cmake --build build --target zzta_tests
ctest --test-dir build --output-on-failure
```

## 3. Coverage

gcovr over `src/` and `include/`, option `--exclude-unreachable-branches`; MC/DC with
`tools/check_mcdc.py`.

| Metric | Measured | Limit in CI |
|--------|---------:|-----:|
| Lines | **100 %** (550/550) | 90 % |
| Functions | **100 %** (70/70) | |
| Branches | **100 %** (232/232) | 85 % |
| MC/DC, decisions with several conditions | **12 of 12** conditions | all |
| Decisions with one condition, true and false | **104 of 104** | all |

| File | Lines | Covered |
|------|------:|--------:|
| `src/CryptoPlatformInterface.cpp` | 131 | 131 |
| `src/SpdmProtocolEngine.cpp` | 111 | 111 |
| `src/TokenLifecycleManager.cpp` | 134 | 134 |
| `src/SomeIpAdaptor.cpp` | 125 | 125 |
| Headers | 49 | 49 |

The [coverage record](COVERAGE_RECORD.md) lists the cases that need fault injection, and says which
errors the tests find that were put into the code on purpose.

## 4. Static Checks

| Check | Result |
|-------|--------|
| Forbidden constructs: exceptions, heap, dynamic containers, mutexes (`scripts/autosar_scan.sh`) | 0 occurrences |
| cppcheck `--enable=all` | 0 findings; 3 inline suppressions of `containerOutOfBounds` in the mock provider with the reason next to them |
| clang-tidy | 0 findings of the groups `bugprone`, `cert`, `clang-analyzer`, `performance` and `portability`, which CI treats as errors; the style groups are reported |
| GCC `-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion` and others | 0 warnings |

## 5. Target Builds

GCC 13.2 for the Cortex-M7, `-Os`:

| Build | Code | Largest stack frame |
|-------|-----:|-----:|
| `ZZTA_PRODUCTION_BUILD=ON` (without the mock provider) | 2,804 bytes | 176 bytes, `OnAuthResponse()` |
| `ZZTA_PRODUCTION_BUILD=OFF` | 4,699 bytes | 456 bytes, `Sha256Impl()` of the mock |

CI builds both targets (Cortex-A53, Cortex-M7), fails above 1,024 bytes of stack for one
function, and checks that the production build does not contain the mock provider.
Execution times depend on the controller and its crypto engine; the integration measures them.

## 6. Erasure of Keys

The tests of the group `ErasureTest` search for the key and the challenge in the memory of the
adaptor, and on the stack of the thread that ran the handshake. Both are free of them after an expiry,
a revocation, a fault in any step of the handshake and the destruction of the objects. The tests also
run in the optimized builds for x86_64 and aarch64, where a compiler can remove an erasure that it
considers superfluous.

Comparisons of identifiers run over the full length in one function, `IsSameClient()`.

## 7. Conclusion

The version passes all checks above. The tasks of the integrator are listed in the README under
"Status and limitations".

(c) 2026 norxs Technology LLC
