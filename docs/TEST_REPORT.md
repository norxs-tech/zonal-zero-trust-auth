# Test Report: norxs zonal-zero-trust-authenticator

**Document ID:** ZZTA-VTR-001
**Revision:** 2.1.2
**Date:** 2026-12-24
**Project:** zonal-zero-trust-authenticator v2.1.2
**Related:** ZZTA-TARA-001 · ZZTA-HARA-001 · ZZTA-RTM-001
**(c) 2026 norxs Technology LLC. All rights reserved.**

## 1. Environment

Tests and coverage were measured on Ubuntu 24.04 (x86-64) with GCC 13.3, Clang 18, GoogleTest
1.14.0 and gcovr 7.0, MC/DC with GCC 14.2. The static checks and the target builds were run on a
Linux host (AArch64) with GCC 12.2 and cppcheck 2.10. CI repeats all of them on Ubuntu 24.04 for
every push.

## 2. Tests

**112 of 112 passed**, with AddressSanitizer and UndefinedBehaviorSanitizer, no reports.

| Suite | Cases | Content |
|-------|------:|---------|
| `SoftwareCryptoProviderTest` | 19 | SHA-256 against two example values of FIPS 180-4, HKDF against an independently computed value, invalid parameters, changed signature, wrong key |
| `SpdmProtocolEngineTest` | 19 | States and transitions, version, unknown node, repeated request, wrong identifier, invalid signature, new handshake after reset |
| `TokenLifecycleManagerTest` | 28 | Registration, renewal, expiry, clock running backwards, revocation, lockout, limit of the anomaly count, reports about an identifier of zeros, full table, ring buffer |
| `SomeIpAdaptorTest` | 33 | Hooks, frame length, size of the peer table, forged offers and responses, lost challenge, replay, renewal without a gap, lockout after reported anomalies, faults in the tables |
| `FaultInjectionTest` | 6 | Errors of the crypto provider in every step, node removed during the handshake, key no longer returned after revocation |
| `ZztaVersionTest` | 3 | Version constants |
| `IntegrationTest` | 4 | Two sessions, separate keys, separate revocation, full cycle with expiry |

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
| Lines | **99.8 %** (559 of 560) | 90 % |
| Functions | **100 %** (63 of 63) | |
| Branches | **99.6 %** (245 of 246) | 85 % |
| MC/DC, decisions with several conditions | **12 of 12** conditions | all |
| Decisions with one condition, true and false | **110 of 111** | all but the listed one |

| File | Lines | Covered |
|------|------:|--------:|
| `src/CryptoPlatformInterface.cpp` | 131 | 131 |
| `src/SpdmProtocolEngine.cpp` | 109 | 109 |
| `src/TokenLifecycleManager.cpp` | 143 | 143 |
| `src/SomeIpAdaptor.cpp` | 134 | 133 |
| Headers | 43 | 43 |

The line that is not covered is a second check for a lockout. The
[coverage record](COVERAGE_RECORD.md) gives the reason and lists the cases that need fault
injection.

## 4. Static Checks

| Check | Result |
|-------|--------|
| Forbidden constructs: exceptions, heap, dynamic containers, mutexes (`scripts/autosar_scan.sh`) | 0 occurrences |
| cppcheck `--enable=all` | 0 findings; 3 inline suppressions of `containerOutOfBounds` in the mock provider with the reason next to them |
| clang-tidy | 0 findings of the groups `bugprone`, `cert`, `clang-analyzer`, `performance` and `portability`, which CI treats as errors; the style groups are reported |
| GCC `-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion` and others | 0 warnings |

## 5. Target Builds

GCC 12.2 for the Cortex-M7, `-Os`:

| Build | Code | Largest stack frame |
|-------|-----:|-----:|
| `ZZTA_PRODUCTION_BUILD=ON` (without the mock provider) | 8,060 bytes | 192 bytes, `OnAuthResponse()` |
| `ZZTA_PRODUCTION_BUILD=OFF` | 13,155 bytes | 704 bytes, `DeriveSessionKey()` of the mock |

CI builds both targets (Cortex-A53, Cortex-M7), fails above 1,024 bytes of stack for one
function, and checks that the production build does not contain the mock provider. The
code has not been run on a target, and execution times have not been measured.

## 6. Erasure and Run Time

That key material is erased in RAM, and that comparisons run over the full length, was
checked by reading the code. A test on the host cannot prove either of them.

## 7. Conclusion

The version passes all checks above. It is a reference implementation; what is missing for
a product is listed in the README under "Status and Limitations".

(c) 2026 norxs Technology LLC
