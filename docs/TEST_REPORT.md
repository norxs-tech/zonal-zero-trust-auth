# Test Report — norxs zonal-zero-trust-authenticator

**Document ID:** ZZTA-VTR-001
**Revision:** 2.0.0
**Date:** 2026-12-22
**Project:** zonal-zero-trust-authenticator v2.0.0
**Related:** ZZTA-TARA-001 · ZZTA-HARA-001 · ZZTA-RTM-001
**(c) 2026 norxs Technology LLC. All rights reserved.**

---

## 1. Environment

The figures of this report were measured on a Linux host (AArch64) with GCC 12.2,
GoogleTest 1.17.0, gcovr 5.2 and cppcheck 2.10. CI repeats the checks on Ubuntu 24.04 with
GCC 13, Clang 18 and GoogleTest 1.14.0 for every push.

## 2. Tests

**99 of 99 passed**, with AddressSanitizer and UndefinedBehaviorSanitizer, no reports.

| Suite | Cases | Content |
|-------|------:|---------|
| `SoftwareCryptoProviderTest` | 18 | SHA-256 against two example values of FIPS 180-4, HKDF against an independently computed value, invalid parameters, changed signature, wrong key |
| `SpdmProtocolEngineTest` | 19 | States and transitions, version, unknown node, repeated request, wrong identifier, invalid signature, new handshake after reset |
| `TokenLifecycleManagerTest` | 24 | Registration, renewal, expiry, clock running backwards, revocation, lockout, full table, ring buffer |
| `SomeIpAdaptorTest` | 27 | Hooks, frame length, forged offers and responses, lost challenge, replay, renewal without a gap, lockout after reported anomalies |
| `FaultInjectionTest` | 4 | Errors of the crypto provider, key no longer returned after revocation |
| `ZztaVersionTest` | 3 | Version constants |
| `IntegrationTest` | 4 | Two sessions, separate keys, separate revocation, full cycle with expiry |

```bash
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo \
      -DZZTA_BUILD_TESTS=ON -DZZTA_ENABLE_ASAN=ON -DZZTA_ENABLE_UBSAN=ON
cmake --build build --target zzta_tests
ctest --test-dir build --output-on-failure
```

## 3. Coverage

gcovr over `src/` and `include/`, option `--exclude-unreachable-branches`.

| Metric | Measured | Limit in CI |
|--------|---------:|-----:|
| Lines | **97.8 %** (544 of 556) | 90 % |
| Functions | **100 %** (62 of 62) | |
| Branches | **92.6 %** (226 of 244) | 85 % |

| File | Lines | Covered |
|------|------:|--------:|
| `src/CryptoPlatformInterface.cpp` | 131 | 131 |
| `src/SpdmProtocolEngine.cpp` | 109 | 105 |
| `src/TokenLifecycleManager.cpp` | 139 | 138 |
| `src/SomeIpAdaptor.cpp` | 134 | 127 |
| Headers | 43 | 43 |

The 12 lines that are not covered are error exits that a valid configuration does not
reach, for example no free slot although the peer table is not larger than the number of
slots. MC/DC has not been measured.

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

---

*(c) 2026 norxs Technology LLC. All rights reserved.*
