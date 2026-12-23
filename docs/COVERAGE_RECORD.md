# Coverage Record: norxs zonal-zero-trust-authenticator

**Tools:** GCC 14, `-fcondition-coverage`, `tools/check_mcdc.py`
**Scope:** `src/` and `include/zzta/`, unit tests on the host

| Decisions | Version 2.0.1 | Version 2.1.2 |
|---|---:|---:|
| With several conditions: conditions with MC/DC | 11 of 12 | **12 of 12** |
| With one condition: true and false | 94 of 110 | **110 of 111** |

CI runs the tool on every push. It fails if a condition is open that is not in the table below, and
also if a decision of the table is complete.

## Open decision

| File | Decision | Reason |
|---|---|---|
| `src/SomeIpAdaptor.cpp` | `if (st == TlmStatus::kLockedOut)` | `IsSessionActive()` has already returned for a client that is locked out. The check protects against a change of the order |

## Reached only by fault injection

No caller can cause these cases. The tests change a private member; the production code is the same as
without the tests.

| Function | Fault |
|---|---|
| `SomeIpAdaptor::OnPeerOffered()` | All slots belong to nodes that are not in the peer table |
| `SomeIpAdaptor::OnAuthResponse()` | The session table refuses the client after a valid response |
| `SomeIpAdaptor::GetFailedHandshakeCount()` | The counter is at its largest value |

## Check of the tests

Coverage shows that a condition was exercised, not that a test would notice an error in it. The
condition that was open before, `slot.anomaly_count < 0xFFU` in `RevokeToken()`, was therefore replaced
by `true`. The tests found it; those of version 2.0.1 had not. The test reads the private counter,
because a client that is locked out stays locked out in both cases.

## Not measured

- Coverage on the Cortex-A53 and the Cortex-M7.
- The fitness of compiler and gcov for this purpose (ISO 26262-8, clause 11).
