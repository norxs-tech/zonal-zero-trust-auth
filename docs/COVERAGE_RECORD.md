# Coverage Record: norxs zonal-zero-trust-authenticator

**Tools:** GCC 14, `-fcondition-coverage`, `tools/check_mcdc.py`
**Scope:** `src/` and `include/zzta/`, unit tests on the host

| Decisions | Result |
|---|---:|
| With several conditions: conditions with MC/DC | **12 of 12** |
| With one condition: true and false | **104 of 104** |

CI runs the tool on every push. It fails if a condition is open.

## Reached only by fault injection

No caller can cause these cases. The tests change a private member; the production code is the same as
without the tests.

| Function | Fault |
|---|---|
| `SomeIpAdaptor::OnPeerOffered()` | All slots belong to nodes that are not in the peer table |
| `SomeIpAdaptor::OnAuthResponse()` | The session table refuses the client after a valid response |
| `SomeIpAdaptor::GetFailedHandshakeCount()` | The counter is at its largest value |
| `TokenLifecycleManager::RevokeToken()` | The number of anomalies is at its largest value |

## Check of the tests

Coverage shows that a condition was exercised. Whether a test would notice an error in it is another
question: every condition in `src/` was replaced by true and by false, one at a time. In all 226 cases a
test failed.

The 17 statements that erase a key, a challenge or an identifier were removed, one at a time, in builds
with GCC 13 (`-O2` and `-O3`) and Clang 18 (`-O2`). The tests found 14 of them. The other three do not
concern a secret: the identifier of a node is public, and a renewed or replaced session is overwritten
with the new key in the same call.

## Scope

The figures are those of the host. The vehicle programme measures the coverage of its integration on the
Cortex-A53 or the Cortex-M7, and qualifies the compiler and gcov for this use (ISO 26262-8, clause 11).
