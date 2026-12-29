# Architecture: norxs zonal-zero-trust-authenticator

**Document ID:** ZZTA-ARCH-001
**Revision:** 2.1.6
**Date:** 2026-12-29
**Project:** zonal-zero-trust-authenticator v2.1.6
**(c) 2026 norxs Technology LLC. All rights reserved.**

## 1. Design Principles

| Principle | How it is done | Check |
|---|---|---|
| No heap | All data in `std::array` with sizes fixed at compile time | `scripts/autosar_scan.sh`, CI |
| No exceptions, no RTTI | Results are status codes; every function that returns one is `[[nodiscard]]` | compiler warning, CI scan |
| No dependency on OS or hardware | Cryptography behind `CryptoPlatformInterface`, SOME/IP behind `SomeIpAdaptor`, time as a parameter | builds for host, Cortex-A53, Cortex-M7 |
| Bounded loops | Every loop is a `for` loop with a limit that is fixed before it starts | `scripts/autosar_scan.sh`, clang-tidy (`bugprone-infinite-loop`), CI |
| Erasure of secrets | Key and nonce are overwritten through `volatile` pointers at the end of a session and of a handshake, also in local copies and by the destructors | tests in `ErasureTest` |
| Nothing from the network is trusted before the signature | Frames that are not authenticated can start or spoil a handshake; they cannot end a session, take a slot or lock a node out | tests in `SomeIpAdaptorTest` |

Comparisons of identifiers run over the full length without early exit. Identifiers and
public keys are not secret; the comparison that matters for THREAT-05 is the one inside
the signature check, which belongs to the crypto provider of the integration.

## 2. Modules

### 2.1 CryptoPlatformInterface

| Function | Purpose |
|---|---|
| `GenerateRandomNonce(Nonce&)` | 256-bit random number |
| `ComputeSha256(data, length, Sha256Digest&)` | SHA-256, FIPS 180-4 |
| `VerifyEccSignature(digest, signature, public_key)` | ECDSA P-256 |
| `DeriveSessionKey(nonce, client_id, SessionKey&)` | HKDF-SHA-256, RFC 5869 |

`SoftwareCryptoProvider` implements the interface for the tests. SHA-256 and HKDF are
complete and tested against published or independently computed values. The random
numbers come from a 32-bit LFSR and the "signature" is a hash with a constant that is in
the source code, so neither gives any security. With `ZZTA_PRODUCTION_BUILD=ON` the class
is not declared and its source file is not part of the library; CI builds this variant
and checks that the library does not contain the mock.

### 2.2 SpdmProtocolEngine

One instance runs the handshake of one node.

```
                 ProcessAuthRequest()                 ProcessAuthResponse()
                 known node, new challenge            signature valid
 kUnauthenticated ───────────────► kChallengeSent ───────────────► kAuthenticated
        ▲                          │   ▲   │                             │
        │                          └───┘   │ wrong identifier,           │ Revoke()
        │              same node repeats   │ signature invalid,          │
        │              its request: the    │ crypto error                │
        │              challenge stays     ▼                             │
        └──────────────────────────── kRevoked ◄─────────────────────────┘
                   Reset()
```

`ProcessAuthRequest()` checks the state, the version and the peer table, in this order,
before it asks for a random number. `ProcessAuthResponse()` checks that the identifier is
that of the request, computes `SHA-256(nonce ∥ client_id)`, verifies the signature with
the public key of the peer table and derives the session key.

The peer table is passed by the integration:

```cpp
struct KnownPeerEntry {
    ClientId     client_id;   // 8 bytes
    EccPublicKey public_key;  // 33 bytes, compressed P-256 point
};
```

### 2.3 TokenLifecycleManager

Holds up to `kMaxActiveSessions` (8) sessions and the order in which they were registered.

- `RegisterToken()` refuses an all-zero identifier and a client that is locked out. A
  client that already has a slot keeps it: its session is renewed in place and its anomaly
  count stays. Otherwise a free slot is used, first one without a history. When all slots
  hold live sessions, the session that was registered first ends, with callback. When
  every slot is locked out, the result is `kTableFull`.
- `ValidateToken()` returns the key of a live session. A session older than
  `kTokenLifetimeMs` (30 s) ends here as well, so an expired key is never returned even
  when the timer is late.
- `EvaluateTokenExpiry()` ends all sessions that are too old. The age is computed in
  unsigned arithmetic; a clock that runs backwards ends the sessions.
- `RevokeToken(client_id, is_anomaly)` ends a session at once. With `is_anomaly` it counts;
  at `kMaxAnomalyCount` (3) the client is locked out until the next power cycle. An
  all-zero identifier marks an empty slot and belongs to no client: the result is
  `kNotFound`, and nothing is counted.

### 2.4 SomeIpAdaptor

Connects the modules to a SOME/IP stack. It owns eight engines and one
`TokenLifecycleManager`.

| Hook | Behavior |
|---|---|
| `OnPeerOffered()` | Gives a slot to a node of the peer table. A repeated offer changes nothing, except that a node whose session was revoked may start again |
| `OnAuthRequest()` | Checks the length, finds the slot, starts or repeats the handshake and sends the challenge. During a session it starts a renewal; the session stays valid |
| `OnAuthResponse()` | Refuses a response without a pending challenge. A response that does not verify uses the challenge up; the node can ask for a new one at once. A valid one registers the session |
| `OnSessionTick()` | Calls `EvaluateTokenExpiry()`; every 15 s or faster |
| `IsSessionActive()` | Answers for every application frame whether the sender has a live session, and returns the key |
| `RevokeSession()` | Ends a session, for example after a report of an intrusion detection system |
| `GetFailedHandshakeCount()` | Number of refused or unrequested responses, for an intrusion detection system |

The frame passes only when `IsSessionActive()` returns `kOk`. The stack of the
integration has to call it; the adaptor does not see the application frames.

## 3. Frames

Service ID `0xF0CA`, payload after the SOME/IP header. The length has to match exactly.

| Method | Direction | Content | Length |
|---|---|---|---|
| `0x0001` request | node → gateway | client_id (8), version (4) = `01 10 00 00` | 12 |
| `0x0002` challenge | gateway → node | nonce (32) | 32 |
| `0x0003` response | node → gateway | client_id (8), signature r ∥ s (64) | 72 |

The names follow SPDM, the frames do not: this is not the message format of DSP0274.

## 4. Cryptography

```
digest       = SHA-256(nonce[32] ∥ client_id[8])
signature    = ECDSA-P256(private key of the node, digest)

IKM          = nonce[32] ∥ client_id[8]
Salt         = master secret[32], shared by gateway and nodes
Info         = "zzta-session-v1"  (15 bytes)
PRK          = HMAC-SHA-256(Salt, IKM)
session key  = HMAC-SHA-256(PRK, Info ∥ 0x01)
```

- The nonce binds the signature to one handshake, the identifier binds it to one node.
- Nonce and identifier are sent in clear. The secrecy of the session key rests on the
  master secret. A project that needs forward secrecy adds an ephemeral key exchange.
- The gateway does not sign anything. A node cannot tell the gateway from somebody who
  answers in its place, but that attacker cannot compute the session key without the
  master secret.
- The protection of the payload with the session key (for example AES-256-GCM, with its
  own counter handling) belongs to the integration.

## 5. Memory

Measured with GCC 13.2 for the Cortex-M7, `-Os`:

| Item | Size |
|---|---|
| Code without crypto provider | 2,804 bytes |
| `SomeIpAdaptor` object (8 engines, sessions, slots) | 1,392 bytes |
| of which `TokenLifecycleManager` | 792 bytes, 96 per session slot |
| Peer table | 41 bytes per node |
| Largest stack frame, `OnAuthResponse()` | 176 bytes |
| Largest stack frame of the mock provider, `Sha256Impl()` | 456 bytes |
| Heap | 0 |

CI fails when a function of one of the target builds needs more than 1,024 bytes of stack.

## 6. Assumptions of Use

| ID | Assumption |
|---|---|
| AoU-01 | The integration implements `CryptoPlatformInterface` with a certified random number generator and an ECDSA verification without secret-dependent run time |
| AoU-02 | The peer table is authentic and unchangeable at run time, for example in flash that is covered by secure boot |
| AoU-03 | The master secret is kept in the hardware security engine and is not readable by software |
| AoU-04 | The time base is monotonic; `OnSessionTick()` runs at least every 15 s |
| AoU-05 | All calls come from one thread, or a lock protects them |
| AoU-06 | The transmit and revocation callbacks return quickly and do not call back into the same object |
| AoU-07 | The SOME/IP stack asks `IsSessionActive()` for every frame of a protected service and discards the frame unless the result is `kOk` |
| AoU-08 | The network limits the rate per port and the source addresses per port, so that one node cannot send in the name of another without being noticed |

## 7. Integration Guide

### 7.1 Crypto provider

```cpp
class HsmProvider final : public zzta::CryptoPlatformInterface
{
public:
    zzta::CryptoStatus GenerateRandomNonce(zzta::Nonce& nonce_out) noexcept override;
    zzta::CryptoStatus ComputeSha256(const uint8_t* data, std::size_t data_len,
                                     zzta::Sha256Digest& digest_out) noexcept override;
    zzta::CryptoStatus VerifyEccSignature(const zzta::Sha256Digest& digest,
                                          const zzta::CryptoSignature& signature,
                                          const zzta::EccPublicKey& public_key) noexcept override;
    zzta::CryptoStatus DeriveSessionKey(const zzta::Nonce& session_nonce,
                                        const zzta::ClientId& client_id,
                                        zzta::SessionKey& key_out) noexcept override;
};
```

Every function returns `kOk` only after the hardware has confirmed the result. A timeout
or an error of the hardware is `kHwFault`; the handshake then ends without a session.

### 7.2 Adaptor

```cpp
void SendToNode(const zzta::ClientId& client_id, uint16_t method_id,
                const uint8_t* payload, std::size_t payload_len);
void OnSessionEnd(const zzta::ClientId& client_id);

static HsmProvider         crypto;
static zzta::SomeIpAdaptor gate{crypto, kPeerTable.data(), kPeerTable.size(),
                                &SendToNode, &OnSessionEnd};
```

### 7.3 Receive path

```cpp
void OnFrame(const zzta::ClientId& sender, uint16_t service, uint16_t method,
             const uint8_t* payload, std::size_t length)
{
    if (service == zzta::kSomeIpZztaServiceId)
    {
        if (method == zzta::kSomeIpMethodIdAuthRequest)
        {
            static_cast<void>(gate.OnAuthRequest(payload, length));
        }
        else if (method == zzta::kSomeIpMethodIdAuthResponse)
        {
            static_cast<void>(gate.OnAuthResponse(payload, length, NowMs()));
        }
        return;
    }

    zzta::SessionKey key{};
    if (gate.IsSessionActive(sender, NowMs(), &key) != zzta::AdaptorStatus::kOk)
    {
        return;                         // no live session: discard
    }
    DecryptAndForward(sender, key, payload, length);
}
```

`sender` comes from the network configuration (port, VLAN, address). The decryption with
the key of this sender is what proves that the frame really comes from it.

(c) 2026 norxs Technology LLC
