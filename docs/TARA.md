# Threat Analysis and Risk Assessment: norxs zonal-zero-trust-authenticator

**Document ID:** ZZTA-TARA-001
**Revision:** 2.1.6
**Date:** 2026-12-29
**Method:** ISO/SAE 21434:2021, clause 15
**Related:** ZZTA-HARA-001 · ZZTA-RTM-001
**(c) 2026 norxs Technology LLC. All rights reserved.**

## 1. Scope

The analysis covers the component as a generic element: `SomeIpAdaptor`,
`SpdmProtocolEngine`, `TokenLifecycleManager` and `CryptoPlatformInterface`. Vehicle,
network and crypto provider are not known here, so impact and attack feasibility are
qualitative ratings of the authors. A vehicle project repeats the assessment for its own
architecture.

### 1.1 Assets

| ID | Asset | Property |
|----|-------|----------|
| A-01 | Session key | confidentiality |
| A-02 | Challenge nonce | integrity, unpredictability (not confidential, it is sent in clear) |
| A-03 | Private key of a node (stored in the node) | confidentiality |
| A-04 | Peer table with public keys | integrity |
| A-05 | Session table | integrity, availability |
| A-06 | Master secret of the key derivation | confidentiality |
| A-07 | Authentication state | integrity, availability |
| A-08 | Application data behind the gateway | integrity, confidentiality |

### 1.2 Attacker

Can read and send frames on the zonal network, for example through a manipulated node or
a tapped line. Does not have the private keys or the master secret unless a threat says so.

## 2. Threat Scenarios

| ID | Threat | Assets | Impact | Feasibility | Treatment |
|----|--------|--------|--------|-------------|-----------|
| **THREAT-01** | Replay of a recorded response | A-07, A-08 | severe | high | reduce, CM-01 |
| **THREAT-02** | Response with a forged signature | A-07, A-01 | severe | very low | reduce, CM-02 |
| **THREAT-03** | Session without a verified signature through an unexpected order of frames | A-07 | severe | medium | reduce, CM-03 |
| **THREAT-04** | Key material stays in RAM after the end of a session | A-01, A-02 | major | medium | reduce, CM-04 |
| **THREAT-05** | Secrets leak through the run time of a comparison | A-01, A-06 | major | low | transfer to the crypto provider, AoU-01 |
| **THREAT-06** | A stolen session key is used for a long time | A-01, A-08 | severe | medium | reduce, CM-06 |
| **THREAT-07** | Prediction of the nonce from many observed nonces | A-02 | major | very low | reduce, CM-07, AoU-01 |
| **THREAT-08** | Denial of service with forged frames: invented offers take all slots, forged responses end sessions or lock real nodes out | A-05, A-07 | major | high | reduce, CM-08, AoU-08 |
| **THREAT-09** | The session table is full, a real node gets no session | A-05 | major | low | reduce, CM-09 |
| **THREAT-10** | A node with a valid key pair acts in the name of another node | A-07, A-08 | severe | medium | reduce, CM-10 |
| **THREAT-11** | An attacker answers a node in the place of the gateway | A-08 | major | medium | transfer to the integration, see section 4 |
| **THREAT-12** | The master secret becomes known: all session keys can be computed from recorded handshakes | A-01, A-06, A-08 | severe | low | transfer, AoU-03, see section 4 |

## 3. Countermeasures

| ID | Countermeasure | Code |
|----|----------------|------|
| **CM-01** | A new 256-bit random number per handshake is part of the signed digest. A challenge is used once | `ProcessAuthRequest()`, `ComputeChallengeDigest()` |
| **CM-02** | ECDSA P-256 over `SHA-256(nonce ∥ client_id)` with the public key of the peer table | `ProcessAuthResponse()` |
| **CM-03** | Every operation checks the state first. `kAuthenticated` is entered in one place, after the signature check returned `kOk` | `SpdmProtocolEngine` |
| **CM-04** | Key and nonce are overwritten through `volatile` pointers when a session or a handshake ends and when the objects are destroyed, in the table and in local copies | `ZeroSlotSecrets()`, `SanitiseSecretMaterial()`, `ZeroToken()` |
| **CM-06** | A session lives 30 s; the check runs at every use and in the periodic scan. Activity does not extend the lifetime | `ValidateToken()`, `EvaluateTokenExpiry()` |
| **CM-07** | Unknown identifiers and wrong versions get no nonce. A repeated request gets the pending nonce again | `ProcessAuthRequest()` |
| **CM-08** | Slots are given to nodes of the peer table only. Frames that are not authenticated never end a session. Failed handshakes are counted for diagnosis and do not lock a node out; a lockout needs three anomalies reported by the integration | `OnPeerOffered()`, `OnAuthResponse()`, `RevokeToken()` |
| **CM-09** | Each client has one slot. With a full table the oldest session gives way. The number of slots equals the maximum size of the peer table | `RegisterToken()` |
| **CM-10** | The identifier is part of the signed digest and of the key derivation, and the response has to carry the identifier of the request | `ComputeChallengeDigest()`, `DeriveSessionKey()` |

THREAT-05 has no countermeasure of its own number: assumption AoU-01 covers it
([architecture.md](architecture.md), section 6).

## 4. Residual Risk

| Threat | Residual risk |
|--------|---------------|
| THREAT-08 | An attacker on the network can spoil a handshake in progress with a forged response and can repeat this. A live session is not affected, but its renewal can be delayed until it expires. Rate limiting and source filtering in the switch are needed (AoU-08) |
| THREAT-11 | The gateway does not authenticate itself. Without the master secret the attacker cannot compute the session key, so protected payload stays protected. A project that needs mutual authentication adds a signature of the gateway |
| THREAT-12 | There is no forward secrecy. A project that needs it adds an ephemeral key exchange (ECDHE) and signs its public values |
| THREAT-04 | The copy of the key that `IsSessionActive()` returns belongs to the caller, who has to erase it |

## 5. Cybersecurity Goals and Requirements

| Goal | Text | Threats |
|------|------|---------|
| **CG-01** | Only a node that holds a private key of the peer table gets a session | 01, 02, 03, 10 |
| **CG-02** | A session key is valid for one session and at most 30 s | 06 |
| **CG-03** | Key material is erased when the session ends | 04 |
| **CG-04** | Frames that are not authenticated cannot end a session, take a slot or lock a node out | 08, 09 |

| Requirement | Text | Goal |
|-------------|------|------|
| **CR-01** | The challenge shall be a new 256-bit random number per handshake | CG-01 |
| **CR-02** | The signed digest shall be `SHA-256(nonce ∥ client_id)` | CG-01 |
| **CR-03** | The signature shall be verified with ECDSA P-256 and a key of the peer table | CG-01 |
| **CR-04** | A session shall end 30 s after its registration at the latest | CG-02 |
| **CR-05** | The session key shall be derived with HKDF-SHA-256 from nonce and identifier | CG-02 |
| **CR-06** | Key and nonce shall be overwritten before a slot is released | CG-03 |
| **CR-07** | A client shall be locked out after 3 anomalies reported by the integration, until the next power cycle | CG-04 |
| **CR-08** | A failed or unrequested response shall not change a live session or the anomaly count | CG-04 |
| **CR-09** | A random number shall be requested only after version and peer table were checked | CG-01 |
| **CR-10** | An offer with an identifier outside the peer table shall not take a slot | CG-04 |

The tests for each threat are listed in [TRACEABILITY.md](TRACEABILITY.md).

(c) 2026 norxs Technology LLC
