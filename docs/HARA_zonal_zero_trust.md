# Hazard Analysis and Risk Assessment — norxs zonal-zero-trust-authenticator

**Document ID:** ZZTA-HARA-001
**Revision:** 2.0.0
**Date:** 2026-12-22
**Method:** ISO 26262-3:2018, clause 6
**Related:** ZZTA-TARA-001 · ZZTA-RTM-001
**(c) 2026 norxs Technology LLC. All rights reserved.**

---

## 1. Scope

The component is developed as an element out of context. A hazard analysis needs a vehicle
function, so this document assumes one: a zonal gateway passes sensor data and actuator
commands of a driver assistance function between zone nodes and central computer. The
ratings below hold for this assumption. A vehicle project makes its own analysis and
checks whether the assumed safety goals fit.

| In scope | Out of scope |
|----------|--------------|
| `SomeIpAdaptor`, `SpdmProtocolEngine`, `TokenLifecycleManager` | SOME/IP stack and network |
| Interface to the crypto provider | Crypto provider and its hardware |
| Expiry and revocation of sessions | Protection of the payload |
| | Firmware of the zone nodes |

---

## 2. Hazardous Events

The ASIL follows from Table 4 of ISO 26262-3:2018.

| ID | Malfunction | Hazardous event | S | E | C | ASIL |
|----|-------------|-----------------|---|---|---|------|
| **H-01** | A node without a valid signature gets a session | False sensor data or commands lead to unintended braking or steering at speed | S3 | E4 | C3 | **D** |
| **H-02** | A session does not end after its lifetime | Commands of a node that is no longer trusted are accepted | S2 | E3 | C2 | **A** |
| **H-03** | A real node gets no session, or its session ends too early | The assistance function is lost while driving; the driver takes over | S2 | E4 | C2 | **B** |
| **H-04** | Gateway and node derive different session keys | Frames of one zone are discarded; the function is lost as in H-03, detected at once | S1 | E3 | C2 | **QM** |

Key material that stays in RAM is a matter of confidentiality without a direct hazardous
event. It is treated in the threat analysis (THREAT-04).

---

## 3. Assumed Safety Goals

| ID | Safety goal | ASIL | Source |
|----|-------------|------|--------|
| **SG-01** | A node shall get a session only after its signature over the current challenge was verified | D | H-01 |
| **SG-02** | A session shall not be usable after `kTokenLifetimeMs` (30 s) | A | H-02 |
| **SG-03** | Frames that are not authenticated shall not end or prevent the session of another node | B | H-03 |

---

## 4. Functional Safety Requirements

| ID | Requirement | Goal | Verified by |
|----|-------------|------|-------------|
| **FSR-01** | `kAuthenticated` shall be entered only in `ProcessAuthResponse()` after `VerifyEccSignature()` returned `kOk` | SG-01 | `SpdmProtocolEngineTest.FullHandshake_TransitionsToAuthenticated`, `ProcessAuthResponse_InvalidSignature_Revoked`, `ProcessAuthResponse_WrongClientId_Revoked`, `ProcessAuthResponse_FromUnauthenticated_InvalidState` |
| **FSR-02** | The signed digest shall contain a random number that is new for each handshake | SG-01 | `SomeIpAdaptorTest.ResponseCannotBeReplayed` |
| **FSR-03** | An error of the crypto provider shall end the handshake without a session | SG-01 | `FaultInjectionTest.RngFault_ProcessAuthRequest_ReturnsCryptoError`, `Sha256Fault_ProcessAuthResponse_ReturnsCryptoError` |
| **FSR-04** | `ValidateToken()` shall refuse a session older than `kTokenLifetimeMs`, independently of the periodic scan | SG-02 | `TokenLifecycleManagerTest.ValidateToken_Expired_LazyRevoke`, `ClockRunningBackwards_EndsTheSession` |
| **FSR-05** | The integration shall call `EvaluateTokenExpiry()` at least every 15 s | SG-02 | integration test of the project |
| **FSR-06** | A failed or unrequested response shall not change a live session or the anomaly count | SG-03 | `SomeIpAdaptorTest.ForgedResponses_DoNotEndASession`, `ForgedHandshakes_DoNotEndASessionOrLockTheNodeOut` |
| **FSR-07** | Only nodes of the peer table shall get a slot | SG-03 | `SomeIpAdaptorTest.InventedOffers_DoNotTakeTheSlots` |
| **FSR-08** | A node shall be able to renew its session without a gap | SG-03 | `SomeIpAdaptorTest.Renewal_HasNoGapAndANewKey`, `ExpiredNode_AuthenticatesAgainWithoutANewOffer` |

The loss of a session has to be a known state of the vehicle function: the integration
reports it through the revocation callback, and the function degrades in a defined way.

---

## 5. Freedom from Interference

The modules have no global mutable data and no shared static variables. They communicate
through function arguments and return codes. Separation in memory (MMU on the Cortex-A53,
MPU on the Cortex-M7) and in time is a matter of the integration.

---

*(c) 2026 norxs Technology LLC. All rights reserved.*
