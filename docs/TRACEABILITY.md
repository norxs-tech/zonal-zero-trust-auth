# Traceability: norxs zonal-zero-trust-authenticator

**Document ID:** ZZTA-RTM-001
**Revision:** 2.1.6
**Date:** 2026-12-29
**Project:** zonal-zero-trust-authenticator v2.1.6
**Related:** ZZTA-TARA-001 · ZZTA-HARA-001 · ZZTA-VTR-001
**(c) 2026 norxs Technology LLC. All rights reserved.**

## 1. Threat → Code → Test

All tests are in `tests/test_zzta_core.cpp`.

| Threat | Requirements | Code | Tests |
|--------|--------------|------|-------|
| **THREAT-01** replay | CR-01, CR-02 | `ProcessAuthRequest()`, `ComputeChallengeDigest()` | `SomeIpAdaptorTest.ResponseCannotBeReplayed` · `SoftwareCryptoProviderTest.GenerateRandomNonce_TwoCallsDiffer` · `SpdmProtocolEngineTest.GetPendingChallenge_IsNonZero` |
| **THREAT-02** forged signature | CR-03 | `ProcessAuthResponse()` | `SpdmProtocolEngineTest.ProcessAuthResponse_InvalidSignature_Revoked` · `SomeIpAdaptorTest.OnAuthResponse_BadSignature_ProtocolError` · `SoftwareCryptoProviderTest.VerifyEccSignature_BitFlipReturnsFailed` · `VerifyEccSignature_WrongKeyReturnsFailed` |
| **THREAT-03** order of frames | CR-03 | state checks in `SpdmProtocolEngine` | `SpdmProtocolEngineTest.ProcessAuthResponse_FromUnauthenticated_InvalidState` · `ProcessAuthRequest_InChallengeSent_OtherPeer_ReturnsInvalidState` · `ProcessAuthRequest_AfterRevoke_ReturnsInvalidState` · `ProcessAuthRequest_WhenAuthenticated_ReturnsAlreadyAuthenticated` · `FaultInjectionTest.ProcessAuthResponse_WithoutRequest_InvalidState` |
| **THREAT-04** residual key material | CR-06 | `ZeroSlotSecrets()`, `SanitiseSecretMaterial()`, `ZeroToken()` | `FaultInjectionTest.KeyZeroedAfterRevoke_NotReturnedByValidate` · all tests of the group `ErasureTest` · `SpdmProtocolEngineTest.RevokeAndResetEraseTheChallenge` |
| **THREAT-06** use of a stolen key | CR-04, CR-05 | `ValidateToken()`, `EvaluateTokenExpiry()`, `DeriveSessionKey()` | `TokenLifecycleManagerTest.ValidateToken_Expired_LazyRevoke` · `EvaluateTokenExpiry_ExpiresStale` · `EvaluateTokenExpiry_DoesNotExpireYoung` · `EvaluateTokenExpiry_MultiToken_OnlyExpiresStale` · `ClockRunningBackwards_EndsTheSession` · `SomeIpAdaptorTest.OnSessionTick_ExpiresSession` · `Renewal_HasNoGapAndANewKey` · `SoftwareCryptoProviderTest.DeriveSessionKey_MatchesIndependentHkdf` |
| **THREAT-07** prediction of the nonce | CR-09 | `ProcessAuthRequest()` | `SpdmProtocolEngineTest.ProcessAuthRequest_UnknownPeer_ReturnsSignatureInvalid` · `ProcessAuthRequest_WrongVersion_ReturnsVersionMismatch` · `ProcessAuthRequest_Repeated_KeepsTheChallenge` · `NullPeerTable_RejectsAllPeers` |
| **THREAT-08** denial of service | CR-07, CR-08, CR-10 | `OnPeerOffered()`, `OnAuthResponse()`, `RevokeToken()` | `SomeIpAdaptorTest.InventedOffers_DoNotTakeTheSlots` · `ForgedResponses_DoNotEndASession` · `ForgedHandshakes_DoNotEndASessionOrLockTheNodeOut` · `LostChallenge_RequestCanBeRepeated` · `ReportedAnomalies_LockTheNodeOut` · `TokenLifecycleManagerTest.AnomalyLockout_AfterMaxAnomaly` · `AnomalyLockout_NonAnomalyDoesNotLockOut` · `AnomalyCount_StaysWithTheClient` · `AnomalyCount_DoesNotMoveToAnotherClient` |
| **THREAT-09** full table | CR-04 | `RegisterToken()` | `TokenLifecycleManagerTest.TableFull_OldestSessionIsEvicted` · `AllSlotsLockedOut_ReturnsTableFull` · `RegisterToken_Duplicate_RefreshesSession` |
| **THREAT-10** other identity | CR-02, CR-05 | `ProcessAuthResponse()`, `DeriveSessionKey()` | `SpdmProtocolEngineTest.ProcessAuthResponse_WrongClientId_Revoked` · `FullHandshake_SessionKeyBoundToClientId` · `SoftwareCryptoProviderTest.DeriveSessionKey_DifferentClientIdsDifferentKeys` · `IntegrationTest.SessionKeys_AreUnique` |

THREAT-05, THREAT-11 and THREAT-12 are treated in the integration: with the assumptions
AoU-01 and AoU-03 ([architecture.md](architecture.md), section 6) and the measures in
[TARA.md](TARA.md), section 4.

## 2. Robustness

| Input | Tests |
|-------|-------|
| Frame too short, too long, or null pointer | `SomeIpAdaptorTest.OnAuthRequest_ShortFrame_InvalidFrame` · `OnAuthRequest_NullPayload_InvalidFrame` · `OnAuthResponse_ShortFrame_InvalidFrame` · `OnAuthResponse_NullPayload_InvalidFrame` · `LongFrames_InvalidFrame` |
| Wrong version, unknown sender | `SomeIpAdaptorTest.OnAuthRequest_WrongVersion_ProtocolError` · `OnAuthRequest_UnknownPeer_ReturnsUnknownPeer` · `OnAuthResponse_UnknownPeer_ReturnsUnknownPeer` |
| Missing transmit callback | `SomeIpAdaptorTest.OnAuthRequest_NoTransmitCallback_IsRefused` |
| Identifier of zeros | `SomeIpAdaptorTest.OnPeerOffered_AllZeroId_InvalidParam` · `RevokeSession_AllZeroId_UnknownPeer` · `TokenLifecycleManagerTest.RegisterToken_AllZeroClientId_ReturnsInvalidParam` · `ReportsAboutAZeroId_CostNoSlot` |
| Fault of the crypto provider | `FaultInjectionTest.RngFault_ProcessAuthRequest_ReturnsCryptoError` · `Sha256Fault_ProcessAuthResponse_ReturnsCryptoError` |

## 3. UN R155

UN R155 addresses the management system of the manufacturer and the vehicle type. A
software component cannot comply with it on its own; it can contribute to a mitigation,
here against messages from unauthorized senders. Which entries of Annex 5 a vehicle
project covers with it is decided in the assessment of that project.

(c) 2026 norxs Technology LLC
