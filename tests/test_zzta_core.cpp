// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        test_zzta_core.cpp
 * @brief       GoogleTest suite for all modules of the library: the software crypto
 *              provider (FIPS 180-4 and HKDF known answers), the protocol engine
 *              (state transitions and refusals), the session table (expiry, lockout,
 *              eviction), the SOME/IP adaptor (including frames that anybody on the
 *              network can send), the version constants, and the erasure of keys and
 *              challenges in the objects and on the stack.
 * @project     zonal-zero-trust-authenticator
 * @standards   AUTOSAR C++14, ISO/SAE 21434, UN R155, ISO 26262 ASIL D
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * @note        Reference implementation, see "Status and limitations" in README.md.
 * =====================================================================================
 */

#include <gtest/gtest.h>

#include "zzta/CryptoPlatformInterface.hpp"
#include "zzta/SpdmProtocolEngine.hpp"
#include "zzta/TokenLifecycleManager.hpp"
#include "zzta/SomeIpAdaptor.hpp"
#include "zzta/ZztaVersion.hpp"

#include <pthread.h>

#include <array>
#include <cstring>
#include <functional>
#include <new>

namespace zzta {
namespace test {

// ─────────────────────────────────────────────────────────────────────────────
// Shared constants
// ─────────────────────────────────────────────────────────────────────────────

static constexpr ClientId kTestClientId{{
    0x01U, 0x02U, 0x03U, 0x04U, 0x05U, 0x06U, 0x07U, 0x08U
}};
static constexpr ClientId kTestClientId2{{
    0x11U, 0x12U, 0x13U, 0x14U, 0x15U, 0x16U, 0x17U, 0x18U
}};
static constexpr ClientId kUnknownClientId{{
    0xDEU, 0xADU, 0xBEU, 0xEFU, 0xCAU, 0xFEU, 0xBAU, 0xBEU
}};
static constexpr EccPublicKey kMockPublicKey{{
    0x02U, 0x6BU, 0x17U, 0xD1U, 0xF2U, 0xE1U, 0x2CU, 0x42U,
    0x47U, 0xF8U, 0xBCU, 0xE6U, 0xE5U, 0x63U, 0xA4U, 0x40U,
    0xF2U, 0x77U, 0x03U, 0x7DU, 0x81U, 0x2DU, 0xEBU, 0x33U,
    0xA0U, 0xF4U, 0xA1U, 0x39U, 0x45U, 0xD8U, 0x98U, 0xC2U, 0x96U
}};
static const KnownPeerEntry kTestPeerTable[kMaxKnownPeers] = {
    { kTestClientId,  kMockPublicKey },
    { kTestClientId2, kMockPublicKey },
};

// ─────────────────────────────────────────────────────────────────────────────
// Shared helpers
// ─────────────────────────────────────────────────────────────────────────────

static SpdmAuthRequest MakeAuthRequest(const ClientId& id)
{
    SpdmAuthRequest req{};
    req.client_id = id;
    req.version   = {{0x01U, 0x10U, 0x00U, 0x00U}};
    return req;
}

static Sha256Digest ChallengeDigest(
    SoftwareCryptoProvider& provider,
    const ClientId&         client_id,
    const Nonce&            nonce)
{
    constexpr std::size_t kMsgLen{kNonceLen + kClientIdLen};
    std::array<uint8_t, kMsgLen> msg{};
    std::memcpy(&msg[0],         nonce.data(),     kNonceLen);
    std::memcpy(&msg[kNonceLen], client_id.data(), kClientIdLen);

    Sha256Digest digest{};
    static_cast<void>(provider.ComputeSha256(msg.data(), kMsgLen, digest));
    return digest;
}

static SpdmAuthResponse MakeValidAuthResponse(
    SoftwareCryptoProvider& provider,
    const ClientId&         client_id,
    const Nonce&            nonce)
{
    const Sha256Digest digest{ChallengeDigest(provider, client_id, nonce)};

    static constexpr std::array<uint8_t, 32U> kSalt{{
        0xA3U,0x7FU,0x92U,0xD1U,0xE4U,0x05U,0xB8U,0xC6U,
        0x2AU,0xF3U,0x19U,0x88U,0x4EU,0xD7U,0x60U,0x3BU,
        0x11U,0xFCU,0x22U,0x59U,0x87U,0xAEU,0xD4U,0xC0U,
        0x53U,0x7AU,0xE9U,0xB2U,0x6EU,0x14U,0xF8U,0x9DU
    }};
    std::array<uint8_t, 64U> combined{};
    std::memcpy(&combined[0],  digest.data(), 32U);
    std::memcpy(&combined[32], kSalt.data(),  32U);
    Sha256Digest r_part{};
    static_cast<void>(provider.ComputeSha256(combined.data(), 64U, r_part));
    std::memcpy(&combined[0],  kSalt.data(),  32U);
    std::memcpy(&combined[32], digest.data(), 32U);
    Sha256Digest s_part{};
    static_cast<void>(provider.ComputeSha256(combined.data(), 64U, s_part));

    SpdmAuthResponse resp{};
    resp.client_id = client_id;
    std::memcpy(&resp.signature[0],  r_part.data(), 32U);
    std::memcpy(&resp.signature[32], s_part.data(), 32U);
    return resp;
}

static SpdmStatus DoFullHandshake(
    SpdmProtocolEngine&     engine,
    SoftwareCryptoProvider& provider,
    const ClientId&         client_id,
    SpdmSessionToken&       token_out)
{
    const SpdmStatus s{engine.ProcessAuthRequest(MakeAuthRequest(client_id))};
    if (s != SpdmStatus::kOk) { return s; }
    const SpdmAuthResponse resp{MakeValidAuthResponse(
        provider, client_id, engine.GetPendingChallenge())};
    return engine.ProcessAuthResponse(resp, token_out);
}

// ─────────────────────────────────────────────────────────────────────────────
// Access to private members, for faults that no caller can cause. The arguments of an
// explicit instantiation are exempt from access control (C++14, [temp.explicit]).
// ─────────────────────────────────────────────────────────────────────────────
template <typename Tag, typename Tag::Type member>
struct ExposeMember {
    friend typename Tag::Type MemberOf(Tag) noexcept { return member; }
};

struct SessionTable {
    using Type = std::array<TokenSlot,kMaxActiveSessions> TokenLifecycleManager::*;
    friend Type MemberOf(SessionTable) noexcept;
};
template struct ExposeMember<SessionTable,&TokenLifecycleManager::session_table_>;

struct SlotRecords {
    using Type = std::array<ZoneSlotRecord,kMaxZoneSlots> SomeIpAdaptor::*;
    friend Type MemberOf(SlotRecords) noexcept;
};
template struct ExposeMember<SlotRecords,&SomeIpAdaptor::slot_records_>;

struct Sessions {
    using Type = TokenLifecycleManager SomeIpAdaptor::*;
    friend Type MemberOf(Sessions) noexcept;
};
template struct ExposeMember<Sessions,&SomeIpAdaptor::tlm_>;

struct FailedHandshakes {
    using Type = uint32_t SomeIpAdaptor::*;
    friend Type MemberOf(FailedHandshakes) noexcept;
};
template struct ExposeMember<FailedHandshakes,&SomeIpAdaptor::failed_handshakes_>;

static std::array<TokenSlot,kMaxActiveSessions>& SessionTableOf(TokenLifecycleManager& manager) {
    return std::mem_fn(MemberOf(SessionTable{}))(manager);
}
static std::array<ZoneSlotRecord,kMaxZoneSlots>& SlotRecordsOf(SomeIpAdaptor& adaptor) {
    return std::mem_fn(MemberOf(SlotRecords{}))(adaptor);
}
static TokenLifecycleManager& SessionsOf(SomeIpAdaptor& adaptor) {
    return std::mem_fn(MemberOf(Sessions{}))(adaptor);
}
static uint32_t& FailedHandshakesOf(SomeIpAdaptor& adaptor) {
    return std::mem_fn(MemberOf(FailedHandshakes{}))(adaptor);
}

// ─────────────────────────────────────────────────────────────────────────────
// 1. SoftwareCryptoProvider
// ─────────────────────────────────────────────────────────────────────────────
class SoftwareCryptoProviderTest : public ::testing::Test {
protected:
    SoftwareCryptoProvider provider_{0xDEADBEEFU};
};

TEST_F(SoftwareCryptoProviderTest, GenerateRandomNonce_ReturnsOk) {
    Nonce n{}; EXPECT_EQ(provider_.GenerateRandomNonce(n), CryptoStatus::kOk);
}
TEST_F(SoftwareCryptoProviderTest, GenerateRandomNonce_NonceIsNonZero) {
    Nonce n{}; n.fill(0U); static_cast<void>(provider_.GenerateRandomNonce(n));
    uint8_t acc{0U}; for (const uint8_t b : n) acc = static_cast<uint8_t>(acc|b);
    EXPECT_NE(acc, 0U);
}
TEST_F(SoftwareCryptoProviderTest, GenerateRandomNonce_TwoCallsDiffer) {
    Nonce a{}, b{};
    static_cast<void>(provider_.GenerateRandomNonce(a));
    static_cast<void>(provider_.GenerateRandomNonce(b));
    EXPECT_NE(a, b);
}
TEST_F(SoftwareCryptoProviderTest, GenerateRandomNonce_SeedZeroStillGivesNumbers) {
    // A shift register that starts with 0 would stay at 0.
    SoftwareCryptoProvider zero{0U}; Nonce n{}; n.fill(0U);
    ASSERT_EQ(zero.GenerateRandomNonce(n),CryptoStatus::kOk);
    EXPECT_NE(n,Nonce{});
}
TEST_F(SoftwareCryptoProviderTest, GenerateRandomNonce_FollowsTheShiftRegister) {
    // Calculated by hand with the mask 0xB4000000. A register that starts with 2 is one step behind.
    static constexpr std::array<uint32_t,9U> kRegister{{
        0x00000001U,0xB4000000U,0x5A000000U,0x2D000000U,0x16800000U,
        0x0B400000U,0x05A00000U,0x02D00000U,0x01680000U
    }};
    for (uint32_t seed{1U};seed<=2U;++seed) {
        SoftwareCryptoProvider provider{seed}; Nonce n{};
        ASSERT_EQ(provider.GenerateRandomNonce(n),CryptoStatus::kOk);
        EXPECT_EQ(std::memcmp(n.data(),&kRegister[2U-seed],n.size()),0) << seed;
    }
}
TEST_F(SoftwareCryptoProviderTest, ComputeSha256_NullReturnsInvalidParam) {
    Sha256Digest d{}; EXPECT_EQ(provider_.ComputeSha256(nullptr,4U,d),CryptoStatus::kInvalidParam);
}
TEST_F(SoftwareCryptoProviderTest, ComputeSha256_ZeroLenReturnsInvalidParam) {
    static constexpr uint8_t kB[1]{0U}; Sha256Digest d{};
    EXPECT_EQ(provider_.ComputeSha256(kB,0U,d),CryptoStatus::kInvalidParam);
}
TEST_F(SoftwareCryptoProviderTest, ComputeSha256_FIPS180_4_KAT_ABC) {
    static constexpr uint8_t kAbc[]{0x61U,0x62U,0x63U};
    static constexpr Sha256Digest kExpected{{
        0xBAU,0x78U,0x16U,0xBFU,0x8FU,0x01U,0xCFU,0xEAU,
        0x41U,0x41U,0x40U,0xDEU,0x5DU,0xAEU,0x22U,0x23U,
        0xB0U,0x03U,0x61U,0xA3U,0x96U,0x17U,0x7AU,0x9CU,
        0xB4U,0x10U,0xFFU,0x61U,0xF2U,0x00U,0x15U,0xADU}};
    Sha256Digest d{};
    ASSERT_EQ(provider_.ComputeSha256(kAbc,3U,d),CryptoStatus::kOk);
    EXPECT_EQ(d, kExpected);
}
TEST_F(SoftwareCryptoProviderTest, ComputeSha256_FIPS180_4_KAT_TwoBlocks) {
    // 56 bytes: the padding needs a second block.
    const char* const kMsg{"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"};
    static constexpr Sha256Digest kExpected{{
        0x24U,0x8DU,0x6AU,0x61U,0xD2U,0x06U,0x38U,0xB8U,
        0xE5U,0xC0U,0x26U,0x93U,0x0CU,0x3EU,0x60U,0x39U,
        0xA3U,0x3CU,0xE4U,0x59U,0x64U,0xFFU,0x21U,0x67U,
        0xF6U,0xECU,0xEDU,0xD4U,0x19U,0xDBU,0x06U,0xC1U}};
    std::array<uint8_t,56U> data{};
    std::memcpy(data.data(),kMsg,data.size());
    Sha256Digest d{};
    ASSERT_EQ(provider_.ComputeSha256(data.data(),data.size(),d),CryptoStatus::kOk);
    EXPECT_EQ(d, kExpected);
}
TEST_F(SoftwareCryptoProviderTest, DeriveSessionKey_MatchesIndependentHkdf) {
    // Expected value computed with Python hashlib/hmac: HKDF-SHA-256 (RFC 5869) with the
    // salt of the mock, IKM = nonce 00..1F followed by client id 01..08, info "zzta-session-v1".
    static constexpr SessionKey kExpected{{
        0x51U,0xAAU,0x0BU,0x52U,0x44U,0xE1U,0x24U,0xE7U,
        0x83U,0x52U,0x57U,0x96U,0xC7U,0x5AU,0x43U,0xA7U,
        0xDAU,0xCAU,0x26U,0xA2U,0x61U,0xA9U,0xC5U,0xFEU,
        0xF5U,0x1FU,0x76U,0x6BU,0xD6U,0x18U,0xF3U,0x56U}};
    Nonce n{};
    for (std::size_t i{0U}; i < n.size(); ++i) { n[i] = static_cast<uint8_t>(i); }
    SessionKey k{};
    ASSERT_EQ(provider_.DeriveSessionKey(n,kTestClientId,k),CryptoStatus::kOk);
    EXPECT_EQ(k, kExpected);
}
TEST_F(SoftwareCryptoProviderTest, ComputeSha256_MultiBlock_64Bytes) {
    std::array<uint8_t,64U> data{}; data.fill(0x41U);
    Sha256Digest d{};
    EXPECT_EQ(provider_.ComputeSha256(data.data(),data.size(),d),CryptoStatus::kOk);
    uint8_t acc{0U}; for (const uint8_t b:d) acc=static_cast<uint8_t>(acc|b);
    EXPECT_NE(acc,0U);
}
TEST_F(SoftwareCryptoProviderTest, ComputeSha256_Deterministic) {
    static constexpr uint8_t kD[]{0xDEU,0xADU,0xBEU,0xEFU};
    Sha256Digest d1{},d2{};
    static_cast<void>(provider_.ComputeSha256(kD,4U,d1));
    static_cast<void>(provider_.ComputeSha256(kD,4U,d2));
    EXPECT_EQ(d1,d2);
}
TEST_F(SoftwareCryptoProviderTest, VerifyEccSignature_ValidReturnsOk) {
    Nonce nonce{}; static_cast<void>(provider_.GenerateRandomNonce(nonce));
    const SpdmAuthResponse resp{MakeValidAuthResponse(provider_,kTestClientId,nonce)};
    const Sha256Digest dig{ChallengeDigest(provider_,kTestClientId,nonce)};
    EXPECT_EQ(provider_.VerifyEccSignature(dig,resp.signature,kMockPublicKey),CryptoStatus::kOk);
}
TEST_F(SoftwareCryptoProviderTest, VerifyEccSignature_WrongKeyReturnsFailed) {
    // The signature is right. One other bit in any byte of the key is enough.
    Nonce nonce{}; static_cast<void>(provider_.GenerateRandomNonce(nonce));
    const SpdmAuthResponse resp{MakeValidAuthResponse(provider_,kTestClientId,nonce)};
    const Sha256Digest dig{ChallengeDigest(provider_,kTestClientId,nonce)};
    for (std::size_t i{0U};i<kEccPublicKeyLen;++i) {
        EccPublicKey key{kMockPublicKey}; key[i]=static_cast<uint8_t>(key[i]^0x01U);
        EXPECT_EQ(provider_.VerifyEccSignature(dig,resp.signature,key),CryptoStatus::kVerifyFailed) << i;
    }
}
TEST_F(SoftwareCryptoProviderTest, VerifyEccSignature_BitFlipReturnsFailed) {
    Nonce nonce{}; static_cast<void>(provider_.GenerateRandomNonce(nonce));
    const SpdmAuthResponse resp{MakeValidAuthResponse(provider_,kTestClientId,nonce)};
    const Sha256Digest dig{ChallengeDigest(provider_,kTestClientId,nonce)};
    for (std::size_t i{0U};i<resp.signature.size();++i) {
        CryptoSignature sig{resp.signature}; sig[i]=static_cast<uint8_t>(sig[i]^0x01U);
        EXPECT_EQ(provider_.VerifyEccSignature(dig,sig,kMockPublicKey),CryptoStatus::kVerifyFailed) << i;
    }
}
TEST_F(SoftwareCryptoProviderTest, DeriveSessionKey_ReturnsOk) {
    Nonce n{}; static_cast<void>(provider_.GenerateRandomNonce(n));
    SessionKey k{}; EXPECT_EQ(provider_.DeriveSessionKey(n,kTestClientId,k),CryptoStatus::kOk);
}
TEST_F(SoftwareCryptoProviderTest, DeriveSessionKey_NonZeroOutput) {
    Nonce n{}; n.fill(0xA5U); SessionKey k{};
    static_cast<void>(provider_.DeriveSessionKey(n,kTestClientId,k));
    uint8_t acc{0U}; for (const uint8_t b:k) acc=static_cast<uint8_t>(acc|b);
    EXPECT_NE(acc,0U);
}
TEST_F(SoftwareCryptoProviderTest, DeriveSessionKey_DifferentNoncesDifferentKeys) {
    Nonce n1{},n2{};
    static_cast<void>(provider_.GenerateRandomNonce(n1));
    static_cast<void>(provider_.GenerateRandomNonce(n2));
    SessionKey k1{},k2{};
    static_cast<void>(provider_.DeriveSessionKey(n1,kTestClientId,k1));
    static_cast<void>(provider_.DeriveSessionKey(n2,kTestClientId,k2));
    EXPECT_NE(k1,k2);
}
TEST_F(SoftwareCryptoProviderTest, DeriveSessionKey_DifferentClientIdsDifferentKeys) {
    Nonce n{}; n.fill(0x5AU);
    SessionKey k1{},k2{};
    static_cast<void>(provider_.DeriveSessionKey(n,kTestClientId,k1));
    static_cast<void>(provider_.DeriveSessionKey(n,kTestClientId2,k2));
    EXPECT_NE(k1,k2);
}
TEST_F(SoftwareCryptoProviderTest, DeriveSessionKey_Deterministic) {
    Nonce n{}; n.fill(0xA5U);
    SessionKey k1{},k2{};
    static_cast<void>(provider_.DeriveSessionKey(n,kTestClientId,k1));
    static_cast<void>(provider_.DeriveSessionKey(n,kTestClientId,k2));
    EXPECT_EQ(k1,k2);
}

// ─────────────────────────────────────────────────────────────────────────────
// 2. SpdmProtocolEngine
// ─────────────────────────────────────────────────────────────────────────────
class SpdmProtocolEngineTest : public ::testing::Test {
protected:
    SoftwareCryptoProvider provider_{0xDEADBEEFU};
    SpdmProtocolEngine     engine_{provider_, kTestPeerTable, 2U};
};

TEST_F(SpdmProtocolEngineTest, InitialState_IsUnauthenticated) {
    EXPECT_EQ(engine_.GetState(),SpdmProtocolEngine::State::kUnauthenticated);
}
TEST_F(SpdmProtocolEngineTest, ProcessAuthRequest_ValidRequest_TransitionToChallengeSent) {
    EXPECT_EQ(engine_.ProcessAuthRequest(MakeAuthRequest(kTestClientId)),SpdmStatus::kOk);
    EXPECT_EQ(engine_.GetState(),SpdmProtocolEngine::State::kChallengeSent);
}
TEST_F(SpdmProtocolEngineTest, ProcessAuthRequest_WrongVersion_ReturnsVersionMismatch) {
    SpdmAuthRequest req{MakeAuthRequest(kTestClientId)};
    req.version={{0x02U,0x00U,0x00U,0x00U}};
    EXPECT_EQ(engine_.ProcessAuthRequest(req),SpdmStatus::kVersionMismatch);
    EXPECT_EQ(engine_.GetState(),SpdmProtocolEngine::State::kUnauthenticated);
}
TEST_F(SpdmProtocolEngineTest, ProcessAuthRequest_UnknownPeer_ReturnsSignatureInvalid) {
    EXPECT_EQ(engine_.ProcessAuthRequest(MakeAuthRequest(kUnknownClientId)),SpdmStatus::kSignatureInvalid);
}
TEST_F(SpdmProtocolEngineTest, ProcessAuthRequest_InChallengeSent_OtherPeer_ReturnsInvalidState) {
    ASSERT_EQ(engine_.ProcessAuthRequest(MakeAuthRequest(kTestClientId)),SpdmStatus::kOk);
    const Nonce pending{engine_.GetPendingChallenge()};
    EXPECT_EQ(engine_.ProcessAuthRequest(MakeAuthRequest(kTestClientId2)),SpdmStatus::kInvalidState);
    EXPECT_EQ(engine_.GetPendingChallenge(),pending);
}
TEST_F(SpdmProtocolEngineTest, ProcessAuthRequest_Repeated_KeepsTheChallenge) {
    ASSERT_EQ(engine_.ProcessAuthRequest(MakeAuthRequest(kTestClientId)),SpdmStatus::kOk);
    const Nonce pending{engine_.GetPendingChallenge()};
    ASSERT_EQ(engine_.ProcessAuthRequest(MakeAuthRequest(kTestClientId)),SpdmStatus::kOk);
    EXPECT_EQ(engine_.GetPendingChallenge(),pending);
    SpdmSessionToken tok{};
    EXPECT_EQ(engine_.ProcessAuthResponse(MakeValidAuthResponse(provider_,kTestClientId,pending),tok),SpdmStatus::kOk);
}
TEST_F(SpdmProtocolEngineTest, ProcessAuthRequest_AfterRevoke_ReturnsInvalidState) {
    engine_.Revoke();
    EXPECT_EQ(engine_.ProcessAuthRequest(MakeAuthRequest(kTestClientId)),SpdmStatus::kInvalidState);
}
TEST_F(SpdmProtocolEngineTest, ProcessAuthRequest_WhenAuthenticated_ReturnsAlreadyAuthenticated) {
    SpdmSessionToken tok{};
    ASSERT_EQ(DoFullHandshake(engine_,provider_,kTestClientId,tok),SpdmStatus::kOk);
    EXPECT_EQ(engine_.ProcessAuthRequest(MakeAuthRequest(kTestClientId)),SpdmStatus::kAlreadyAuthenticated);
}
TEST_F(SpdmProtocolEngineTest, FullHandshake_TransitionsToAuthenticated) {
    SpdmSessionToken tok{};
    EXPECT_EQ(DoFullHandshake(engine_,provider_,kTestClientId,tok),SpdmStatus::kOk);
    EXPECT_EQ(engine_.GetState(),SpdmProtocolEngine::State::kAuthenticated);
}
TEST_F(SpdmProtocolEngineTest, FullHandshake_ProducesNonZeroSessionKey) {
    SpdmSessionToken tok{};
    ASSERT_EQ(DoFullHandshake(engine_,provider_,kTestClientId,tok),SpdmStatus::kOk);
    uint8_t acc{0U}; for (const uint8_t b:tok.session_key) acc=static_cast<uint8_t>(acc|b);
    EXPECT_NE(acc,0U);
}
TEST_F(SpdmProtocolEngineTest, FullHandshake_SessionKeyBoundToClientId) {
    SoftwareCryptoProvider p2{0xDEADBEEFU}; SpdmProtocolEngine e2{p2,kTestPeerTable,2U};
    SpdmSessionToken t1{},t2{};
    ASSERT_EQ(DoFullHandshake(engine_,provider_,kTestClientId, t1),SpdmStatus::kOk);
    ASSERT_EQ(DoFullHandshake(e2,     p2,       kTestClientId2,t2),SpdmStatus::kOk);
    EXPECT_NE(t1.session_key,t2.session_key);
}
TEST_F(SpdmProtocolEngineTest, ProcessAuthResponse_WrongClientId_Revoked) {
    static_cast<void>(engine_.ProcessAuthRequest(MakeAuthRequest(kTestClientId)));
    SpdmAuthResponse resp{MakeValidAuthResponse(provider_,kTestClientId,engine_.GetPendingChallenge())};
    resp.client_id=kUnknownClientId;
    SpdmSessionToken tok{};
    EXPECT_EQ(engine_.ProcessAuthResponse(resp,tok),SpdmStatus::kClientIdMismatch);
    EXPECT_EQ(engine_.GetState(),SpdmProtocolEngine::State::kRevoked);
}
TEST_F(SpdmProtocolEngineTest, ProcessAuthResponse_InvalidSignature_Revoked) {
    static_cast<void>(engine_.ProcessAuthRequest(MakeAuthRequest(kTestClientId)));
    SpdmAuthResponse resp{}; resp.client_id=kTestClientId; resp.signature.fill(0U);
    SpdmSessionToken tok{};
    EXPECT_EQ(engine_.ProcessAuthResponse(resp,tok),SpdmStatus::kSignatureInvalid);
    EXPECT_EQ(engine_.GetState(),SpdmProtocolEngine::State::kRevoked);
}
TEST_F(SpdmProtocolEngineTest, ProcessAuthResponse_FromUnauthenticated_InvalidState) {
    SpdmAuthResponse resp{}; resp.client_id=kTestClientId;
    SpdmSessionToken tok{};
    EXPECT_EQ(engine_.ProcessAuthResponse(resp,tok),SpdmStatus::kInvalidState);
}
TEST_F(SpdmProtocolEngineTest, Revoke_TransitionsToRevoked) {
    engine_.Revoke();
    EXPECT_EQ(engine_.GetState(),SpdmProtocolEngine::State::kRevoked);
}
TEST_F(SpdmProtocolEngineTest, Reset_FromRevoked_ToUnauthenticated) {
    engine_.Revoke(); engine_.Reset();
    EXPECT_EQ(engine_.GetState(),SpdmProtocolEngine::State::kUnauthenticated);
}
TEST_F(SpdmProtocolEngineTest, ResetAllowsReAuthentication) {
    SpdmSessionToken tok{};
    ASSERT_EQ(DoFullHandshake(engine_,provider_,kTestClientId,tok),SpdmStatus::kOk);
    engine_.Revoke(); engine_.Reset();
    EXPECT_EQ(DoFullHandshake(engine_,provider_,kTestClientId,tok),SpdmStatus::kOk);
}
TEST_F(SpdmProtocolEngineTest, GetPendingChallenge_IsNonZero) {
    static_cast<void>(engine_.ProcessAuthRequest(MakeAuthRequest(kTestClientId)));
    const Nonce& n{engine_.GetPendingChallenge()};
    uint8_t acc{0U}; for (const uint8_t b:n) acc=static_cast<uint8_t>(acc|b);
    EXPECT_NE(acc,0U);
}
TEST_F(SpdmProtocolEngineTest, RevokeAndResetEraseTheChallenge) {
    for (void (SpdmProtocolEngine::*const end)() : {&SpdmProtocolEngine::Revoke,&SpdmProtocolEngine::Reset}) {
        engine_.Reset();
        ASSERT_EQ(engine_.ProcessAuthRequest(MakeAuthRequest(kTestClientId)),SpdmStatus::kOk);
        ASSERT_NE(engine_.GetPendingChallenge(),Nonce{});
        (engine_.*end)();
        EXPECT_EQ(engine_.GetPendingChallenge(),Nonce{});
    }
}
TEST_F(SpdmProtocolEngineTest, NullPeerTable_RejectsAllPeers) {
    SpdmProtocolEngine e{provider_,nullptr,2U};
    EXPECT_EQ(e.ProcessAuthRequest(MakeAuthRequest(kTestClientId)),SpdmStatus::kSignatureInvalid);
}
TEST_F(SpdmProtocolEngineTest, PeerBehindTheCount_IsUnknown) {
    SpdmProtocolEngine e{provider_,kTestPeerTable,1U};
    EXPECT_EQ(e.ProcessAuthRequest(MakeAuthRequest(kTestClientId2)),SpdmStatus::kSignatureInvalid);
    EXPECT_EQ(e.ProcessAuthRequest(MakeAuthRequest(kTestClientId)),SpdmStatus::kOk);
}
TEST_F(SpdmProtocolEngineTest, PeerCountAboveTheLimit_IsReducedToTheLimit) {
    std::array<KnownPeerEntry,kMaxKnownPeers+1U> table{};
    for (std::size_t i{0U};i<table.size();++i) { table[i].client_id[0]=static_cast<uint8_t>(i+1U); }
    SpdmProtocolEngine e{provider_,table.data(),table.size()};
    EXPECT_EQ(e.ProcessAuthRequest(MakeAuthRequest(table[kMaxKnownPeers].client_id)),SpdmStatus::kSignatureInvalid);
    EXPECT_EQ(e.ProcessAuthRequest(MakeAuthRequest(table[kMaxKnownPeers-1U].client_id)),SpdmStatus::kOk);
}

// ─────────────────────────────────────────────────────────────────────────────
// 3. TokenLifecycleManager
// ─────────────────────────────────────────────────────────────────────────────
static std::size_t g_revoke_count{0U};
static ClientId    g_last_revoked{};
static void RevCb(const ClientId& id) noexcept { ++g_revoke_count; g_last_revoked=id; }

class TokenLifecycleManagerTest : public ::testing::Test {
protected:
    void SetUp() override { g_revoke_count=0U; g_last_revoked.fill(0U); }
    TokenLifecycleManager tlm_{&RevCb};
    static constexpr uint64_t kNow{1'000'000U};
    static SpdmSessionToken MakeToken(const ClientId& id, uint8_t kb=0x42U) {
        SpdmSessionToken t{}; t.client_id=id; t.session_key.fill(kb); t.session_nonce.fill(0xA5U); return t;
    }
};

TEST_F(TokenLifecycleManagerTest, RegisterToken_Nominal_ReturnsOk) {
    EXPECT_EQ(tlm_.RegisterToken(MakeToken(kTestClientId),kNow),TlmStatus::kOk);
    EXPECT_EQ(tlm_.GetActiveSessionCount(),1U);
}
TEST_F(TokenLifecycleManagerTest, RegisterToken_AllZeroClientId_ReturnsInvalidParam) {
    ClientId z{}; z.fill(0U);
    EXPECT_EQ(tlm_.RegisterToken(MakeToken(z),kNow),TlmStatus::kInvalidParam);
}
TEST_F(TokenLifecycleManagerTest, RegisterToken_Duplicate_RefreshesSession) {
    ASSERT_EQ(tlm_.RegisterToken(MakeToken(kTestClientId,0x11U),kNow),TlmStatus::kOk);
    ASSERT_EQ(tlm_.RegisterToken(MakeToken(kTestClientId,0x22U),kNow+100U),TlmStatus::kOk);
    EXPECT_EQ(tlm_.GetActiveSessionCount(),1U);
    EXPECT_EQ(g_revoke_count,0U);   // renewed, not revoked
    SessionKey k{};
    ASSERT_EQ(tlm_.ValidateToken(kTestClientId,kNow+200U,&k),TlmStatus::kOk);
    EXPECT_EQ(k[0],0x22U);
}
TEST_F(TokenLifecycleManagerTest, ValidateToken_LiveSession_ReturnsOk) {
    static_cast<void>(tlm_.RegisterToken(MakeToken(kTestClientId),kNow));
    EXPECT_EQ(tlm_.ValidateToken(kTestClientId,kNow+1'000U),TlmStatus::kOk);
}
TEST_F(TokenLifecycleManagerTest, ValidateToken_NotRegistered_ReturnsNotFound) {
    EXPECT_EQ(tlm_.ValidateToken(kUnknownClientId,kNow),TlmStatus::kNotFound);
}
TEST_F(TokenLifecycleManagerTest, ValidateToken_ReturnsCorrectKey) {
    const auto tok{MakeToken(kTestClientId,0x77U)};
    static_cast<void>(tlm_.RegisterToken(tok,kNow));
    SessionKey k{}; ASSERT_EQ(tlm_.ValidateToken(kTestClientId,kNow+100U,&k),TlmStatus::kOk);
    EXPECT_EQ(k,tok.session_key);
}
TEST_F(TokenLifecycleManagerTest, ValidateToken_Expired_LazyRevoke) {
    static_cast<void>(tlm_.RegisterToken(MakeToken(kTestClientId),kNow));
    EXPECT_EQ(tlm_.ValidateToken(kTestClientId,kNow+kTokenLifetimeMs+1U),TlmStatus::kNotFound);
    EXPECT_EQ(g_revoke_count,1U);
}
TEST_F(TokenLifecycleManagerTest, ValidateToken_NullKeyOut_DoesNotCrash) {
    static_cast<void>(tlm_.RegisterToken(MakeToken(kTestClientId),kNow));
    EXPECT_EQ(tlm_.ValidateToken(kTestClientId,kNow+500U,nullptr),TlmStatus::kOk);
}
TEST_F(TokenLifecycleManagerTest, EvaluateTokenExpiry_ExpiresStale) {
    static_cast<void>(tlm_.RegisterToken(MakeToken(kTestClientId),kNow));
    tlm_.EvaluateTokenExpiry(kNow+kTokenLifetimeMs+1U);
    EXPECT_EQ(tlm_.GetActiveSessionCount(),0U);
    EXPECT_EQ(g_revoke_count,1U);
}
TEST_F(TokenLifecycleManagerTest, EvaluateTokenExpiry_DoesNotExpireYoung) {
    static_cast<void>(tlm_.RegisterToken(MakeToken(kTestClientId),kNow));
    tlm_.EvaluateTokenExpiry(kNow+kTokenLifetimeMs-1U);
    EXPECT_EQ(tlm_.GetActiveSessionCount(),1U); EXPECT_EQ(g_revoke_count,0U);
}
TEST_F(TokenLifecycleManagerTest, EvaluateTokenExpiry_MultiToken_OnlyExpiresStale) {
    static_cast<void>(tlm_.RegisterToken(MakeToken(kTestClientId), kNow));
    static_cast<void>(tlm_.RegisterToken(MakeToken(kTestClientId2),kNow+kTokenLifetimeMs));
    tlm_.EvaluateTokenExpiry(kNow+kTokenLifetimeMs+1U);
    EXPECT_EQ(tlm_.GetActiveSessionCount(),1U);
}
TEST_F(TokenLifecycleManagerTest, RevokeToken_ValidSession_ReturnsOk) {
    static_cast<void>(tlm_.RegisterToken(MakeToken(kTestClientId),kNow));
    EXPECT_EQ(tlm_.RevokeToken(kTestClientId,false),TlmStatus::kOk);
    EXPECT_EQ(tlm_.GetActiveSessionCount(),0U);
}
TEST_F(TokenLifecycleManagerTest, RevokeToken_NotFound_ReturnsNotFound) {
    EXPECT_EQ(tlm_.RevokeToken(kUnknownClientId,false),TlmStatus::kNotFound);
}
TEST_F(TokenLifecycleManagerTest, RevokeToken_FiresCallback) {
    static_cast<void>(tlm_.RegisterToken(MakeToken(kTestClientId),kNow));
    static_cast<void>(tlm_.RevokeToken(kTestClientId,false));
    EXPECT_EQ(g_revoke_count,1U); EXPECT_EQ(g_last_revoked,kTestClientId);
}
TEST_F(TokenLifecycleManagerTest, AnomalyLockout_AfterMaxAnomaly) {
    for (uint8_t i{0U};i<kMaxAnomalyCount;++i) {
        static_cast<void>(tlm_.RegisterToken(MakeToken(kTestClientId),kNow));
        static_cast<void>(tlm_.RevokeToken(kTestClientId,true));
    }
    EXPECT_TRUE(tlm_.IsLockedOut(kTestClientId));
    EXPECT_EQ(tlm_.RegisterToken(MakeToken(kTestClientId),kNow),TlmStatus::kLockedOut);
}
TEST_F(TokenLifecycleManagerTest, AnomalyLockout_NonAnomalyDoesNotLockOut) {
    for (uint8_t i{0U};i<kMaxAnomalyCount+2U;++i) {
        static_cast<void>(tlm_.RegisterToken(MakeToken(kTestClientId),kNow));
        static_cast<void>(tlm_.RevokeToken(kTestClientId,false));
    }
    EXPECT_FALSE(tlm_.IsLockedOut(kTestClientId));
}
TEST_F(TokenLifecycleManagerTest, AnomalyCount_DoesNotMoveToAnotherClient) {
    // Fill the table, report two anomalies for the first client, then let others take its slot.
    std::array<ClientId,kMaxActiveSessions> ids{};
    for (std::size_t i{0U};i<kMaxActiveSessions;++i) {
        ids[i][0]=static_cast<uint8_t>(i+1U);
        ASSERT_EQ(tlm_.RegisterToken(MakeToken(ids[i]),kNow),TlmStatus::kOk);
    }
    ASSERT_EQ(tlm_.RevokeToken(ids[0],true),TlmStatus::kOk);
    ASSERT_EQ(tlm_.RevokeToken(ids[0],true),TlmStatus::kOk);
    ClientId other{}; other[0]=0xEEU;
    ASSERT_EQ(tlm_.RegisterToken(MakeToken(other),kNow),TlmStatus::kOk);
    ASSERT_EQ(tlm_.RevokeToken(other,true),TlmStatus::kOk);
    EXPECT_FALSE(tlm_.IsLockedOut(other));
}
TEST_F(TokenLifecycleManagerTest, AnomalyCount_StaysWithTheClient) {
    // While other slots are free the count of an absent client is kept.
    ASSERT_EQ(tlm_.RegisterToken(MakeToken(kTestClientId),kNow),TlmStatus::kOk);
    ASSERT_EQ(tlm_.RevokeToken(kTestClientId,true),TlmStatus::kOk);
    ASSERT_EQ(tlm_.RevokeToken(kTestClientId,true),TlmStatus::kOk);
    ASSERT_EQ(tlm_.RegisterToken(MakeToken(kTestClientId2),kNow),TlmStatus::kOk);
    ASSERT_EQ(tlm_.RegisterToken(MakeToken(kTestClientId),kNow),TlmStatus::kOk);
    EXPECT_EQ(tlm_.GetActiveSessionCount(),2U);
    ASSERT_EQ(tlm_.RevokeToken(kTestClientId,true),TlmStatus::kOk);
    EXPECT_TRUE(tlm_.IsLockedOut(kTestClientId));
    EXPECT_FALSE(tlm_.IsLockedOut(kTestClientId2));
}
TEST_F(TokenLifecycleManagerTest, AnomalyCount_StopsAtItsLargestValue) {
    // Without the limit the count of a client that is locked out would start again at 0.
    ASSERT_EQ(tlm_.RegisterToken(MakeToken(kTestClientId),kNow),TlmStatus::kOk);
    const TokenSlot& slot{SessionTableOf(tlm_)[0]};
    for (uint32_t i{1U};i<=300U;++i) {
        ASSERT_EQ(tlm_.RevokeToken(kTestClientId,true),TlmStatus::kOk);
        ASSERT_EQ(slot.anomaly_count,(i<0xFFU) ? i : 0xFFU);
        ASSERT_EQ(tlm_.IsLockedOut(kTestClientId),i>=kMaxAnomalyCount);
    }
}
TEST_F(TokenLifecycleManagerTest, AnomalyCount_IsLostForOneAbsentClientAtMost) {
    // No slot is without a history: a new client takes the first one of the absent clients.
    std::array<ClientId,kMaxActiveSessions> ids{};
    for (std::size_t i{0U};i<kMaxActiveSessions;++i) {
        ids[i][0]=static_cast<uint8_t>(i+1U);
        ASSERT_EQ(tlm_.RegisterToken(MakeToken(ids[i]),kNow),TlmStatus::kOk);
    }
    for (const std::size_t absent : {2U,5U}) {
        ASSERT_EQ(tlm_.RevokeToken(ids[absent],true),TlmStatus::kOk);
        ASSERT_EQ(tlm_.RevokeToken(ids[absent],true),TlmStatus::kOk);
    }
    ClientId other{}; other[0]=0xEEU;
    ASSERT_EQ(tlm_.RegisterToken(MakeToken(other),kNow),TlmStatus::kOk);
    EXPECT_EQ(tlm_.RevokeToken(ids[2],true),TlmStatus::kNotFound);
    ASSERT_EQ(tlm_.RevokeToken(ids[5],true),TlmStatus::kOk);
    EXPECT_TRUE(tlm_.IsLockedOut(ids[5]));
    EXPECT_FALSE(tlm_.IsLockedOut(other));
}
TEST_F(TokenLifecycleManagerTest, ValidateToken_LockedOut_GivesNoKey) {
    SessionKey k{}; k.fill(0xFFU);
    ASSERT_EQ(tlm_.RegisterToken(MakeToken(kTestClientId),kNow),TlmStatus::kOk);
    for (uint8_t i{0U};i<kMaxAnomalyCount;++i) { static_cast<void>(tlm_.RevokeToken(kTestClientId,true)); }
    EXPECT_EQ(tlm_.ValidateToken(kTestClientId,kNow,&k),TlmStatus::kLockedOut);
    EXPECT_EQ(k[0],0xFFU);
}
TEST_F(TokenLifecycleManagerTest, AllSlotsLockedOut_ReturnsTableFull) {
    for (std::size_t i{0U};i<kMaxActiveSessions;++i) {
        ClientId id{}; id[0]=static_cast<uint8_t>(i+1U);
        ASSERT_EQ(tlm_.RegisterToken(MakeToken(id),kNow),TlmStatus::kOk);
        for (uint8_t a{0U};a<kMaxAnomalyCount;++a) { static_cast<void>(tlm_.RevokeToken(id,true)); }
        ASSERT_TRUE(tlm_.IsLockedOut(id));
    }
    EXPECT_EQ(tlm_.RegisterToken(MakeToken(kTestClientId2),kNow),TlmStatus::kTableFull);
}
TEST_F(TokenLifecycleManagerTest, ReportsAboutAZeroId_CostNoSlot) {
    // An empty slot holds an identifier of zeros. A report about it must not lock the slot.
    const ClientId z{};
    for (uint8_t i{0U};i<kMaxAnomalyCount+1U;++i) { EXPECT_EQ(tlm_.RevokeToken(z,true),TlmStatus::kNotFound); }
    EXPECT_EQ(tlm_.RevokeToken(z,false),TlmStatus::kNotFound);
    EXPECT_FALSE(tlm_.IsLockedOut(z));
    EXPECT_EQ(tlm_.ValidateToken(z,kNow),TlmStatus::kNotFound);
    EXPECT_EQ(g_revoke_count,0U);
    for (std::size_t i{0U};i<kMaxActiveSessions;++i) {
        ClientId id{}; id[kClientIdLen-1U]=static_cast<uint8_t>(i+1U); // zeros except for the last byte
        ASSERT_EQ(tlm_.RegisterToken(MakeToken(id),kNow),TlmStatus::kOk);
        EXPECT_FALSE(tlm_.IsLockedOut(id));
    }
    EXPECT_EQ(tlm_.GetActiveSessionCount(),kMaxActiveSessions);
    EXPECT_EQ(g_revoke_count,0U);
}
TEST_F(TokenLifecycleManagerTest, ClockRunningBackwards_EndsTheSession) {
    ASSERT_EQ(tlm_.RegisterToken(MakeToken(kTestClientId),kNow),TlmStatus::kOk);
    EXPECT_EQ(tlm_.ValidateToken(kTestClientId,kNow-1U),TlmStatus::kNotFound);
}
TEST_F(TokenLifecycleManagerTest, TableFull_OldestSessionIsEvicted) {
    for (std::size_t i{0U};i<kMaxActiveSessions;++i) {
        ClientId id{}; id[0]=static_cast<uint8_t>(i+1U);
        ASSERT_EQ(tlm_.RegisterToken(MakeToken(id,static_cast<uint8_t>(i)),kNow+i*100U),TlmStatus::kOk);
    }
    ClientId nid{}; nid[0]=0xFFU;
    EXPECT_EQ(tlm_.RegisterToken(MakeToken(nid),kNow+10'000U),TlmStatus::kOk);
    EXPECT_EQ(tlm_.GetActiveSessionCount(),kMaxActiveSessions);
    EXPECT_EQ(g_revoke_count,1U);
    EXPECT_EQ(g_last_revoked[0],1U);
}
TEST_F(TokenLifecycleManagerTest, CircularBuffer_PushPop_Nominal) {
    StaticCircularBuffer<4U> buf;
    EXPECT_TRUE(buf.IsEmpty()); EXPECT_FALSE(buf.IsFull());
    EXPECT_TRUE(buf.Push(0U)); EXPECT_TRUE(buf.Push(1U));
    EXPECT_TRUE(buf.Push(2U)); EXPECT_TRUE(buf.Push(3U));
    EXPECT_TRUE(buf.IsFull()); EXPECT_FALSE(buf.Push(4U));
    std::size_t idx{}; EXPECT_TRUE(buf.Pop(idx)); EXPECT_EQ(idx,0U); EXPECT_EQ(buf.Size(),3U);
}
TEST_F(TokenLifecycleManagerTest, CircularBuffer_Remove_CompactsMid) {
    StaticCircularBuffer<4U> buf;
    static_cast<void>(buf.Push(0U)); static_cast<void>(buf.Push(1U)); static_cast<void>(buf.Push(2U));
    buf.Remove(1U); EXPECT_EQ(buf.Size(),2U);
    std::size_t a{},b{}; EXPECT_TRUE(buf.Pop(a)); EXPECT_TRUE(buf.Pop(b));
    EXPECT_EQ(a,0U); EXPECT_EQ(b,2U);
}
TEST_F(TokenLifecycleManagerTest, CircularBuffer_PopOnEmpty_ReturnsFalse) {
    StaticCircularBuffer<4U> buf; std::size_t idx{};
    EXPECT_FALSE(buf.Pop(idx));
}

// ─────────────────────────────────────────────────────────────────────────────
// 4. Fault Injection Tests
// ─────────────────────────────────────────────────────────────────────────────
class FaultyCryptoProvider final : public CryptoPlatformInterface {
public:
    [[nodiscard]] CryptoStatus GenerateRandomNonce(Nonce&) noexcept override { return CryptoStatus::kHwFault; }
    [[nodiscard]] CryptoStatus ComputeSha256(const uint8_t*,std::size_t,Sha256Digest&) noexcept override { return CryptoStatus::kHwFault; }
    [[nodiscard]] CryptoStatus VerifyEccSignature(const Sha256Digest&,const CryptoSignature&,const EccPublicKey&) noexcept override { return CryptoStatus::kHwFault; }
    [[nodiscard]] CryptoStatus DeriveSessionKey(const Nonce&,const ClientId&,SessionKey&) noexcept override { return CryptoStatus::kHwFault; }
};

class NonceOkSha256FaultProvider final : public CryptoPlatformInterface {
public:
    [[nodiscard]] CryptoStatus GenerateRandomNonce(Nonce& out) noexcept override { out.fill(0x5AU); return CryptoStatus::kOk; }
    [[nodiscard]] CryptoStatus ComputeSha256(const uint8_t*,std::size_t,Sha256Digest&) noexcept override { return CryptoStatus::kHwFault; }
    [[nodiscard]] CryptoStatus VerifyEccSignature(const Sha256Digest&,const CryptoSignature&,const EccPublicKey&) noexcept override { return CryptoStatus::kHwFault; }
    [[nodiscard]] CryptoStatus DeriveSessionKey(const Nonce&,const ClientId&,SessionKey&) noexcept override { return CryptoStatus::kHwFault; }
};

/// Works like the software provider, except for the chosen function.
class PartlyFaultyProvider final : public CryptoPlatformInterface {
public:
    [[nodiscard]] CryptoStatus GenerateRandomNonce(Nonce& out) noexcept override { return good.GenerateRandomNonce(out); }
    [[nodiscard]] CryptoStatus ComputeSha256(const uint8_t* p,std::size_t n,Sha256Digest& d) noexcept override { return good.ComputeSha256(p,n,d); }
    [[nodiscard]] CryptoStatus VerifyEccSignature(const Sha256Digest& d,const CryptoSignature& s,const EccPublicKey& k) noexcept override {
        return verify_fails ? CryptoStatus::kHwFault : good.VerifyEccSignature(d,s,k);
    }
    [[nodiscard]] CryptoStatus DeriveSessionKey(const Nonce& n,const ClientId& c,SessionKey& k) noexcept override {
        return derive_fails ? CryptoStatus::kHwFault : good.DeriveSessionKey(n,c,k);
    }
    SoftwareCryptoProvider good{0xDEADBEEFU};
    bool verify_fails{false};
    bool derive_fails{false};
};

class FaultInjectionTest : public ::testing::Test {};

TEST_F(FaultInjectionTest, RngFault_ProcessAuthRequest_ReturnsCryptoError) {
    FaultyCryptoProvider f{}; SpdmProtocolEngine e{f,kTestPeerTable,2U};
    EXPECT_EQ(e.ProcessAuthRequest(MakeAuthRequest(kTestClientId)),SpdmStatus::kCryptoError);
    EXPECT_EQ(e.GetState(),SpdmProtocolEngine::State::kUnauthenticated);
}
TEST_F(FaultInjectionTest, Sha256Fault_ProcessAuthResponse_ReturnsCryptoError) {
    NonceOkSha256FaultProvider sf{}; SpdmProtocolEngine e{sf,kTestPeerTable,2U};
    ASSERT_EQ(e.ProcessAuthRequest(MakeAuthRequest(kTestClientId)),SpdmStatus::kOk);
    SpdmAuthResponse resp{}; resp.client_id=kTestClientId; resp.signature.fill(0U);
    SpdmSessionToken tok{};
    EXPECT_EQ(e.ProcessAuthResponse(resp,tok),SpdmStatus::kCryptoError);
    EXPECT_EQ(e.GetState(),SpdmProtocolEngine::State::kRevoked);
}
TEST_F(FaultInjectionTest, FaultOfTheVerificationOrTheKeyDerivation_EndsTheHandshake) {
    for (bool PartlyFaultyProvider::*const fault : {&PartlyFaultyProvider::verify_fails,&PartlyFaultyProvider::derive_fails}) {
        PartlyFaultyProvider p{}; SpdmProtocolEngine e{p,kTestPeerTable,2U};
        SpdmSessionToken tok{};
        ASSERT_EQ(DoFullHandshake(e,p.good,kTestClientId,tok),SpdmStatus::kOk);
        e.Reset(); tok=SpdmSessionToken{}; p.*fault=true;
        EXPECT_EQ(DoFullHandshake(e,p.good,kTestClientId,tok),SpdmStatus::kCryptoError);
        EXPECT_EQ(e.GetState(),SpdmProtocolEngine::State::kRevoked);
        EXPECT_EQ(tok.session_key,SessionKey{});
    }
}
TEST_F(FaultInjectionTest, PeerRemovedDuringTheHandshake_SignatureInvalid) {
    std::array<KnownPeerEntry,1U> table{{ { kTestClientId, kMockPublicKey } }};
    SoftwareCryptoProvider p{}; SpdmProtocolEngine e{p,table.data(),table.size()};
    ASSERT_EQ(e.ProcessAuthRequest(MakeAuthRequest(kTestClientId)),SpdmStatus::kOk);
    const SpdmAuthResponse resp{MakeValidAuthResponse(p,kTestClientId,e.GetPendingChallenge())};
    table[0].client_id=kTestClientId2;
    SpdmSessionToken tok{};
    EXPECT_EQ(e.ProcessAuthResponse(resp,tok),SpdmStatus::kSignatureInvalid);
    EXPECT_EQ(e.GetState(),SpdmProtocolEngine::State::kRevoked);
}
TEST_F(FaultInjectionTest, KeyZeroedAfterRevoke_NotReturnedByValidate) {
    TokenLifecycleManager tlm{nullptr}; SoftwareCryptoProvider p{};
    SpdmProtocolEngine e{p,kTestPeerTable,2U};
    SpdmSessionToken tok{};
    ASSERT_EQ(DoFullHandshake(e,p,kTestClientId,tok),SpdmStatus::kOk);
    ASSERT_EQ(tlm.RegisterToken(tok,1'000U),TlmStatus::kOk);
    static_cast<void>(tlm.RevokeToken(kTestClientId,false));
    SessionKey k{}; k.fill(0xFFU);
    EXPECT_EQ(tlm.ValidateToken(kTestClientId,1'500U,&k),TlmStatus::kNotFound);
    for (const uint8_t b:k) EXPECT_EQ(b,0xFFU); // sentinel unchanged → no key returned
}
TEST_F(FaultInjectionTest, ProcessAuthResponse_WithoutRequest_InvalidState) {
    SoftwareCryptoProvider p{}; SpdmProtocolEngine e{p,kTestPeerTable,2U};
    SpdmAuthResponse resp{}; resp.client_id=kTestClientId;
    SpdmSessionToken tok{};
    EXPECT_EQ(e.ProcessAuthResponse(resp,tok),SpdmStatus::kInvalidState);
}

// ─────────────────────────────────────────────────────────────────────────────
// 5. SomeIpAdaptor Tests
// ─────────────────────────────────────────────────────────────────────────────
struct TransmitRecord { ClientId dest{}; uint16_t method_id{0U}; Nonce payload{}; bool called{false}; };
static TransmitRecord g_tx;
static void MockTxCb(const ClientId& d,uint16_t mid,const uint8_t* p,std::size_t len) noexcept {
    g_tx.dest=d; g_tx.method_id=mid; g_tx.called=true;
    if (p&&len<=kNonceLen) std::memcpy(g_tx.payload.data(),p,len);
}

class SomeIpAdaptorTest : public ::testing::Test {
protected:
    void SetUp() override { g_tx=TransmitRecord{}; }
    SoftwareCryptoProvider provider_{0xCAFEBABEU};
    SomeIpAdaptor adaptor_{provider_,kTestPeerTable,2U,&MockTxCb,nullptr};
    static constexpr uint64_t kNow{5'000'000U};

    AdaptorStatus Request(const ClientId& id) {
        const SpdmAuthRequest req{MakeAuthRequest(id)};
        std::array<uint8_t,sizeof(SpdmAuthRequest)> b{};
        std::memcpy(b.data(),&req,sizeof(req));
        return adaptor_.OnAuthRequest(b.data(),b.size());
    }
    AdaptorStatus Respond(const ClientId& id, uint64_t now, bool genuine=true) {
        SpdmAuthResponse resp{MakeValidAuthResponse(provider_,id,g_tx.payload)};
        if (!genuine) { resp.signature[5]=static_cast<uint8_t>(resp.signature[5]^0x01U); }
        std::array<uint8_t,sizeof(SpdmAuthResponse)> b{};
        std::memcpy(b.data(),&resp,sizeof(resp));
        return adaptor_.OnAuthResponse(b.data(),b.size(),now);
    }
    void Establish(const ClientId& id, uint64_t now) {
        ASSERT_EQ(adaptor_.OnPeerOffered(id),AdaptorStatus::kOk);
        ASSERT_EQ(Request(id),AdaptorStatus::kOk);
        ASSERT_EQ(Respond(id,now),AdaptorStatus::kOk);
    }
};

TEST_F(SomeIpAdaptorTest, OnPeerOffered_KnownPeer_ReturnsOk) {
    EXPECT_EQ(adaptor_.OnPeerOffered(kTestClientId),AdaptorStatus::kOk);
}
TEST_F(SomeIpAdaptorTest, OnAuthRequest_ValidFrame_TransmitsChallenge) {
    ASSERT_EQ(adaptor_.OnPeerOffered(kTestClientId),AdaptorStatus::kOk);
    SpdmAuthRequest req{MakeAuthRequest(kTestClientId)};
    std::array<uint8_t,sizeof(SpdmAuthRequest)> buf{};
    std::memcpy(buf.data(),&req,sizeof(req));
    EXPECT_EQ(adaptor_.OnAuthRequest(buf.data(),buf.size()),AdaptorStatus::kOk);
    EXPECT_TRUE(g_tx.called); EXPECT_EQ(g_tx.method_id,kSomeIpMethodIdChallenge);
}
TEST_F(SomeIpAdaptorTest, OnAuthRequest_ShortFrame_InvalidFrame) {
    std::array<uint8_t,2U> b{};
    EXPECT_EQ(adaptor_.OnAuthRequest(b.data(),b.size()),AdaptorStatus::kInvalidFrame);
}
TEST_F(SomeIpAdaptorTest, OnAuthRequest_NullPayload_InvalidFrame) {
    EXPECT_EQ(adaptor_.OnAuthRequest(nullptr,sizeof(SpdmAuthRequest)),AdaptorStatus::kInvalidFrame);
}
TEST_F(SomeIpAdaptorTest, FullHandshake_IsSessionActive_ReturnsOk) {
    ASSERT_EQ(adaptor_.OnPeerOffered(kTestClientId),AdaptorStatus::kOk);
    SpdmAuthRequest req{MakeAuthRequest(kTestClientId)};
    std::array<uint8_t,sizeof(SpdmAuthRequest)> rb{};
    std::memcpy(rb.data(),&req,sizeof(req));
    ASSERT_EQ(adaptor_.OnAuthRequest(rb.data(),rb.size()),AdaptorStatus::kOk);
    SpdmAuthResponse resp{MakeValidAuthResponse(provider_,kTestClientId,g_tx.payload)};
    std::array<uint8_t,sizeof(SpdmAuthResponse)> ab{};
    std::memcpy(ab.data(),&resp,sizeof(resp));
    ASSERT_EQ(adaptor_.OnAuthResponse(ab.data(),ab.size(),kNow),AdaptorStatus::kOk);
    EXPECT_EQ(adaptor_.IsSessionActive(kTestClientId,kNow+1'000U),AdaptorStatus::kOk);
    EXPECT_EQ(adaptor_.GetActiveSessionCount(),1U);
}
TEST_F(SomeIpAdaptorTest, IsSessionActive_BeforeAuth_NotAuthenticated) {
    EXPECT_EQ(adaptor_.IsSessionActive(kTestClientId,kNow),AdaptorStatus::kNotAuthenticated);
}
TEST_F(SomeIpAdaptorTest, OnSessionTick_ExpiresSession) {
    ASSERT_EQ(adaptor_.OnPeerOffered(kTestClientId),AdaptorStatus::kOk);
    SpdmAuthRequest req{MakeAuthRequest(kTestClientId)};
    std::array<uint8_t,sizeof(SpdmAuthRequest)> rb{};
    std::memcpy(rb.data(),&req,sizeof(req));
    ASSERT_EQ(adaptor_.OnAuthRequest(rb.data(),rb.size()),AdaptorStatus::kOk);
    SpdmAuthResponse resp{MakeValidAuthResponse(provider_,kTestClientId,g_tx.payload)};
    std::array<uint8_t,sizeof(SpdmAuthResponse)> ab{};
    std::memcpy(ab.data(),&resp,sizeof(resp));
    ASSERT_EQ(adaptor_.OnAuthResponse(ab.data(),ab.size(),kNow),AdaptorStatus::kOk);
    adaptor_.OnSessionTick(kNow+kTokenLifetimeMs+1U);
    EXPECT_EQ(adaptor_.GetActiveSessionCount(),0U);
}
TEST_F(SomeIpAdaptorTest, OnAuthResponse_ShortFrame_InvalidFrame) {
    std::array<uint8_t,2U> b{};
    EXPECT_EQ(adaptor_.OnAuthResponse(b.data(),b.size(),kNow),AdaptorStatus::kInvalidFrame);
}
TEST_F(SomeIpAdaptorTest, GetVersionWord_MatchesConstant) {
    EXPECT_EQ(SomeIpAdaptor::GetVersionWord(),kVersionWord);
}

// ── Error-path / MC-DC branch coverage for SomeIpAdaptor ─────────────────────
TEST_F(SomeIpAdaptorTest, OnPeerOffered_AllZeroId_InvalidParam) {
    ClientId zero_id{};  // all bytes zero
    EXPECT_EQ(adaptor_.OnPeerOffered(zero_id),AdaptorStatus::kInvalidParam);
}
TEST_F(SomeIpAdaptorTest, OnPeerOffered_ReOffer_ResetsExistingSlot) {
    ASSERT_EQ(adaptor_.OnPeerOffered(kTestClientId),AdaptorStatus::kOk);
    // Second offer for the same peer takes the existing-slot path (Reset).
    EXPECT_EQ(adaptor_.OnPeerOffered(kTestClientId),AdaptorStatus::kOk);
}
TEST_F(SomeIpAdaptorTest, OnAuthRequest_UnknownPeer_ReturnsUnknownPeer) {
    // Valid frame, but the peer was never offered a slot.
    SpdmAuthRequest req{MakeAuthRequest(kTestClientId)};
    std::array<uint8_t,sizeof(SpdmAuthRequest)> buf{};
    std::memcpy(buf.data(),&req,sizeof(req));
    EXPECT_EQ(adaptor_.OnAuthRequest(buf.data(),buf.size()),AdaptorStatus::kUnknownPeer);
}
TEST_F(SomeIpAdaptorTest, AllZeroId_IsNotTheIdOfAFreeSlot) {
    EXPECT_EQ(Request(ClientId{}),AdaptorStatus::kUnknownPeer);
    EXPECT_EQ(Respond(ClientId{},kNow),AdaptorStatus::kUnknownPeer);
}
TEST_F(SomeIpAdaptorTest, OnAuthRequest_WrongVersion_ProtocolError) {
    ASSERT_EQ(adaptor_.OnPeerOffered(kTestClientId),AdaptorStatus::kOk);
    SpdmAuthRequest req{MakeAuthRequest(kTestClientId)};
    req.version = {{0x09U,0x09U,0x00U,0x00U}};  // unsupported SPDM version
    std::array<uint8_t,sizeof(SpdmAuthRequest)> buf{};
    std::memcpy(buf.data(),&req,sizeof(req));
    EXPECT_EQ(adaptor_.OnAuthRequest(buf.data(),buf.size()),AdaptorStatus::kProtocolError);
}
TEST_F(SomeIpAdaptorTest, OnAuthRequest_NoTransmitCallback_IsRefused) {
    // Without a way to send the challenge a handshake cannot succeed.
    SomeIpAdaptor no_tx{provider_,kTestPeerTable,2U,nullptr,nullptr};
    ASSERT_EQ(no_tx.OnPeerOffered(kTestClientId),AdaptorStatus::kOk);
    const SpdmAuthRequest req{MakeAuthRequest(kTestClientId)};
    std::array<uint8_t,sizeof(SpdmAuthRequest)> buf{};
    std::memcpy(buf.data(),&req,sizeof(req));
    EXPECT_EQ(no_tx.OnAuthRequest(buf.data(),buf.size()),AdaptorStatus::kInvalidParam);
}
TEST_F(SomeIpAdaptorTest, LongFrames_InvalidFrame) {
    std::array<uint8_t,sizeof(SpdmAuthResponse)+1U> b{};
    EXPECT_EQ(adaptor_.OnAuthRequest(b.data(),sizeof(SpdmAuthRequest)+1U),AdaptorStatus::kInvalidFrame);
    EXPECT_EQ(adaptor_.OnAuthResponse(b.data(),b.size(),kNow),AdaptorStatus::kInvalidFrame);
}
TEST_F(SomeIpAdaptorTest, InventedOffers_DoNotTakeTheSlots) {
    for (std::size_t i{0U};i<2U*kMaxZoneSlots;++i) {
        ClientId id{}; id[0]=0xF0U; id[7]=static_cast<uint8_t>(i);
        EXPECT_EQ(adaptor_.OnPeerOffered(id),AdaptorStatus::kUnknownPeer);
    }
    Establish(kTestClientId,kNow);
    EXPECT_EQ(adaptor_.IsSessionActive(kTestClientId,kNow),AdaptorStatus::kOk);
}
TEST_F(SomeIpAdaptorTest, ForgedResponses_DoNotEndASession) {
    Establish(kTestClientId,kNow);
    for (uint8_t i{0U};i<kMaxAnomalyCount+2U;++i) {
        EXPECT_EQ(Respond(kTestClientId,kNow+i,false),AdaptorStatus::kProtocolError);
    }
    EXPECT_EQ(adaptor_.IsSessionActive(kTestClientId,kNow+100U),AdaptorStatus::kOk);
    EXPECT_EQ(adaptor_.GetFailedHandshakeCount(),kMaxAnomalyCount+2U);
}
TEST_F(SomeIpAdaptorTest, ForgedHandshakes_DoNotEndASessionOrLockTheNodeOut) {
    Establish(kTestClientId,kNow);
    for (uint8_t i{0U};i<kMaxAnomalyCount+2U;++i) {
        ASSERT_EQ(Request(kTestClientId),AdaptorStatus::kOk);
        EXPECT_EQ(Respond(kTestClientId,kNow,false),AdaptorStatus::kProtocolError);
    }
    EXPECT_EQ(adaptor_.IsSessionActive(kTestClientId,kNow+100U),AdaptorStatus::kOk);
    // The node itself can still authenticate.
    ASSERT_EQ(Request(kTestClientId),AdaptorStatus::kOk);
    EXPECT_EQ(Respond(kTestClientId,kNow+200U),AdaptorStatus::kOk);
}
TEST_F(SomeIpAdaptorTest, LostChallenge_RequestCanBeRepeated) {
    ASSERT_EQ(adaptor_.OnPeerOffered(kTestClientId),AdaptorStatus::kOk);
    ASSERT_EQ(Request(kTestClientId),AdaptorStatus::kOk);
    const Nonce first{g_tx.payload};
    ASSERT_EQ(adaptor_.OnPeerOffered(kTestClientId),AdaptorStatus::kOk);   // cyclic offer in between
    ASSERT_EQ(Request(kTestClientId),AdaptorStatus::kOk);
    EXPECT_EQ(g_tx.payload,first);
    EXPECT_EQ(Respond(kTestClientId,kNow),AdaptorStatus::kOk);
}
TEST_F(SomeIpAdaptorTest, ResponseCannotBeReplayed) {
    Establish(kTestClientId,kNow);
    const SpdmAuthResponse old{MakeValidAuthResponse(provider_,kTestClientId,g_tx.payload)};
    std::array<uint8_t,sizeof(SpdmAuthResponse)> b{};
    std::memcpy(b.data(),&old,sizeof(old));
    ASSERT_EQ(Request(kTestClientId),AdaptorStatus::kOk);
    EXPECT_EQ(adaptor_.OnAuthResponse(b.data(),b.size(),kNow+1U),AdaptorStatus::kProtocolError);
}
TEST_F(SomeIpAdaptorTest, ExpiredNode_AuthenticatesAgainWithoutANewOffer) {
    Establish(kTestClientId,kNow);
    const uint64_t later{kNow+kTokenLifetimeMs+1U};
    adaptor_.OnSessionTick(later);
    ASSERT_EQ(adaptor_.IsSessionActive(kTestClientId,later),AdaptorStatus::kNotAuthenticated);
    ASSERT_EQ(Request(kTestClientId),AdaptorStatus::kOk);
    ASSERT_EQ(Respond(kTestClientId,later),AdaptorStatus::kOk);
    EXPECT_EQ(adaptor_.IsSessionActive(kTestClientId,later),AdaptorStatus::kOk);
}
TEST_F(SomeIpAdaptorTest, Renewal_HasNoGapAndANewKey) {
    Establish(kTestClientId,kNow);
    SessionKey k1{}, k2{}, during{};
    ASSERT_EQ(adaptor_.IsSessionActive(kTestClientId,kNow,&k1),AdaptorStatus::kOk);
    const uint64_t t{kNow+kTokenLifetimeMs-1'000U};
    ASSERT_EQ(Request(kTestClientId),AdaptorStatus::kOk);
    ASSERT_EQ(adaptor_.IsSessionActive(kTestClientId,t,&during),AdaptorStatus::kOk);
    EXPECT_EQ(during,k1);
    ASSERT_EQ(Respond(kTestClientId,t),AdaptorStatus::kOk);
    ASSERT_EQ(adaptor_.IsSessionActive(kTestClientId,kNow+kTokenLifetimeMs+5'000U,&k2),AdaptorStatus::kOk);
    EXPECT_NE(k1,k2);
    EXPECT_EQ(adaptor_.GetActiveSessionCount(),1U);
}
TEST_F(SomeIpAdaptorTest, RevokedNode_NeedsANewOffer) {
    Establish(kTestClientId,kNow);
    ASSERT_EQ(adaptor_.RevokeSession(kTestClientId,false),AdaptorStatus::kOk);
    EXPECT_EQ(adaptor_.IsSessionActive(kTestClientId,kNow),AdaptorStatus::kNotAuthenticated);
    EXPECT_EQ(Request(kTestClientId),AdaptorStatus::kProtocolError);
    Establish(kTestClientId,kNow+1U);
}
TEST_F(SomeIpAdaptorTest, AResponseDoesNotLiftTheRevocation) {
    Establish(kTestClientId,kNow);
    ASSERT_EQ(adaptor_.RevokeSession(kTestClientId,false),AdaptorStatus::kOk);
    EXPECT_EQ(Respond(kTestClientId,kNow),AdaptorStatus::kProtocolError);
    EXPECT_EQ(Request(kTestClientId),AdaptorStatus::kProtocolError);
}
TEST_F(SomeIpAdaptorTest, RevokeSession_UnknownPeer_EndsNoOtherHandshake) {
    ASSERT_EQ(adaptor_.OnPeerOffered(kTestClientId),AdaptorStatus::kOk);
    ASSERT_EQ(Request(kTestClientId),AdaptorStatus::kOk);
    EXPECT_EQ(adaptor_.RevokeSession(kUnknownClientId,false),AdaptorStatus::kUnknownPeer);
    EXPECT_EQ(Respond(kTestClientId,kNow),AdaptorStatus::kOk);
}
TEST_F(SomeIpAdaptorTest, ReportedAnomalies_LockTheNodeOut) {
    for (uint8_t i{0U};i<kMaxAnomalyCount;++i) {
        Establish(kTestClientId,kNow+i);
        ASSERT_EQ(adaptor_.RevokeSession(kTestClientId,true),AdaptorStatus::kOk);
    }
    EXPECT_EQ(adaptor_.OnPeerOffered(kTestClientId),AdaptorStatus::kLockedOut);
    EXPECT_EQ(Request(kTestClientId),AdaptorStatus::kLockedOut);
    EXPECT_EQ(adaptor_.IsSessionActive(kTestClientId,kNow+10U),AdaptorStatus::kLockedOut);
}
TEST_F(SomeIpAdaptorTest, RevokeSession_AllZeroId_UnknownPeer) {
    for (uint8_t i{0U};i<kMaxAnomalyCount;++i) {
        EXPECT_EQ(adaptor_.RevokeSession(ClientId{},true),AdaptorStatus::kUnknownPeer);
    }
    Establish(kTestClientId,kNow);
    EXPECT_EQ(adaptor_.IsSessionActive(kTestClientId,kNow),AdaptorStatus::kOk);
}
TEST_F(SomeIpAdaptorTest, OnAuthResponse_NullPayload_InvalidFrame) {
    EXPECT_EQ(adaptor_.OnAuthResponse(nullptr,sizeof(SpdmAuthResponse),kNow),
              AdaptorStatus::kInvalidFrame);
}
TEST_F(SomeIpAdaptorTest, OnAuthResponse_UnknownPeer_ReturnsUnknownPeer) {
    SpdmAuthResponse resp{};
    resp.client_id = kTestClientId;
    resp.signature.fill(0U);
    std::array<uint8_t,sizeof(SpdmAuthResponse)> buf{};
    std::memcpy(buf.data(),&resp,sizeof(resp));
    EXPECT_EQ(adaptor_.OnAuthResponse(buf.data(),buf.size(),kNow),
              AdaptorStatus::kUnknownPeer);
}
TEST_F(SomeIpAdaptorTest, OnAuthResponse_BadSignature_ProtocolError) {
    ASSERT_EQ(adaptor_.OnPeerOffered(kTestClientId),AdaptorStatus::kOk);
    SpdmAuthRequest req{MakeAuthRequest(kTestClientId)};
    std::array<uint8_t,sizeof(SpdmAuthRequest)> rb{};
    std::memcpy(rb.data(),&req,sizeof(req));
    ASSERT_EQ(adaptor_.OnAuthRequest(rb.data(),rb.size()),AdaptorStatus::kOk);
    SpdmAuthResponse resp{MakeValidAuthResponse(provider_,kTestClientId,g_tx.payload)};
    resp.signature[0] = static_cast<uint8_t>(resp.signature[0] ^ 0xFFU);  // corrupt
    std::array<uint8_t,sizeof(SpdmAuthResponse)> ab{};
    std::memcpy(ab.data(),&resp,sizeof(resp));
    EXPECT_EQ(adaptor_.OnAuthResponse(ab.data(),ab.size(),kNow),
              AdaptorStatus::kProtocolError);
}

TEST_F(SomeIpAdaptorTest, PeerCountAboveTheLimit_IsNotReadBeyondTheTable) {
    // The table has kMaxKnownPeers entries. AddressSanitizer finds an access behind it.
    std::array<KnownPeerEntry,kMaxKnownPeers> table{};
    for (std::size_t i{0U};i<table.size();++i) { table[i].client_id[0]=static_cast<uint8_t>(i+1U); }
    SomeIpAdaptor adaptor{provider_,table.data(),1000U,&MockTxCb,nullptr};
    EXPECT_EQ(adaptor.OnPeerOffered(kUnknownClientId),AdaptorStatus::kUnknownPeer);
    for (const KnownPeerEntry& peer : table) {
        EXPECT_EQ(adaptor.OnPeerOffered(peer.client_id),AdaptorStatus::kOk);
        const SpdmAuthRequest req{MakeAuthRequest(peer.client_id)};
        std::array<uint8_t,sizeof(SpdmAuthRequest)> b{};
        std::memcpy(b.data(),&req,sizeof(req));
        g_tx.called=false;
        EXPECT_EQ(adaptor.OnAuthRequest(b.data(),b.size()),AdaptorStatus::kOk);
        EXPECT_TRUE(g_tx.called); EXPECT_EQ(g_tx.dest,peer.client_id);
    }
}
TEST_F(SomeIpAdaptorTest, PeerBehindTheCount_IsUnknown) {
    SomeIpAdaptor adaptor{provider_,kTestPeerTable,1U,&MockTxCb,nullptr};
    EXPECT_EQ(adaptor.OnPeerOffered(kTestClientId2),AdaptorStatus::kUnknownPeer);
    EXPECT_EQ(adaptor.OnPeerOffered(kTestClientId),AdaptorStatus::kOk);
}
TEST_F(SomeIpAdaptorTest, NoPeerTable_NobodyIsKnown) {
    SomeIpAdaptor adaptor{provider_,nullptr,2U,&MockTxCb,nullptr};
    EXPECT_EQ(adaptor.OnPeerOffered(kTestClientId),AdaptorStatus::kUnknownPeer);
}
TEST_F(SomeIpAdaptorTest, ForeignEntriesInAllSlots_SlotExhausted) {
    // Offers cannot cause this: there are as many slots as entries in the peer table.
    for (ZoneSlotRecord& record : SlotRecordsOf(adaptor_)) {
        record.client_id=kUnknownClientId; record.is_occupied=true;
    }
    EXPECT_EQ(adaptor_.OnPeerOffered(kTestClientId),AdaptorStatus::kSlotExhausted);
}
TEST_F(SomeIpAdaptorTest, SessionRefusedAfterAValidResponse_EndsTheHandshake) {
    // The adaptor stops the handshake together with a lockout. Here the table changes alone.
    TokenLifecycleManager& sessions{SessionsOf(adaptor_)};
    const auto lock_out=[&sessions](const ClientId& id) {
        SpdmSessionToken t{}; t.client_id=id;
        static_cast<void>(sessions.RegisterToken(t,kNow));
        for (uint8_t i{0U};i<kMaxAnomalyCount;++i) { static_cast<void>(sessions.RevokeToken(id,true)); }
        EXPECT_TRUE(sessions.IsLockedOut(id));
    };
    ASSERT_EQ(adaptor_.OnPeerOffered(kTestClientId),AdaptorStatus::kOk);
    ASSERT_EQ(Request(kTestClientId),AdaptorStatus::kOk);
    lock_out(kTestClientId);
    EXPECT_EQ(Respond(kTestClientId,kNow),AdaptorStatus::kLockedOut);
    // Every other slot is locked out as well: no room for a second node.
    ASSERT_EQ(adaptor_.OnPeerOffered(kTestClientId2),AdaptorStatus::kOk);
    ASSERT_EQ(Request(kTestClientId2),AdaptorStatus::kOk);
    for (std::size_t i{1U};i<kMaxActiveSessions;++i) {
        ClientId id{}; id[0]=static_cast<uint8_t>(0xF0U+i); lock_out(id);
    }
    EXPECT_EQ(Respond(kTestClientId2,kNow),AdaptorStatus::kSessionError);
    EXPECT_EQ(adaptor_.GetActiveSessionCount(),0U);
}
TEST_F(SomeIpAdaptorTest, CountOfFailedHandshakes_DoesNotWrap) {
    FailedHandshakesOf(adaptor_)=0xFFFFFFFEU;
    ASSERT_EQ(adaptor_.OnPeerOffered(kTestClientId),AdaptorStatus::kOk);
    for (uint8_t i{0U};i<3U;++i) {
        EXPECT_EQ(Respond(kTestClientId,kNow),AdaptorStatus::kProtocolError);
        EXPECT_EQ(adaptor_.GetFailedHandshakeCount(),0xFFFFFFFFU);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// 6. ZztaVersion
// ─────────────────────────────────────────────────────────────────────────────
class ZztaVersionTest : public ::testing::Test {};

TEST_F(ZztaVersionTest, MajorMinorPatch_Correct) {
    EXPECT_EQ(kSwMajorVersion,2U); EXPECT_EQ(kSwMinorVersion,1U); EXPECT_EQ(kSwPatchVersion,6U);
}
TEST_F(ZztaVersionTest, VersionWord_PackedCorrectly) {
    EXPECT_EQ(kVersionWord,0x00020106U);
}
TEST_F(ZztaVersionTest, VersionString_NonEmpty) {
    EXPECT_GT(sizeof(kVersionString),1U); EXPECT_NE(kVersionString[0],'\0');
}
ZZTA_CHECK_VERSION(2,1,6); // compile-time macro test

// ─────────────────────────────────────────────────────────────────────────────
// 7. Integration: multi-slot concurrent sessions
// ─────────────────────────────────────────────────────────────────────────────
class IntegrationTest : public ::testing::Test {
protected:
    SoftwareCryptoProvider p1_{0x11111111U}, p2_{0x22222222U};
    SpdmProtocolEngine e1_{p1_,kTestPeerTable,2U}, e2_{p2_,kTestPeerTable,2U};
    TokenLifecycleManager tlm_{nullptr};
    static constexpr uint64_t kNow{1'000'000U};
};

TEST_F(IntegrationTest, TwoSessions_BothValidate) {
    SpdmSessionToken t1{},t2{};
    ASSERT_EQ(DoFullHandshake(e1_,p1_,kTestClientId, t1),SpdmStatus::kOk);
    ASSERT_EQ(DoFullHandshake(e2_,p2_,kTestClientId2,t2),SpdmStatus::kOk);
    ASSERT_EQ(tlm_.RegisterToken(t1,kNow),       TlmStatus::kOk);
    ASSERT_EQ(tlm_.RegisterToken(t2,kNow+100U),  TlmStatus::kOk);
    EXPECT_EQ(tlm_.GetActiveSessionCount(),2U);
    EXPECT_EQ(tlm_.ValidateToken(kTestClientId, kNow+500U),TlmStatus::kOk);
    EXPECT_EQ(tlm_.ValidateToken(kTestClientId2,kNow+500U),TlmStatus::kOk);
}
TEST_F(IntegrationTest, SessionKeys_AreUnique) {
    SpdmSessionToken t1{},t2{};
    ASSERT_EQ(DoFullHandshake(e1_,p1_,kTestClientId, t1),SpdmStatus::kOk);
    ASSERT_EQ(DoFullHandshake(e2_,p2_,kTestClientId2,t2),SpdmStatus::kOk);
    EXPECT_NE(t1.session_key,t2.session_key);
}
TEST_F(IntegrationTest, RevokingOne_DoesNotAffectOther) {
    SpdmSessionToken t1{},t2{};
    ASSERT_EQ(DoFullHandshake(e1_,p1_,kTestClientId, t1),SpdmStatus::kOk);
    ASSERT_EQ(DoFullHandshake(e2_,p2_,kTestClientId2,t2),SpdmStatus::kOk);
    ASSERT_EQ(tlm_.RegisterToken(t1,kNow),      TlmStatus::kOk);
    ASSERT_EQ(tlm_.RegisterToken(t2,kNow+100U), TlmStatus::kOk);
    static_cast<void>(tlm_.RevokeToken(kTestClientId,false));
    EXPECT_EQ(tlm_.ValidateToken(kTestClientId, kNow+500U),TlmStatus::kNotFound);
    EXPECT_EQ(tlm_.ValidateToken(kTestClientId2,kNow+500U),TlmStatus::kOk);
}
TEST_F(IntegrationTest, FullCycle_Handshake_Expire_Reauth) {
    SpdmSessionToken tok{};
    ASSERT_EQ(DoFullHandshake(e1_,p1_,kTestClientId,tok),SpdmStatus::kOk);
    ASSERT_EQ(tlm_.RegisterToken(tok,kNow),TlmStatus::kOk);
    EXPECT_EQ(tlm_.ValidateToken(kTestClientId,kNow+1'000U),TlmStatus::kOk);
    tlm_.EvaluateTokenExpiry(kNow+kTokenLifetimeMs+1U);
    EXPECT_EQ(tlm_.GetActiveSessionCount(),0U);
    e1_.Reset();
    SpdmSessionToken tok2{};
    ASSERT_EQ(DoFullHandshake(e1_,p1_,kTestClientId,tok2),SpdmStatus::kOk);
    ASSERT_EQ(tlm_.RegisterToken(tok2,kNow+kTokenLifetimeMs+5'000U),TlmStatus::kOk);
    EXPECT_EQ(tlm_.GetActiveSessionCount(),1U);
}

// ─────────────────────────────────────────────────────────────────────────────
// 8. Erasure: what is left in memory after a session or a handshake. The tests search
//    the memory of the adaptor and the stack of the thread that ran the handshake. In an
//    optimized build they also find an erasure that the compiler has removed.
// ─────────────────────────────────────────────────────────────────────────────
static constexpr Nonce kChallengeValue{{
    0x91U,0x12U,0x83U,0x34U,0x75U,0x56U,0x67U,0x78U,0x19U,0xA0U,0xB1U,0xC2U,0xD3U,0xE4U,0xF5U,0x06U,
    0x17U,0x28U,0x39U,0x4AU,0x5BU,0x6CU,0x7DU,0x8EU,0x9FU,0xA1U,0xB2U,0xC3U,0xD4U,0xE5U,0xF6U,0x07U}};
static constexpr SessionKey kKeyValue{{
    0x3CU,0xE1U,0x5AU,0x97U,0xB8U,0x2DU,0x64U,0xF0U,0x4BU,0x86U,0xD9U,0x17U,0xA2U,0x7EU,0xC5U,0x38U,
    0x0FU,0x6AU,0x93U,0xDCU,0x41U,0xB7U,0x28U,0xEEU,0x52U,0x9DU,0x74U,0xCBU,0x06U,0xAFU,0x13U,0x88U}};

/// Gives values that the tests can search for. Each function writes its result before it
/// returns its status, as a faulty provider may do.
class KnownValuesProvider final : public CryptoPlatformInterface {
public:
    [[nodiscard]] CryptoStatus GenerateRandomNonce(Nonce& out) noexcept override { out=kChallengeValue; return random_status; }
    [[nodiscard]] CryptoStatus ComputeSha256(const uint8_t*,std::size_t,Sha256Digest& d) noexcept override { d.fill(0x07U); return digest_status; }
    [[nodiscard]] CryptoStatus VerifyEccSignature(const Sha256Digest&,const CryptoSignature&,const EccPublicKey&) noexcept override { return verify_status; }
    [[nodiscard]] CryptoStatus DeriveSessionKey(const Nonce&,const ClientId&,SessionKey& k) noexcept override { k=kKeyValue; return derive_status; }
    CryptoStatus random_status{CryptoStatus::kOk};
    CryptoStatus digest_status{CryptoStatus::kOk};
    CryptoStatus verify_status{CryptoStatus::kOk};
    CryptoStatus derive_status{CryptoStatus::kOk};
};
static constexpr std::array<CryptoStatus KnownValuesProvider::*,4U> kSteps{{
    &KnownValuesProvider::random_status,&KnownValuesProvider::digest_status,
    &KnownValuesProvider::verify_status,&KnownValuesProvider::derive_status}};

/// True if the memory contains eight consecutive bytes of the value.
template <std::size_t N>
static bool Contains(const std::array<unsigned char,N>& memory, const std::array<uint8_t,32U>& value) {
    constexpr std::size_t kRun{8U};
    const volatile unsigned char* const bytes{memory.data()};
    for (std::size_t from{0U}; from + kRun <= value.size(); ++from) {
        for (std::size_t at{0U}; at + kRun <= N; ++at) {
            std::size_t same{0U};
            while ((same < kRun) && (bytes[at + same] == value[from + same])) { ++same; }
            if (same == kRun) { return true; }
        }
    }
    return false;
}

alignas(65'536) static std::array<unsigned char,262'144U> g_stack;

class ErasureTest : public ::testing::Test {
protected:
    static constexpr uint64_t kNow{5'000'000U};

    void TearDown() override { if (adaptor_ != nullptr) { Destroy(); } }
    void Destroy() { adaptor_->~SomeIpAdaptor(); adaptor_=nullptr; }

    AdaptorStatus Handshake() {
        const SpdmAuthRequest req{MakeAuthRequest(kTestClientId)};
        std::array<uint8_t,sizeof(SpdmAuthRequest)> request{};
        std::memcpy(request.data(),&req,sizeof(req));
        std::array<uint8_t,sizeof(SpdmAuthResponse)> response{};
        std::memcpy(response.data(),kTestClientId.data(),kClientIdLen);
        static_cast<void>(adaptor_->OnPeerOffered(kTestClientId));
        const AdaptorStatus started{adaptor_->OnAuthRequest(request.data(),request.size())};
        return (started != AdaptorStatus::kOk) ? started
            : adaptor_->OnAuthResponse(response.data(),response.size(),kNow);
    }
    bool KeyIsInTheObject() const { return Contains(memory_,kKeyValue); }
    bool ChallengeIsInTheObject() const { return Contains(memory_,kChallengeValue); }

    /// Runs the handshake on a thread whose stack is g_stack. This is done twice, and the stack
    /// is cleared in between: with the first call of a library function the loader saves the
    /// registers on the stack, and a part of the challenge can be in them.
    AdaptorStatus HandshakeOnTheOtherStack() {
        for (std::size_t round{0U}; round < 2U; ++round) {
            g_stack.fill(0U);
            pthread_attr_t attributes;
            pthread_t      thread;
            EXPECT_EQ(pthread_attr_init(&attributes),0);
            EXPECT_EQ(pthread_attr_setstack(&attributes,g_stack.data(),g_stack.size()),0);
            const int error{pthread_create(&thread,&attributes,&Run,this)};
            EXPECT_EQ(error,0);
            if (error == 0) { EXPECT_EQ(pthread_join(thread,nullptr),0); }
            static_cast<void>(pthread_attr_destroy(&attributes));
        }
        return result_;
    }

    KnownValuesProvider provider_{};
    alignas(SomeIpAdaptor) std::array<unsigned char,sizeof(SomeIpAdaptor)> memory_{};
    SomeIpAdaptor* adaptor_{new (memory_.data()) SomeIpAdaptor{provider_,kTestPeerTable,2U,&MockTxCb,nullptr}};

private:
    static void* Run(void* self) {
        ErasureTest& test{*static_cast<ErasureTest*>(self)};
        test.result_=test.Handshake();
        return nullptr;
    }
    AdaptorStatus result_{AdaptorStatus::kInvalidParam};
};

TEST_F(ErasureTest, ALiveSessionIsFoundByTheSearch) {
    ASSERT_EQ(Handshake(),AdaptorStatus::kOk);
    EXPECT_TRUE(KeyIsInTheObject());
    EXPECT_TRUE(ChallengeIsInTheObject());
}
TEST_F(ErasureTest, AfterTheExpiryKeyAndChallengeAreGone) {
    ASSERT_EQ(Handshake(),AdaptorStatus::kOk);
    adaptor_->OnSessionTick(kNow+kTokenLifetimeMs+1U);
    EXPECT_FALSE(KeyIsInTheObject());
    EXPECT_FALSE(ChallengeIsInTheObject());
}
TEST_F(ErasureTest, AfterAnExpiryAtTheNextUseKeyAndChallengeAreGone) {
    ASSERT_EQ(Handshake(),AdaptorStatus::kOk);
    EXPECT_EQ(adaptor_->IsSessionActive(kTestClientId,kNow+kTokenLifetimeMs+1U,nullptr),AdaptorStatus::kNotAuthenticated);
    EXPECT_FALSE(KeyIsInTheObject());
    EXPECT_FALSE(ChallengeIsInTheObject());
}
TEST_F(ErasureTest, AfterARevocationKeyAndChallengeAreGone) {
    ASSERT_EQ(Handshake(),AdaptorStatus::kOk);
    ASSERT_EQ(adaptor_->RevokeSession(kTestClientId,false),AdaptorStatus::kOk);
    EXPECT_FALSE(KeyIsInTheObject());
    EXPECT_FALSE(ChallengeIsInTheObject());
}
TEST_F(ErasureTest, ADestroyedAdaptorLeavesNeitherKeyNorChallenge) {
    ASSERT_EQ(Handshake(),AdaptorStatus::kOk);
    Destroy();
    EXPECT_FALSE(KeyIsInTheObject());
    EXPECT_FALSE(ChallengeIsInTheObject());
}
TEST_F(ErasureTest, ADestroyedAdaptorLeavesNoOpenChallenge) {
    const SpdmAuthRequest req{MakeAuthRequest(kTestClientId)};
    std::array<uint8_t,sizeof(SpdmAuthRequest)> request{};
    std::memcpy(request.data(),&req,sizeof(req));
    ASSERT_EQ(adaptor_->OnPeerOffered(kTestClientId),AdaptorStatus::kOk);
    ASSERT_EQ(adaptor_->OnAuthRequest(request.data(),request.size()),AdaptorStatus::kOk);
    ASSERT_TRUE(ChallengeIsInTheObject());
    Destroy();
    EXPECT_FALSE(ChallengeIsInTheObject());
}
TEST_F(ErasureTest, AFailedHandshakeLeavesNeitherKeyNorChallenge) {
    for (CryptoStatus KnownValuesProvider::*const step : kSteps) {
        provider_.*step=CryptoStatus::kHwFault;
        EXPECT_EQ(Handshake(),AdaptorStatus::kProtocolError);
        EXPECT_FALSE(KeyIsInTheObject());
        EXPECT_FALSE(ChallengeIsInTheObject());
        provider_.*step=CryptoStatus::kOk;
    }
}
TEST_F(ErasureTest, AHandshakeLeavesNothingOnTheStack) {
    ASSERT_EQ(HandshakeOnTheOtherStack(),AdaptorStatus::kOk);
    EXPECT_FALSE(Contains(g_stack,kKeyValue));
    EXPECT_FALSE(Contains(g_stack,kChallengeValue));
}
TEST_F(ErasureTest, AFailedHandshakeLeavesNothingOnTheStack) {
    for (CryptoStatus KnownValuesProvider::*const step : kSteps) {
        provider_.*step=CryptoStatus::kHwFault;
        EXPECT_EQ(HandshakeOnTheOtherStack(),AdaptorStatus::kProtocolError);
        EXPECT_FALSE(Contains(g_stack,kKeyValue));
        EXPECT_FALSE(Contains(g_stack,kChallengeValue));
        provider_.*step=CryptoStatus::kOk;
    }
}

} // namespace test
} // namespace zzta

int main(int argc, char** argv) {
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
