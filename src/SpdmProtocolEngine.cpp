// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        SpdmProtocolEngine.cpp
 * @brief       Implements the SpdmProtocolEngine, a four-state finite state machine
 *              for the challenge-response handshake between a zone ECU and the zonal
 *              gateway. The handshake is modeled on SPDM (DMTF DSP0274); the frames
 *              are those of this repository.
 *              The implementation enforces strict state-transition guards so that any
 *              out-of-sequence protocol message is rejected with SpdmStatus::kInvalidState,
 *              satisfying the Authentication Bypass threat (THREAT-03) identified in the
 *              project TARA. All cryptographic operations (nonce generation, SHA-256
 *              digest, ECC-P256 verification, HKDF key derivation) are delegated to the
 *              injected CryptoPlatformInterface PAL, keeping this file free of any
 *              hardware or OS dependency. Secret material is sanitized via volatile
 *              byte-write loops whenever a handshake ends, in the engine and in local
 *              copies, so that no key material stays in RAM (THREAT-04 in docs/TARA.md).
 * @project     zonal-zero-trust-authenticator
 * @standards   AUTOSAR C++14, ISO/SAE 21434, UN R155, ISO 26262 ASIL D
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * @note        Reference implementation, see "Status and limitations" in README.md.
 * =====================================================================================
 */

#include "zzta/SpdmProtocolEngine.hpp"

#include <cstring>  // std::memcpy, std::memset

namespace zzta {

namespace {

/** @brief Zeroes key material; the volatile access keeps the compiler from removing it. */
template <std::size_t N>
void Erase(std::array<uint8_t, N>& data) noexcept
{
    volatile uint8_t* p{data.data()};
    for (std::size_t i{0U}; i < N; ++i) { p[i] = 0U; }
}

} // anonymous namespace

// Out-of-line definition required for ODR use of static constexpr member
// (C++14 §9.4.2/3, inline variable semantics not available until C++17)
constexpr std::array<uint8_t, 4U> SpdmProtocolEngine::kSupportedVersion;

// ─────────────────────────────────────────────────────────────────────────────
// Constructor, destructor
// ─────────────────────────────────────────────────────────────────────────────

SpdmProtocolEngine::SpdmProtocolEngine(
    CryptoPlatformInterface& crypto_pal,
    const KnownPeerEntry*    peer_table,
    std::size_t              peer_count) noexcept
    : crypto_pal_{crypto_pal}
    , peer_table_{peer_table}
    , peer_count_{(peer_count <= kMaxKnownPeers) ? peer_count : kMaxKnownPeers}
    , state_{State::kUnauthenticated}
    , pending_nonce_{}
    , pending_client_id_{}
    , authenticated_client_id_{}
{
}

SpdmProtocolEngine::~SpdmProtocolEngine()
{
    SanitiseSecretMaterial();
}

// ─────────────────────────────────────────────────────────────────────────────
// ProcessAuthRequest
// ─────────────────────────────────────────────────────────────────────────────

SpdmStatus SpdmProtocolEngine::ProcessAuthRequest(
    const SpdmAuthRequest& request) noexcept
{
    // ── Guard: idle, or the same request again while its challenge is open ────
    if ((state_ != State::kUnauthenticated) && (state_ != State::kChallengeSent))
    {
        return (state_ == State::kAuthenticated)
            ? SpdmStatus::kAlreadyAuthenticated
            : SpdmStatus::kInvalidState;
    }

    // ── Version check ─────────────────────────────────────────────────────────
    // The frame format of this repository has one version, {0x01, 0x10, 0x00, 0x00}.
    bool version_ok{true};
    for (std::size_t i{0U}; i < request.version.size(); ++i)
    {
        if (request.version[i] != kSupportedVersion[i])
        {
            version_ok = false;
            break;
        }
    }
    if (!version_ok)
    {
        return SpdmStatus::kVersionMismatch;
    }

    // ── Repeated request ──────────────────────────────────────────────────────
    // A lost challenge must not block the peer, and a request that anybody on the
    // network can send must not invalidate a challenge that is being answered: the
    // same peer gets the same challenge again, any other peer is refused.
    if (state_ == State::kChallengeSent)
    {
        return IsSameClient(request.client_id, pending_client_id_)
            ? SpdmStatus::kOk
            : SpdmStatus::kInvalidState;
    }

    // ── Peer registration check ───────────────────────────────────────────────
    // The requesting client must appear in the peer table. An unknown peer is
    // rejected before the random number generator is used (THREAT-07).
    EccPublicKey dummy_key{};
    if (!FindPeerPublicKey(request.client_id, dummy_key))
    {
        // Not in the known-peer table, silently drop.
        return SpdmStatus::kSignatureInvalid;
    }

    // ── Generate 256-bit challenge nonce ──────────────────────────────────────
    const CryptoStatus rng_status{crypto_pal_.GenerateRandomNonce(pending_nonce_)};
    if (rng_status != CryptoStatus::kOk)
    {
        // The generator may have written a part of the nonce.
        SanitiseSecretMaterial();
        return SpdmStatus::kCryptoError;
    }

    // ── Latch client identity ─────────────────────────────────────────────────
    std::memcpy(pending_client_id_.data(),
                request.client_id.data(),
                kClientIdLen);

    // ── Advance state ─────────────────────────────────────────────────────────
    state_ = State::kChallengeSent;
    return SpdmStatus::kOk;
}

// ─────────────────────────────────────────────────────────────────────────────
// ProcessAuthResponse
// ─────────────────────────────────────────────────────────────────────────────

SpdmStatus SpdmProtocolEngine::ProcessAuthResponse(
    const SpdmAuthResponse& response,
    SpdmSessionToken&       session_token_out) noexcept
{
    // ── Guard: only valid from kChallengeSent ─────────────────────────────────
    if (state_ != State::kChallengeSent)
    {
        return SpdmStatus::kInvalidState;
    }

    // ── Client ID continuity check ────────────────────────────────────────────
    // The response must name the node that sent the request.
    if (!IsSameClient(response.client_id, pending_client_id_))
    {
        // Mismatch, this is a protocol-level anomaly; revoke immediately.
        Revoke();
        return SpdmStatus::kClientIdMismatch;
    }

    // ── Look up peer public key from .rodata table ───────────────────────────
    EccPublicKey peer_public_key{};
    if (!FindPeerPublicKey(response.client_id, peer_public_key))
    {
        // Should not reach here if ProcessAuthRequest ran correctly, but
        // the check does not rely on it.
        Revoke();
        return SpdmStatus::kSignatureInvalid;
    }

    // ── Compute challenge digest: SHA-256(nonce ∥ client_id) ─────────────────
    Sha256Digest challenge_digest{};
    const CryptoStatus digest_status{
        ComputeChallengeDigest(pending_nonce_, response.client_id, challenge_digest)};
    if (digest_status != CryptoStatus::kOk)
    {
        Revoke();
        return SpdmStatus::kCryptoError;
    }

    // ── Verify ECC-P256 signature ─────────────────────────────────────────────
    const CryptoStatus verify_status{
        crypto_pal_.VerifyEccSignature(challenge_digest, response.signature, peer_public_key)};
    if (verify_status != CryptoStatus::kOk)
    {
        // Invalid signature: revoke session and force re-auth.
        Revoke();
        return (verify_status == CryptoStatus::kVerifyFailed)
            ? SpdmStatus::kSignatureInvalid
            : SpdmStatus::kCryptoError;
    }

    // ── Derive HKDF session key ───────────────────────────────────────────────
    SessionKey derived_key{};
    const CryptoStatus kdf_status{
        crypto_pal_.DeriveSessionKey(pending_nonce_, response.client_id, derived_key)};
    if (kdf_status != CryptoStatus::kOk)
    {
        // The provider may have written a part of the key.
        Erase(derived_key);
        Revoke();
        return SpdmStatus::kCryptoError;
    }

    // ── Populate session token output ─────────────────────────────────────────
    std::memcpy(session_token_out.client_id.data(),
                response.client_id.data(),
                kClientIdLen);
    std::memcpy(session_token_out.session_nonce.data(),
                pending_nonce_.data(),
                kNonceLen);
    std::memcpy(session_token_out.session_key.data(),
                derived_key.data(),
                kSessionKeyLen);

    // ── Latch authenticated identity ──────────────────────────────────────────
    std::memcpy(authenticated_client_id_.data(),
                response.client_id.data(),
                kClientIdLen);

    // ── Sanitize the local copy of the key and the used challenge ─────────────
    // The session token output carries both; nothing else may keep them.
    Erase(derived_key);
    SanitiseSecretMaterial();

    // ── Advance state ─────────────────────────────────────────────────────────
    state_ = State::kAuthenticated;
    return SpdmStatus::kOk;
}

// ─────────────────────────────────────────────────────────────────────────────
// Revoke
// ─────────────────────────────────────────────────────────────────────────────

void SpdmProtocolEngine::Revoke() noexcept
{
    SanitiseSecretMaterial();
    state_ = State::kRevoked;
}

// ─────────────────────────────────────────────────────────────────────────────
// Reset
// ─────────────────────────────────────────────────────────────────────────────

void SpdmProtocolEngine::Reset() noexcept
{
    SanitiseSecretMaterial();
    authenticated_client_id_.fill(0x00U);
    state_ = State::kUnauthenticated;
}

// ─────────────────────────────────────────────────────────────────────────────
// FindPeerPublicKey
// ─────────────────────────────────────────────────────────────────────────────

bool SpdmProtocolEngine::FindPeerPublicKey(
    const ClientId& client_id,
    EccPublicKey&   key_out) const noexcept
{
    if (peer_table_ == nullptr)
    {
        return false;
    }

    for (std::size_t i{0U}; i < peer_count_; ++i)
    {
        if (IsSameClient(client_id, peer_table_[i].client_id))
        {
            key_out = peer_table_[i].public_key;
            return true;
        }
    }
    return false;
}

// ─────────────────────────────────────────────────────────────────────────────
// ComputeChallengeDigest: SHA-256(nonce ∥ client_id)
// ─────────────────────────────────────────────────────────────────────────────

CryptoStatus SpdmProtocolEngine::ComputeChallengeDigest(
    const Nonce&    nonce,
    const ClientId& client_id,
    Sha256Digest&   digest_out) noexcept
{
    // Concatenate nonce ∥ client_id into a stack-local fixed buffer.
    constexpr std::size_t kMsgLen{kNonceLen + kClientIdLen};
    std::array<uint8_t, kMsgLen> msg{};
    std::memcpy(&msg[0],        nonce.data(),     kNonceLen);
    std::memcpy(&msg[kNonceLen], client_id.data(), kClientIdLen);

    const CryptoStatus status{crypto_pal_.ComputeSha256(msg.data(), kMsgLen, digest_out)};
    Erase(msg);
    return status;
}

// ─────────────────────────────────────────────────────────────────────────────
// SanitiseSecretMaterial
// ─────────────────────────────────────────────────────────────────────────────

void SpdmProtocolEngine::SanitiseSecretMaterial() noexcept
{
    Erase(pending_nonce_);
    Erase(pending_client_id_);
}

} // namespace zzta
