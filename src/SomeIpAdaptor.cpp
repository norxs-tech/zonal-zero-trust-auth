// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        SomeIpAdaptor.cpp
 * @brief       Implements the SomeIpAdaptor: from the SOME/IP service-discovery
 *              event through the handshake to the session key. The adaptor owns one
 *              SpdmProtocolEngine per zone node and one TokenLifecycleManager. The
 *              two are kept apart on purpose: whatever happens in a handshake, which
 *              anybody on the network can start or disturb, leaves an established
 *              session alone. Frames are copied into local structures with
 *              std::memcpy, so there is no aliasing of the receive buffer.
 * @project     zonal-zero-trust-authenticator
 * @standards   AUTOSAR C++14, ISO/SAE 21434, UN R155, ISO 26262 ASIL-D,
 *              AUTOSAR SWS_SomeIpTp, AUTOSAR SWS_SD
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * @note        This is a reference implementation showcasing norxs's SOA architecture.
 * =====================================================================================
 */

#include "zzta/SomeIpAdaptor.hpp"

#include <cstring>   // std::memcpy

namespace zzta {

namespace {

/** @brief Zeroes key material; the volatile access keeps the compiler from removing it. */
void ZeroToken(SpdmSessionToken& token) noexcept
{
    volatile uint8_t* key_p{token.session_key.data()};
    for (std::size_t i{0U}; i < kSessionKeyLen; ++i) { key_p[i] = 0U; }

    volatile uint8_t* nonce_p{token.session_nonce.data()};
    for (std::size_t i{0U}; i < kNonceLen; ++i) { nonce_p[i] = 0U; }
}

} // anonymous namespace

// ─────────────────────────────────────────────────────────────────────────────
// Constructor
//
// SpdmProtocolEngine has no default constructor, so the engines are listed one by
// one. The assertion below fails when kMaxZoneSlots changes and the list does not.
// ─────────────────────────────────────────────────────────────────────────────

static_assert(kMaxZoneSlots == 8U,
    "The engine list in the constructor of SomeIpAdaptor has eight entries.");

SomeIpAdaptor::SomeIpAdaptor(
    CryptoPlatformInterface& crypto_pal,
    const KnownPeerEntry*    peer_table,
    std::size_t              peer_count,
    TransmitCallback         on_transmit,
    RevocationCallback       on_revoke) noexcept
    : engines_{{
          SpdmProtocolEngine{crypto_pal, peer_table, peer_count},
          SpdmProtocolEngine{crypto_pal, peer_table, peer_count},
          SpdmProtocolEngine{crypto_pal, peer_table, peer_count},
          SpdmProtocolEngine{crypto_pal, peer_table, peer_count},
          SpdmProtocolEngine{crypto_pal, peer_table, peer_count},
          SpdmProtocolEngine{crypto_pal, peer_table, peer_count},
          SpdmProtocolEngine{crypto_pal, peer_table, peer_count},
          SpdmProtocolEngine{crypto_pal, peer_table, peer_count}
      }}
    , slot_records_{}
    , tlm_{on_revoke}
    , on_transmit_{on_transmit}
    , peer_table_{peer_table}
    , peer_count_{(peer_count <= kMaxKnownPeers) ? peer_count : kMaxKnownPeers}
    , failed_handshakes_{0U}
{
    // Initialise all slot records to unoccupied.
    for (std::size_t i{0U}; i < kMaxZoneSlots; ++i)
    {
        slot_records_[i].client_id.fill(0x00U);
        slot_records_[i].is_occupied = false;
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// OnPeerOffered
// ─────────────────────────────────────────────────────────────────────────────

AdaptorStatus SomeIpAdaptor::OnPeerOffered(const ClientId& client_id) noexcept
{
    // ── Validate input ────────────────────────────────────────────────────────
    volatile uint8_t id_check{0U};
    for (std::size_t i{0U}; i < kClientIdLen; ++i)
    {
        id_check = static_cast<uint8_t>(id_check | client_id[i]);
    }
    if (id_check == 0U)
    {
        return AdaptorStatus::kInvalidParam;
    }

    // ── Check lockout ─────────────────────────────────────────────────────────
    if (tlm_.IsLockedOut(client_id))
    {
        return AdaptorStatus::kLockedOut;
    }

    // ── Only nodes of the peer table get a slot ───────────────────────────────
    // Offers are not authenticated. Without this check eight invented identifiers
    // would take all slots and keep the real nodes out.
    if (!IsKnownPeer(client_id))
    {
        return AdaptorStatus::kUnknownPeer;
    }

    // ── Peer already has a slot: offers are repeated cyclically ───────────────
    std::size_t existing_slot{0U};
    if (FindSlot(client_id, existing_slot))
    {
        // A revoked node may start again. A handshake in progress goes on.
        if (engines_[existing_slot].GetState() == SpdmProtocolEngine::State::kRevoked)
        {
            engines_[existing_slot].Reset();
        }
        return AdaptorStatus::kOk;
    }

    // ── Find a free slot ──────────────────────────────────────────────────────
    std::size_t free_slot{0U};
    if (!FindFreeEngineSlot(free_slot))
    {
        return AdaptorStatus::kSlotExhausted;
    }

    // ── Assign the slot ───────────────────────────────────────────────────────
    slot_records_[free_slot].client_id   = client_id;
    slot_records_[free_slot].is_occupied = true;
    engines_[free_slot].Reset();

    return AdaptorStatus::kOk;
}

// ─────────────────────────────────────────────────────────────────────────────
// OnAuthRequest
// ─────────────────────────────────────────────────────────────────────────────

AdaptorStatus SomeIpAdaptor::OnAuthRequest(
    const uint8_t* payload,
    std::size_t    payload_len) noexcept
{
    if ((payload == nullptr) || (payload_len != sizeof(SpdmAuthRequest)))
    {
        return AdaptorStatus::kInvalidFrame;
    }

    // ── Deserialise frame (std::memcpy avoids strict-aliasing UB) ─────────────
    SpdmAuthRequest request{};
    std::memcpy(&request, payload, sizeof(SpdmAuthRequest));

    // ── Find engine slot ──────────────────────────────────────────────────────
    std::size_t slot{0U};
    if (!FindSlot(request.client_id, slot))
    {
        return AdaptorStatus::kUnknownPeer;
    }

    if (tlm_.IsLockedOut(request.client_id))
    {
        return AdaptorStatus::kLockedOut;
    }
    if (on_transmit_ == nullptr)
    {
        // The challenge could not be sent, so no handshake is started.
        return AdaptorStatus::kInvalidParam;
    }

    // ── Renewal ───────────────────────────────────────────────────────────────
    // An authenticated node may start a new handshake at any time. Its session stays
    // valid until the new one is registered or its lifetime ends.
    if (engines_[slot].GetState() == SpdmProtocolEngine::State::kAuthenticated)
    {
        engines_[slot].Reset();
    }

    // ── Forward to engine ─────────────────────────────────────────────────────
    const SpdmStatus spdm_st{engines_[slot].ProcessAuthRequest(request)};
    if (spdm_st != SpdmStatus::kOk)
    {
        return AdaptorStatus::kProtocolError;
    }

    // ── Transmit 32-byte challenge nonce to zone node ─────────────────────────
    const Nonce& nonce{engines_[slot].GetPendingChallenge()};
    on_transmit_(request.client_id,
                 kSomeIpMethodIdChallenge,
                 nonce.data(),
                 kNonceLen);

    return AdaptorStatus::kOk;
}

// ─────────────────────────────────────────────────────────────────────────────
// OnAuthResponse
// ─────────────────────────────────────────────────────────────────────────────

AdaptorStatus SomeIpAdaptor::OnAuthResponse(
    const uint8_t* payload,
    std::size_t    payload_len,
    uint64_t       current_time_ms) noexcept
{
    if ((payload == nullptr) || (payload_len != sizeof(SpdmAuthResponse)))
    {
        return AdaptorStatus::kInvalidFrame;
    }

    // ── Deserialise ───────────────────────────────────────────────────────────
    SpdmAuthResponse response{};
    std::memcpy(&response, payload, sizeof(SpdmAuthResponse));

    // ── Find engine slot ──────────────────────────────────────────────────────
    std::size_t slot{0U};
    if (!FindSlot(response.client_id, slot))
    {
        return AdaptorStatus::kUnknownPeer;
    }

    // ── A response nobody asked for ───────────────────────────────────────────
    // The sender is not authenticated: the frame is dropped and an established
    // session of the same identifier is left alone.
    if (engines_[slot].GetState() != SpdmProtocolEngine::State::kChallengeSent)
    {
        CountFailedHandshake();
        return AdaptorStatus::kProtocolError;
    }

    // ── Complete handshake ────────────────────────────────────────────────────
    SpdmSessionToken token{};
    const SpdmStatus spdm_st{engines_[slot].ProcessAuthResponse(response, token)};
    if (spdm_st != SpdmStatus::kOk)
    {
        // The challenge is used up; the node may ask for a new one at once.
        engines_[slot].Reset();
        CountFailedHandshake();
        return AdaptorStatus::kProtocolError;
    }

    // ── Register session token ────────────────────────────────────────────────
    const TlmStatus tlm_st{tlm_.RegisterToken(token, current_time_ms)};
    ZeroToken(token);
    if (tlm_st != TlmStatus::kOk)
    {
        engines_[slot].Revoke();
        return (tlm_st == TlmStatus::kLockedOut)
            ? AdaptorStatus::kLockedOut
            : AdaptorStatus::kSessionError;
    }

    return AdaptorStatus::kOk;
}

// ─────────────────────────────────────────────────────────────────────────────
// OnSessionTick
// ─────────────────────────────────────────────────────────────────────────────

void SomeIpAdaptor::OnSessionTick(uint64_t current_time_ms) noexcept
{
    tlm_.EvaluateTokenExpiry(current_time_ms);
}

// ─────────────────────────────────────────────────────────────────────────────
// IsSessionActive
// ─────────────────────────────────────────────────────────────────────────────

AdaptorStatus SomeIpAdaptor::IsSessionActive(
    const ClientId& client_id,
    uint64_t        current_time_ms,
    SessionKey*     key_out) noexcept
{
    if (tlm_.IsLockedOut(client_id))
    {
        return AdaptorStatus::kLockedOut;
    }

    const TlmStatus st{tlm_.ValidateToken(client_id, current_time_ms, key_out)};

    if (st == TlmStatus::kOk)
    {
        return AdaptorStatus::kOk;
    }
    if (st == TlmStatus::kLockedOut)
    {
        return AdaptorStatus::kLockedOut;
    }
    return AdaptorStatus::kNotAuthenticated;
}

// ─────────────────────────────────────────────────────────────────────────────
// RevokeSession
// ─────────────────────────────────────────────────────────────────────────────

AdaptorStatus SomeIpAdaptor::RevokeSession(
    const ClientId& client_id,
    bool            is_anomaly) noexcept
{
    // A handshake of this client ends too. It may start again after its next offer.
    std::size_t slot{0U};
    if (FindSlot(client_id, slot))
    {
        engines_[slot].Revoke();
    }

    const TlmStatus st{tlm_.RevokeToken(client_id, is_anomaly)};
    return (st == TlmStatus::kOk) ? AdaptorStatus::kOk : AdaptorStatus::kUnknownPeer;
}

// ─────────────────────────────────────────────────────────────────────────────
// GetActiveSessionCount
// ─────────────────────────────────────────────────────────────────────────────

std::size_t SomeIpAdaptor::GetActiveSessionCount() const noexcept
{
    return tlm_.GetActiveSessionCount();
}

// ─────────────────────────────────────────────────────────────────────────────
// FindSlot (private)
// ─────────────────────────────────────────────────────────────────────────────

bool SomeIpAdaptor::FindSlot(
    const ClientId& client_id,
    std::size_t&    slot_out) const noexcept
{
    for (std::size_t i{0U}; i < kMaxZoneSlots; ++i)
    {
        if (!slot_records_[i].is_occupied)
        {
            continue;
        }
        volatile uint8_t diff{0U};
        for (std::size_t j{0U}; j < kClientIdLen; ++j)
        {
            diff = static_cast<uint8_t>(
                diff | (client_id[j] ^ slot_records_[i].client_id[j]));
        }
        if (diff == 0U)
        {
            slot_out = i;
            return true;
        }
    }
    return false;
}

// ─────────────────────────────────────────────────────────────────────────────
// FindFreeEngineSlot (private)
// ─────────────────────────────────────────────────────────────────────────────

bool SomeIpAdaptor::FindFreeEngineSlot(std::size_t& slot_out) const noexcept
{
    for (std::size_t i{0U}; i < kMaxZoneSlots; ++i)
    {
        if (!slot_records_[i].is_occupied)
        {
            slot_out = i;
            return true;
        }
    }
    return false;
}

// ─────────────────────────────────────────────────────────────────────────────
// IsKnownPeer (private)
// ─────────────────────────────────────────────────────────────────────────────

bool SomeIpAdaptor::IsKnownPeer(const ClientId& client_id) const noexcept
{
    if (peer_table_ == nullptr)
    {
        return false;
    }
    for (std::size_t i{0U}; i < peer_count_; ++i)
    {
        if (peer_table_[i].client_id == client_id)
        {
            return true;
        }
    }
    return false;
}

// ─────────────────────────────────────────────────────────────────────────────
// CountFailedHandshake (private)
// ─────────────────────────────────────────────────────────────────────────────

void SomeIpAdaptor::CountFailedHandshake() noexcept
{
    if (failed_handshakes_ < 0xFFFFFFFFU)
    {
        ++failed_handshakes_;
    }
}

} // namespace zzta
