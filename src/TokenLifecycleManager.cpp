// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        TokenLifecycleManager.cpp
 * @brief       Implements the TokenLifecycleManager: a session table of fixed size
 *              with a ring buffer for the order of registration. RegisterToken()
 *              keeps one slot per client and replaces the oldest session when the
 *              table is full. EvaluateTokenExpiry() sweeps all slots and calls the
 *              RevocationCallback for each expired entry. Session keys are zeroed
 *              with volatile writes on every path that ends or renews a session. A
 *              counter per client locks it out after kMaxAnomalyCount anomalies
 *              reported within one power cycle (THREAT-08 in docs/TARA.md).
 * @project     zonal-zero-trust-authenticator
 * @standards   AUTOSAR C++14, ISO/SAE 21434, UN R155, ISO 26262 ASIL D
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * @note        Reference implementation, see "Status and limitations" in README.md.
 * =====================================================================================
 */

#include "zzta/TokenLifecycleManager.hpp"

#include <cstring>  // std::memcpy

namespace zzta {

// ─────────────────────────────────────────────────────────────────────────────
// Constructor
// ─────────────────────────────────────────────────────────────────────────────

TokenLifecycleManager::TokenLifecycleManager(RevocationCallback on_revoke) noexcept
    : session_table_{}
    , insertion_order_{}
    , on_revoke_cb_{on_revoke}
{
    // Zero-initialise all table slots explicitly.
    for (std::size_t i{0U}; i < kMaxActiveSessions; ++i)
    {
        session_table_[i].client_id.fill(0x00U);
        session_table_[i].session_key.fill(0x00U);
        session_table_[i].session_nonce.fill(0x00U);
        session_table_[i].issued_at_ms   = 0U;
        session_table_[i].last_seen_ms   = 0U;
        session_table_[i].anomaly_count  = 0U;
        session_table_[i].is_active      = false;
        session_table_[i].is_locked_out  = false;
        session_table_[i].reserved_.fill(0U);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// RegisterToken
// ─────────────────────────────────────────────────────────────────────────────

TlmStatus TokenLifecycleManager::RegisterToken(
    const SpdmSessionToken& token,
    uint64_t                current_time_ms) noexcept
{
    // ── Parameter validation ──────────────────────────────────────────────────
    // Reject an all-zero client_id as it is the sentinel value for an empty slot.
    if (IsZeroId(token.client_id))
    {
        return TlmStatus::kInvalidParam;
    }

    // ── Lockout check ─────────────────────────────────────────────────────────
    if (IsLockedOut(token.client_id))
    {
        return TlmStatus::kLockedOut;
    }

    // ── A slot that already belongs to this client is used again ─────────────
    // One client never has two slots: its anomaly count stays with it, and a stale
    // entry cannot hide the live one. A live session is renewed in place, so the
    // revocation callback does not run.
    std::size_t target_idx{0U};
    if (FindSlotByClientId(token.client_id, target_idx))
    {
        ZeroSlotSecrets(target_idx);
        insertion_order_.Remove(target_idx);
    }
    else
    {
        if (!FindFreeSlot(target_idx))
        {
            // Table is full: the session that was registered first gives way.
            if (!insertion_order_.Pop(target_idx))
            {
                // Every slot is locked out.
                return TlmStatus::kTableFull;
            }
            const ClientId evicted_id{session_table_[target_idx].client_id};
            ZeroSlotSecrets(target_idx);
            session_table_[target_idx].is_active = false;
            NotifyRevocation(evicted_id);
        }
        // The slot changes hands: the count of its former client does not go with it.
        session_table_[target_idx].anomaly_count = 0U;
        session_table_[target_idx].is_locked_out = false;
    }

    // ── Populate new slot ─────────────────────────────────────────────────────
    TokenSlot& slot{session_table_[target_idx]};
    std::memcpy(slot.client_id.data(),     token.client_id.data(),     kClientIdLen);
    std::memcpy(slot.session_key.data(),   token.session_key.data(),   kSessionKeyLen);
    std::memcpy(slot.session_nonce.data(), token.session_nonce.data(), kNonceLen);
    slot.issued_at_ms  = current_time_ms;
    slot.last_seen_ms  = current_time_ms;
    // anomaly_count of a returning client stays, so that a new handshake does not
    // clear it (THREAT-08 / CM-08). It is cleared by a power cycle.
    slot.is_active     = true;

    // ── Record insertion order ────────────────────────────────────────────────
    static_cast<void>(insertion_order_.Push(target_idx));

    return TlmStatus::kOk;
}

// ─────────────────────────────────────────────────────────────────────────────
// ValidateToken
// ─────────────────────────────────────────────────────────────────────────────

TlmStatus TokenLifecycleManager::ValidateToken(
    const ClientId& client_id,
    uint64_t        current_time_ms,
    SessionKey*     key_out) noexcept
{
    // ── Lockout check ─────────────────────────────────────────────────────────
    if (IsLockedOut(client_id))
    {
        return TlmStatus::kLockedOut;
    }

    // ── Find slot ─────────────────────────────────────────────────────────────
    std::size_t idx{0U};
    if (!FindSlotByClientId(client_id, idx))
    {
        return TlmStatus::kNotFound;
    }

    TokenSlot& slot{session_table_[idx]};
    if (!slot.is_active)
    {
        return TlmStatus::kNotFound;
    }

    // ── Expiry check ──────────────────────────────────────────────────────────
    const uint64_t age_ms{current_time_ms - slot.issued_at_ms};
    if (age_ms > kTokenLifetimeMs)
    {
        // Lazy expiry, the slot will also be caught by EvaluateTokenExpiry(),
        // but we expire it immediately here to avoid returning a stale key.
        ZeroSlotSecrets(idx);
        slot.is_active = false;
        insertion_order_.Remove(idx);
        NotifyRevocation(client_id);
        return TlmStatus::kNotFound;
    }

    // ── Update activity timestamp ─────────────────────────────────────────────
    slot.last_seen_ms = current_time_ms;

    // ── Optionally copy out session key ───────────────────────────────────────
    if (key_out != nullptr)
    {
        std::memcpy(key_out->data(), slot.session_key.data(), kSessionKeyLen);
    }

    return TlmStatus::kOk;
}

// ─────────────────────────────────────────────────────────────────────────────
// RevokeToken
// ─────────────────────────────────────────────────────────────────────────────

TlmStatus TokenLifecycleManager::RevokeToken(
    const ClientId& client_id,
    bool            is_anomaly) noexcept
{
    std::size_t idx{0U};
    if (!FindSlotByClientId(client_id, idx))
    {
        return TlmStatus::kNotFound;
    }

    TokenSlot& slot{session_table_[idx]};

    // ── Anomaly counter ───────────────────────────────────────────────────────
    if (is_anomaly && (slot.anomaly_count < 0xFFU))
    {
        ++slot.anomaly_count;
        if (slot.anomaly_count >= kMaxAnomalyCount)
        {
            // Lock out this client for the remainder of the power cycle.
            slot.is_locked_out = true;
        }
    }

    // ── Invalidate session ────────────────────────────────────────────────────
    ZeroSlotSecrets(idx);
    slot.is_active = false;
    insertion_order_.Remove(idx);
    NotifyRevocation(client_id);

    return TlmStatus::kOk;
}

// ─────────────────────────────────────────────────────────────────────────────
// EvaluateTokenExpiry: periodic session monitoring
// ─────────────────────────────────────────────────────────────────────────────

void TokenLifecycleManager::EvaluateTokenExpiry(uint64_t current_time_ms) noexcept
{
    for (std::size_t i{0U}; i < kMaxActiveSessions; ++i)
    {
        TokenSlot& slot{session_table_[i]};

        if (!slot.is_active)
        {
            continue;
        }

        // Unsigned arithmetic: a clock that runs backwards gives a very large age,
        // so the session ends.
        const uint64_t age_ms{current_time_ms - slot.issued_at_ms};

        if (age_ms > kTokenLifetimeMs)
        {
            // Capture client_id before zeroing the slot.
            ClientId expired_id{};
            std::memcpy(expired_id.data(), slot.client_id.data(), kClientIdLen);

            ZeroSlotSecrets(i);
            slot.is_active = false;
            insertion_order_.Remove(i);
            NotifyRevocation(expired_id);
        }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
// GetActiveSessionCount
// ─────────────────────────────────────────────────────────────────────────────

std::size_t TokenLifecycleManager::GetActiveSessionCount() const noexcept
{
    std::size_t count{0U};
    for (std::size_t i{0U}; i < kMaxActiveSessions; ++i)
    {
        if (session_table_[i].is_active)
        {
            ++count;
        }
    }
    return count;
}

// ─────────────────────────────────────────────────────────────────────────────
// IsLockedOut
// ─────────────────────────────────────────────────────────────────────────────

bool TokenLifecycleManager::IsLockedOut(const ClientId& client_id) const noexcept
{
    std::size_t idx{0U};
    if (FindSlotByClientId(client_id, idx))
    {
        return session_table_[idx].is_locked_out;
    }
    return false;
}

// ─────────────────────────────────────────────────────────────────────────────
// IsZeroId (private)
// ─────────────────────────────────────────────────────────────────────────────

bool TokenLifecycleManager::IsZeroId(const ClientId& client_id) noexcept
{
    volatile uint8_t id_check{0U};
    for (std::size_t i{0U}; i < kClientIdLen; ++i)
    {
        id_check = static_cast<uint8_t>(id_check | client_id[i]);
    }
    return (id_check == 0U);
}

// ─────────────────────────────────────────────────────────────────────────────
// FindSlotByClientId (private)
// ─────────────────────────────────────────────────────────────────────────────

bool TokenLifecycleManager::FindSlotByClientId(
    const ClientId& client_id,
    std::size_t&    idx_out) const noexcept
{
    // An empty slot holds an identifier of zeros. It belongs to nobody: a report about
    // such a client must not count against the slot or lock it out.
    if (IsZeroId(client_id))
    {
        return false;
    }

    for (std::size_t i{0U}; i < kMaxActiveSessions; ++i)
    {
        volatile uint8_t diff{0U};
        for (std::size_t j{0U}; j < kClientIdLen; ++j)
        {
            diff = static_cast<uint8_t>(diff | (client_id[j] ^ session_table_[i].client_id[j]));
        }
        if (diff == 0U)
        {
            idx_out = i;
            return true;
        }
    }
    return false;
}

// ─────────────────────────────────────────────────────────────────────────────
// FindFreeSlot (private)
// ─────────────────────────────────────────────────────────────────────────────

bool TokenLifecycleManager::FindFreeSlot(std::size_t& idx_out) const noexcept
{
    // A slot without a history first, so that the anomaly count of an absent client
    // survives as long as there is room.
    bool found{false};
    for (std::size_t i{0U}; i < kMaxActiveSessions; ++i)
    {
        const TokenSlot& slot{session_table_[i]};
        if (slot.is_active || slot.is_locked_out)
        {
            continue;
        }
        if (slot.anomaly_count == 0U)
        {
            idx_out = i;
            return true;
        }
        if (!found)
        {
            idx_out = i;
            found   = true;
        }
    }
    return found;
}

// ─────────────────────────────────────────────────────────────────────────────
// ZeroSlotSecrets (private)
// ─────────────────────────────────────────────────────────────────────────────

void TokenLifecycleManager::ZeroSlotSecrets(std::size_t idx) noexcept
{
    TokenSlot& slot{session_table_[idx]};

    // Volatile byte-write loop: prevents compiler dead-store elimination.
    volatile uint8_t* key_p{slot.session_key.data()};
    for (std::size_t i{0U}; i < kSessionKeyLen; ++i) { key_p[i]   = 0U; }

    volatile uint8_t* nonce_p{slot.session_nonce.data()};
    for (std::size_t i{0U}; i < kNonceLen; ++i)      { nonce_p[i] = 0U; }

    slot.issued_at_ms = 0U;
    slot.last_seen_ms = 0U;
}

// ─────────────────────────────────────────────────────────────────────────────
// NotifyRevocation (private)
// ─────────────────────────────────────────────────────────────────────────────

void TokenLifecycleManager::NotifyRevocation(const ClientId& client_id) noexcept
{
    if (on_revoke_cb_ != nullptr)
    {
        on_revoke_cb_(client_id);
    }
}

} // namespace zzta
