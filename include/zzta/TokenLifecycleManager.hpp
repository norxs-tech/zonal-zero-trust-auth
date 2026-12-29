// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        TokenLifecycleManager.hpp
 * @brief       Declares the TokenLifecycleManager, which governs the validity, expiration,
 *              and proactive revocation of dynamic SPDM session tokens produced by the
 *              SpdmProtocolEngine, operating exclusively on zero-heap, compile-time-fixed
 *              data structures. The manager maintains an active session table as a
 *              std::array of TokenSlot records and a companion static circular buffer
 *              that tracks the order of registration, so that the oldest session gives
 *              way when the table is full. The periodic method EvaluateTokenExpiry()
 *              scans all active slots against the current timestamp and invalidates
 *              any token older than kTokenLifetimeMs. The end of a session is reported
 *              through the RevocationCallback function pointer.
 * @project     zonal-zero-trust-authenticator
 * @standards   AUTOSAR C++14, ISO/SAE 21434, UN R155, ISO 26262 ASIL D
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * @note        Reference implementation, see "Status and limitations" in README.md.
 * =====================================================================================
 */

#ifndef ZZTA_TOKEN_LIFECYCLE_MANAGER_HPP
#define ZZTA_TOKEN_LIFECYCLE_MANAGER_HPP

#include "zzta/CryptoPlatformInterface.hpp"
#include "zzta/SpdmProtocolEngine.hpp"

#include <array>
#include <cstdint>
#include <cstddef>

namespace zzta {

// ─────────────────────────────────────────────────────────────────────────────
// Compile-time policy constants
// ─────────────────────────────────────────────────────────────────────────────

/** @brief Maximum number of concurrently active session tokens.
 *
 *  Must match the number of zone node slots provisioned in the Zonal Gateway
 *  hardware design. Changing this value changes the static memory budget.
 */
static constexpr std::size_t kMaxActiveSessions{8U};

/** @brief Session token lifetime in milliseconds (default: 30 seconds).
 *
 *  Bounds the time for which a stolen session key can be used (THREAT-06 in
 *  docs/TARA.md). A project sets the value from its own risk assessment.
 *  Minimum allowed value: 1000U (1 second).
 */
static constexpr uint64_t kTokenLifetimeMs{30'000U};
static_assert(kTokenLifetimeMs >= 1'000U,
    "Token lifetime must be at least 1 second to allow SPDM re-authentication.");

/** @brief Number of reported anomalies after which a client is locked out.
 *
 *  Counts the anomalies that the integration reports for a client with
 *  RevokeToken(client_id, true), for example from an intrusion detection system.
 *  The lockout lasts until the next power cycle. Failed handshakes do not count:
 *  anybody on the network could send them in the name of another node and lock it
 *  out (THREAT-08 in docs/TARA.md).
 */
static constexpr uint8_t kMaxAnomalyCount{3U};

// ─────────────────────────────────────────────────────────────────────────────
// Return codes
// ─────────────────────────────────────────────────────────────────────────────

/**
 * @brief Status codes returned by TokenLifecycleManager operations.
 */
enum class TlmStatus : uint8_t
{
    kOk             = 0x00U, ///< Operation completed successfully.
    kTableFull      = 0x01U, ///< No free slot available (all kMaxActiveSessions in use).
    kNotFound       = 0x02U, ///< Specified client_id not found in the active table.
    kAlreadyExists  = 0x03U, ///< A live session for client_id already exists.
    kLockedOut      = 0x04U, ///< Client is locked out after exceeding anomaly threshold.
    kInvalidParam   = 0x05U  ///< Null pointer or invalid argument supplied.
};

// ─────────────────────────────────────────────────────────────────────────────
// RevocationCallback
// ─────────────────────────────────────────────────────────────────────────────

/**
 * @brief Function pointer type for token expiry / revocation notification.
 *
 * When EvaluateTokenExpiry() or RevokeToken() invalidates a session, this
 * callback is invoked to allow the owning code (e.g. the SOME/IP session
 * manager) to tear down the associated communication channel and trigger
 * a re-authentication sequence on the corresponding SpdmProtocolEngine.
 *
 * The callback runs synchronously in the EvaluateTokenExpiry() call context.
 * Implementations MUST NOT block, allocate heap memory, or call back into
 * the TokenLifecycleManager (no re-entrancy guarantee).
 *
 * @param client_id  The 64-bit identifier of the invalidated session.
 */
using RevocationCallback = void (*)(const ClientId& client_id) /* noexcept is part of the type from C++17 */;

// ─────────────────────────────────────────────────────────────────────────────
// TokenSlot: internal representation of one active session
// ─────────────────────────────────────────────────────────────────────────────

/**
 * @brief A single entry in the active session table.
 *
 * All fields are value-initialized; the is_active flag acts as the validity
 * sentinel. Slot reuse is only permitted when is_active == false.
 *
 * sizeof(TokenSlot) is at most 128 bytes (static_assert), so the table needs at most
 * 1 KB.
 */
struct TokenSlot
{
    ClientId   client_id;              ///< Authenticated node identifier.
    SessionKey session_key;            ///< Active AES-256 session key.
    Nonce      session_nonce;          ///< Challenge nonce used during handshake.
    uint64_t   issued_at_ms;           ///< System timestamp at token issuance (ms).
    uint64_t   last_seen_ms;           ///< Timestamp of most recent validated message.
    uint8_t    anomaly_count;          ///< Running count of anomaly events for this peer.
    bool       is_active;              ///< True iff this slot holds a valid session.
    bool       is_locked_out;          ///< True iff this client is permanently banned.

    // Explicit padding.
    std::array<uint8_t, 3U> reserved_{{0U, 0U, 0U}};
};
static_assert(sizeof(TokenSlot) <= 128U,
    "TokenSlot exceeds 128 bytes: review field layout to meet MCU memory budget.");

// ─────────────────────────────────────────────────────────────────────────────
// StaticCircularBuffer: zero-alloc, compile-time-capacity FIFO
// ─────────────────────────────────────────────────────────────────────────────

/**
 * @brief A zero-allocation circular buffer of indices into the session table.
 *
 * Used by TokenLifecycleManager to keep the order in which the sessions were
 * registered. Capacity is fixed at compile time to kMaxActiveSessions.
 *
 * @note Not thread-safe. The caller serializes the access.
 *
 * @tparam N  Buffer capacity; must equal kMaxActiveSessions.
 */
template<std::size_t N>
class StaticCircularBuffer final
{
    static_assert(N > 0U, "Buffer capacity must be greater than zero.");

public:
    StaticCircularBuffer() noexcept
        : buf_{}
        , head_{0U}
        , tail_{0U}
        , count_{0U}
    {
        buf_.fill(0U);
    }

    /** @return true if the buffer contains no elements. */
    [[nodiscard]] bool IsEmpty() const noexcept { return count_ == 0U; }

    /** @return true if the buffer has reached capacity N. */
    [[nodiscard]] bool IsFull()  const noexcept { return count_ == N; }

    /** @return Number of elements currently stored. */
    [[nodiscard]] std::size_t Size() const noexcept { return count_; }

    /**
     * @brief Enqueues a slot index.
     * @param idx  Slot index to enqueue (0 ≤ idx < N).
     * @return true on success; false if the buffer is full.
     */
    [[nodiscard]] bool Push(std::size_t idx) noexcept
    {
        if (IsFull()) { return false; }
        buf_[tail_] = static_cast<uint8_t>(idx);
        tail_ = (tail_ + 1U) % N;
        ++count_;
        return true;
    }

    /**
     * @brief Dequeues the oldest slot index.
     * @param[out] idx_out  Receives the dequeued index.
     * @return true on success; false if the buffer is empty.
     */
    [[nodiscard]] bool Pop(std::size_t& idx_out) noexcept
    {
        if (IsEmpty()) { return false; }
        idx_out = static_cast<std::size_t>(buf_[head_]);
        head_ = (head_ + 1U) % N;
        --count_;
        return true;
    }

    /**
     * @brief Removes all occurrences of idx from the buffer.
     *
     * Used when a session ends. The remaining elements keep their order.
     *
     * @param idx  Slot index to remove.
     */
    void Remove(std::size_t idx) noexcept
    {
        std::array<uint8_t, N> temp{};
        std::size_t new_count{0U};
        for (std::size_t i{0U}; i < count_; ++i)
        {
            const std::size_t pos{(head_ + i) % N};
            if (buf_[pos] != static_cast<uint8_t>(idx))
            {
                temp[new_count++] = buf_[pos];
            }
        }
        buf_  = temp;
        head_ = 0U;
        tail_ = new_count % N;
        count_ = new_count;
    }

private:
    std::array<uint8_t, N> buf_;   ///< Ring buffer storage.
    std::size_t            head_;  ///< Read index.
    std::size_t            tail_;  ///< Write index.
    std::size_t            count_; ///< Number of valid elements.
};

// ─────────────────────────────────────────────────────────────────────────────
// TokenLifecycleManager
// ─────────────────────────────────────────────────────────────────────────────

/**
 * @brief Manages the full lifecycle of SPDM session tokens produced by one or
 *        more SpdmProtocolEngine instances.
 *
 * The manager owns a fixed-capacity session table of kMaxActiveSessions slots
 * and a StaticCircularBuffer with their order of registration. It provides four
 * core services:
 *
 *   1. RegisterToken(): Admits a freshly authenticated session into the table.
 *   2. ValidateToken(): Checks that a given client_id holds a live, non-expired session.
 *   3. RevokeToken(): Immediately invalidates a specific session (e.g. IDS alert).
 *   4. EvaluateTokenExpiry(): Scheduled periodic scan; expires stale sessions.
 *
 * Threats covered: THREAT-04, THREAT-06, THREAT-08 and THREAT-09 in docs/TARA.md.
 */
class TokenLifecycleManager final
{
public:
    // ── Construction ─────────────────────────────────────────────────────────

    /**
     * @brief Constructs the manager with an optional revocation callback.
     *
     * @param on_revoke  Function pointer called when any token is expired or
     *                   explicitly revoked. May be nullptr if no callback is needed.
     */
    explicit TokenLifecycleManager(RevocationCallback on_revoke = nullptr) noexcept;

    /**
     * @brief Erases keys and nonces of all sessions, so that the released memory does
     *        not contain them. The revocation callback does not run.
     */
    ~TokenLifecycleManager();

    // Deleted copy / move: table owns active session key material.
    TokenLifecycleManager(const TokenLifecycleManager&)            = delete;
    TokenLifecycleManager& operator=(const TokenLifecycleManager&) = delete;
    TokenLifecycleManager(TokenLifecycleManager&&)                 = delete;
    TokenLifecycleManager& operator=(TokenLifecycleManager&&)      = delete;

    // ── Public API ────────────────────────────────────────────────────────────

    /**
     * @brief Registers a new session token produced by a successful SPDM handshake.
     *
     * If the table already contains a session for the same client_id, it is renewed
     * in place: the old key is zeroed, the new one is valid at once and the
     * revocation callback does not run.
     *
     * If the table is full, the session that was registered first is evicted, with
     * callback, to make room.
     *
     * @param[in] token         The session token from SpdmProtocolEngine.
     * @param[in] current_time_ms  Current monotonic system timestamp in milliseconds.
     * @return TlmStatus::kOk on success.
     *         TlmStatus::kLockedOut if the client_id is currently locked out.
     *         TlmStatus::kInvalidParam if token contains an all-zero client_id.
     *         TlmStatus::kTableFull if every slot is locked out.
     */
    [[nodiscard]] TlmStatus RegisterToken(
        const SpdmSessionToken& token,
        uint64_t                current_time_ms) noexcept;

    /**
     * @brief Validates that the specified client holds an active, non-expired session.
     *
     * Records the time in last_seen_ms. Activity does not extend the lifetime.
     *
     * @param[in]  client_id        The client to validate.
     * @param[in]  current_time_ms  Current system timestamp in milliseconds.
     * @param[out] key_out          If non-null, receives the active session key on success.
     * @return TlmStatus::kOk if the session is alive and the key is valid.
     *         TlmStatus::kNotFound if no session exists for client_id.
     *         TlmStatus::kLockedOut if the client is locked out.
     */
    [[nodiscard]] TlmStatus ValidateToken(
        const ClientId& client_id,
        uint64_t        current_time_ms,
        SessionKey*     key_out = nullptr) noexcept;

    /**
     * @brief Immediately revokes the session for the specified client.
     *
     * Zeroes the session key in-place and fires the revocation callback.
     * With is_anomaly the anomaly_count is incremented; when it reaches
     * kMaxAnomalyCount the client is locked out for the rest of the power cycle.
     *
     * @param[in] client_id       The client whose session is to be revoked.
     * @param[in] is_anomaly      True if this revocation is the result of a security
     *                            anomaly (triggers anomaly counter increment).
     * @return TlmStatus::kOk if the session was found and revoked.
     *         TlmStatus::kNotFound if no session exists for client_id, or if client_id
     *         is all zeros. Such an identifier belongs to no client and is not counted.
     */
    [[nodiscard]] TlmStatus RevokeToken(
        const ClientId& client_id,
        bool            is_anomaly) noexcept;

    /**
     * @brief Periodic scan function, must be called by a deterministic OS task
     *        or a hardware timer ISR at a rate ≤ kTokenLifetimeMs / 2.
     *
     * Scans all active slots and revokes any token whose age exceeds
     * kTokenLifetimeMs milliseconds relative to @p current_time_ms.
     * For each expired token the revocation callback is fired.
     *
     * Execution time is bounded by kMaxActiveSessions.
     *
     * @param[in] current_time_ms  Current monotonic system timestamp in milliseconds.
     *                             Must be monotonically non-decreasing; a clock that
     *                             runs backwards ends all sessions.
     */
    void EvaluateTokenExpiry(uint64_t current_time_ms) noexcept;

    /**
     * @brief Returns the number of currently active (live) session slots.
     * @return Count of slots where is_active == true.
     */
    [[nodiscard]] std::size_t GetActiveSessionCount() const noexcept;

    /**
     * @brief Returns true if the specified client is locked out.
     * @param[in] client_id  Client to check.
     * @return true if client_id is in the lockout list.
     */
    [[nodiscard]] bool IsLockedOut(const ClientId& client_id) const noexcept;

private:
    // ── Private helpers ───────────────────────────────────────────────────────

    /**
     * @brief Returns true if every byte of @p client_id is zero, the mark of an empty slot.
     * @param[in] client_id  Identifier to check. Every byte is read.
     */
    [[nodiscard]] static bool IsZeroId(const ClientId& client_id) noexcept;

    /**
     * @brief Finds the table index for a given client_id, comparing the full length.
     * @param[in]  client_id  Target client identifier.
     * @param[out] idx_out    Index of the matching slot on success.
     * @return true if found; false otherwise, and always for an all-zero identifier.
     */
    [[nodiscard]] bool FindSlotByClientId(
        const ClientId& client_id,
        std::size_t&    idx_out) const noexcept;

    /**
     * @brief Locates a free (is_active == false, not locked out) slot index.
     * @param[out] idx_out  Index of the free slot.
     * @return true if a free slot was found; false if the table is full.
     */
    [[nodiscard]] bool FindFreeSlot(std::size_t& idx_out) const noexcept;

    /**
     * @brief Zeroes the session key and nonce of slot at index @p idx using
     *        volatile writes to prevent compiler dead-store elimination.
     */
    void ZeroSlotSecrets(std::size_t idx) noexcept;

    /**
     * @brief Fires the revocation callback if one is registered.
     * @param[in] client_id  Client whose session was revoked.
     */
    void NotifyRevocation(const ClientId& client_id) noexcept;

    // ── Member variables ──────────────────────────────────────────────────────

    /** @brief Fixed-capacity session table (zero-allocation, .bss placement). */
    std::array<TokenSlot, kMaxActiveSessions> session_table_;

    /** @brief Active slot indices in the order of registration. */
    StaticCircularBuffer<kMaxActiveSessions> insertion_order_;

    /** @brief Optional user-supplied revocation callback. */
    RevocationCallback on_revoke_cb_;
};

} // namespace zzta

#endif // ZZTA_TOKEN_LIFECYCLE_MANAGER_HPP
