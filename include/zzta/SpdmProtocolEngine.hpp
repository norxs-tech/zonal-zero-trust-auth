// SPDX-License-Identifier: LicenseRef-norxs-RI-1.0
/**
 * =====================================================================================
 * @file        SpdmProtocolEngine.hpp
 * @brief       Declares the SpdmProtocolEngine class, a challenge-response
 *              authentication handshake modeled on SPDM (Security Protocol and Data
 *              Model, DMTF DSP0274) as a deterministic, zero-allocation finite state
 *              machine for the authentication of zone ECUs over SOME/IP. The message
 *              format is the one of this repository, not the DSP0274 wire format. The
 *              engine manages four explicit states (kUnauthenticated, kChallengeSent,
 *              kAuthenticated, kRevoked) and delegates all cryptographic operations
 *              exclusively to the injected CryptoPlatformInterface PAL, so the same
 *              source builds for the Cortex-A53 and the Cortex-M7. Every operation
 *              checks the state first, so kAuthenticated is reached through a verified
 *              signature only (THREAT-03 in docs/TARA.md).
 * @project     zonal-zero-trust-authenticator
 * @standards   AUTOSAR C++14, ISO/SAE 21434, UN R155, ISO 26262 ASIL D
 * @author      norxs-lab
 * @copyright   (c) 2026 norxs Technology LLC. All rights reserved.
 * @note        Reference implementation, see "Status and limitations" in README.md.
 * =====================================================================================
 */

#ifndef ZZTA_SPDM_PROTOCOL_ENGINE_HPP
#define ZZTA_SPDM_PROTOCOL_ENGINE_HPP

#include "zzta/CryptoPlatformInterface.hpp"

#include <array>
#include <cstdint>
#include <cstddef>

namespace zzta {

// ─────────────────────────────────────────────────────────────────────────────
// Protocol frame sizes (compile-time, AUTOSAR C++14 [A0-1-1])
// ─────────────────────────────────────────────────────────────────────────────

/** @brief Total byte length of an authentication request frame. */
static constexpr std::size_t kSpdmAuthRequestLen{kClientIdLen + 4U}; // client_id + version_tag

/** @brief Total byte length of an authentication response frame. */
static constexpr std::size_t kSpdmAuthResponseLen{kClientIdLen + kEccSignatureLen};

// ─────────────────────────────────────────────────────────────────────────────
// SPDM frame DTOs
// ─────────────────────────────────────────────────────────────────────────────

/**
 * @brief Authentication request frame.
 *
 * Sent by an ECU peer requesting to authenticate with this Zonal Gateway.
 * The version field carries the 4-byte version of this frame format.
 */
struct SpdmAuthRequest
{
    ClientId client_id;               ///< Requesting node's unique 64-bit identifier.
    std::array<uint8_t, 4U> version;  ///< Frame format version, {0x01, 0x10, 0x00, 0x00}.
};
static_assert(sizeof(SpdmAuthRequest) == kSpdmAuthRequestLen,
    "SpdmAuthRequest layout mismatch: check padding.");

/**
 * @brief Wire-format authentication response frame.
 *
 * Sent by the requesting ECU in response to a challenge nonce.
 * The signature field contains ECDSA-P256(SHA-256(nonce ∥ client_id)).
 */
struct SpdmAuthResponse
{
    ClientId       client_id; ///< Must match the client_id from the prior SpdmAuthRequest.
    CryptoSignature signature; ///< ECC-P256 signature over SHA-256(nonce ∥ client_id).
};
static_assert(sizeof(SpdmAuthResponse) == kSpdmAuthResponseLen,
    "SpdmAuthResponse layout mismatch: check padding.");

// ─────────────────────────────────────────────────────────────────────────────
// Session result, returned by ProcessAuthResponse on success
// ─────────────────────────────────────────────────────────────────────────────

/**
 * @brief Output token produced on successful SPDM authentication.
 *
 * Passed to TokenLifecycleManager::RegisterToken() immediately following
 * a successful handshake. The session_key is an HKDF-SHA-256 derived
 * 256-bit key for the protection of the SOME/IP payload by the integration.
 */
struct SpdmSessionToken
{
    ClientId   client_id;    ///< Authenticated node identifier.
    Nonce      session_nonce; ///< The winning nonce from the handshake.
    SessionKey session_key;   ///< HKDF-derived 256-bit session key.
};

// ─────────────────────────────────────────────────────────────────────────────
// Engine status codes
// ─────────────────────────────────────────────────────────────────────────────

/**
 * @brief Return codes specific to SPDM protocol engine operations.
 *
 * Callers must handle every code.
 */
enum class SpdmStatus : uint8_t
{
    kOk                  = 0x00U, ///< Operation completed without error.
    kInvalidState        = 0x01U, ///< Function called in an illegal state.
    kVersionMismatch     = 0x02U, ///< Client sent an unsupported frame format version.
    kClientIdMismatch    = 0x03U, ///< Response client_id does not match the request.
    kSignatureInvalid    = 0x04U, ///< ECC signature verification failed.
    kCryptoError         = 0x05U, ///< PAL returned a hardware or derivation fault.
    kAlreadyAuthenticated = 0x06U, ///< Duplicate AUTH request for an active session.
    kRevoked             = 0x07U, ///< Session has been explicitly revoked; re-auth required.
    kInvalidParam        = 0x08U  ///< Null pointer or zero-length buffer supplied.
};

// ─────────────────────────────────────────────────────────────────────────────
// Known peer public key table: stored in .rodata
// Searched by client_id. Holds up to kMaxKnownPeers zone nodes.
// ─────────────────────────────────────────────────────────────────────────────

/** @brief Maximum number of distinct peer public keys the engine knows. */
static constexpr std::size_t kMaxKnownPeers{8U};

/**
 * @brief One entry of the peer table: a node and its public key.
 *
 * The integration passes the table to the constructor. In a vehicle it is generated
 * from an OEM-signed certificate chain and placed in a write-protected flash region
 * that is covered by secure boot (AoU-02 in docs/architecture.md).
 */
struct KnownPeerEntry
{
    ClientId     client_id;  ///< Peer node's unique 64-bit identifier.
    EccPublicKey public_key; ///< Corresponding compressed P-256 public key.
};

// ─────────────────────────────────────────────────────────────────────────────
// SpdmProtocolEngine
// ─────────────────────────────────────────────────────────────────────────────

/**
 * @brief Challenge-response authentication handshake, modeled on SPDM, as a
 *        zero-allocation four-state finite state machine.
 *
 * ## State Transition Diagram
 * @verbatim
 *
 *                  ProcessAuthRequest()                 ProcessAuthResponse()
 *                  known node, new challenge            signature valid
 *  kUnauthenticated ───────────────► kChallengeSent ───────────────► kAuthenticated
 *         ▲                          │   ▲   │                             │
 *         │                          └───┘   │ wrong identifier,           │ Revoke()
 *         │              same node repeats   │ signature invalid,          │
 *         │              its request: the    │ crypto error                │
 *         │              challenge stays     ▼                             │
 *         └──────────────────────────── kRevoked ◄─────────────────────────┘
 *                    Reset()
 *
 * @endverbatim
 *
 * Revoke() and Reset() are permitted in every state.
 *
 * Design invariants:
 *   - A single SpdmProtocolEngine instance manages exactly ONE client session.
 *   - The Zonal Gateway instantiates one engine per authenticated zone node slot.
 *   - PAL operations are invoked through the CryptoPlatformInterface reference;
 *     no crypto code lives inside this class.
 *   - No virtual functions, final class, direct dispatch only.
 *
 * A project that needs an authentication of the gateway toward the node, an ephemeral
 * key exchange or a signature over the transcript adds them (README, "Status and
 * limitations").
 */
class SpdmProtocolEngine final
{
public:
    // ── State enumeration ─────────────────────────────────────────────────────

    /**
     * @brief Authentication state of this engine instance.
     *
     * Internal to the engine; the values are not transmitted.
     */
    enum class State : uint8_t
    {
        kUnauthenticated = 0x00U, ///< No challenge in flight. Idle.
        kChallengeSent   = 0x01U, ///< Challenge nonce generated; awaiting response.
        kAuthenticated   = 0x02U, ///< Handshake complete; session key active.
        kRevoked         = 0x03U  ///< Session explicitly invalidated. Re-auth required.
    };

    // ── Construction ─────────────────────────────────────────────────────────

    /**
     * @brief Constructs the engine with a PAL reference and a peer table.
     *
     * @param crypto_pal    Reference to the platform cryptographic provider.
     *                      The referenced object MUST outlive this engine instance.
     * @param peer_table    Pointer to an array of KnownPeerEntry records in .rodata.
     * @param peer_count    Number of valid entries in peer_table. Must be ≤ kMaxKnownPeers.
     */
    explicit SpdmProtocolEngine(
        CryptoPlatformInterface& crypto_pal,
        const KnownPeerEntry*    peer_table,
        std::size_t              peer_count) noexcept;

    /** @brief Erases the challenge, so that the released memory does not contain it. */
    ~SpdmProtocolEngine();

    // Copy / move: deleted, engines own session state (AUTOSAR [A12-0-1]).
    SpdmProtocolEngine(const SpdmProtocolEngine&)            = delete;
    SpdmProtocolEngine& operator=(const SpdmProtocolEngine&) = delete;
    // Move constructor is intentionally not deleted: required for
    // std::array<SpdmProtocolEngine, N> aggregate initialization in SomeIpAdaptor.
    // A move copies the state of the engine; the destructor of the source erases what
    // the source holds. The source must not be used after the move.
    // AUTOSAR [A12-8-4]: explicitly defaulted.
    SpdmProtocolEngine(SpdmProtocolEngine&&)                 = default;
    SpdmProtocolEngine& operator=(SpdmProtocolEngine&&)      = delete;

    // ── Protocol operations ───────────────────────────────────────────────────

    /**
     * @brief Processes an incoming SPDM authentication request from a peer node.
     *
     * In state kUnauthenticated a random 256-bit nonce is generated via the PAL
     * and stored internally. In state kChallengeSent the same peer may repeat its
     * request, for example when the challenge was lost: the pending nonce stays.
     * The caller must read the nonce via GetPendingChallenge() and transmit
     * it back to the requesting peer over the SOME/IP channel.
     *
     * State transition: kUnauthenticated → kChallengeSent.
     *
     * @param[in] request  Parsed SPDM authentication request frame.
     * @return SpdmStatus::kOk on success.
     *         SpdmStatus::kAlreadyAuthenticated in state kAuthenticated.
     *         SpdmStatus::kInvalidState in state kRevoked, or if the challenge of
     *         another peer is pending.
     *         SpdmStatus::kSignatureInvalid if the peer is not in the peer table.
     *         SpdmStatus::kVersionMismatch if request.version is not supported.
     *         SpdmStatus::kCryptoError if nonce generation fails.
     */
    [[nodiscard]] SpdmStatus ProcessAuthRequest(
        const SpdmAuthRequest& request) noexcept;

    /**
     * @brief Processes the response of the peer to the challenge.
     *
     * Valid only in state kChallengeSent. Performs:
     *   1. Client ID continuity check (must match the original request).
     *   2. Lookup of peer public key from the .rodata peer table.
     *   3. SHA-256(nonce ∥ client_id) computation via PAL.
     *   4. ECC-P256 signature verification via PAL.
     *   5. HKDF-SHA-256 session key derivation via PAL.
     *   6. Population of session_token_out on success.
     *
     * State transition: kChallengeSent → kAuthenticated (success)
     *                   kChallengeSent → kRevoked        (verification failure)
     *
     * @param[in]  response          Parsed authentication response frame.
     * @param[out] session_token_out Populated with the derived session on success.
     * @return SpdmStatus::kOk on success.
     *         SpdmStatus::kInvalidState if current state ≠ kChallengeSent.
     *         SpdmStatus::kClientIdMismatch if response.client_id ≠ request.client_id.
     *         SpdmStatus::kSignatureInvalid if ECC verification fails.
     *         SpdmStatus::kCryptoError if any PAL operation fails.
     *
     * @post The challenge is used up: it is erased, whatever the result, and so is the
     *       local copy of the key.
     */
    [[nodiscard]] SpdmStatus ProcessAuthResponse(
        const SpdmAuthResponse& response,
        SpdmSessionToken&       session_token_out) noexcept;

    /**
     * @brief Immediately revokes the current session, regardless of state.
     *
     * After this call the engine enters kRevoked. The caller must invoke
     * Reset() before a new handshake can begin. This is the mandatory
     * response to any anomaly detected by the TokenLifecycleManager.
     *
     * State transition: any → kRevoked.
     *
     * @post Internal nonce buffer is zeroed (key material sanitized).
     */
    void Revoke() noexcept;

    /**
     * @brief Resets the engine to kUnauthenticated, clearing all session state.
     *
     * May be called in any state. Intended for use after Revoke() to allow
     * fresh re-authentication following an anomaly event.
     *
     * @post state == kUnauthenticated; all internal buffers zeroed.
     */
    void Reset() noexcept;

    // ── Accessors ─────────────────────────────────────────────────────────────

    /**
     * @brief Returns the current authentication state of this engine.
     * @return Current State value.
     */
    [[nodiscard]] State GetState() const noexcept { return state_; }

    /**
     * @brief Returns a const reference to the pending challenge nonce.
     *
     * Valid only when GetState() == State::kChallengeSent. In every other state the
     * buffer holds zeros. The nonce is public. It is transmitted to the peer in clear.
     *
     * @return Const reference to the internal nonce buffer.
     */
    [[nodiscard]] const Nonce& GetPendingChallenge() const noexcept
    {
        return pending_nonce_;
    }

    /**
     * @brief Returns the currently authenticated client ID.
     *
     * Valid only when GetState() == State::kAuthenticated.
     * @return Const reference to the authenticated client identifier.
     * @warning Result is undefined if state ≠ kAuthenticated.
     */
    [[nodiscard]] const ClientId& GetAuthenticatedClientId() const noexcept
    {
        return authenticated_client_id_;
    }

private:
    // ── Private helpers ───────────────────────────────────────────────────────

    /**
     * @brief Looks up the ECC public key for a given client ID in the peer table.
     *
     * @param[in]  client_id  Client identifier to look up.
     * @param[out] key_out    Receives the matching public key on success.
     * @return true if the client_id was found; false otherwise.
     */
    [[nodiscard]] bool FindPeerPublicKey(
        const ClientId& client_id,
        EccPublicKey&   key_out) const noexcept;

    /**
     * @brief Computes the digest the node signs: SHA-256(nonce ∥ client_id).
     *
     * @param[in]  nonce      The challenge nonce.
     * @param[in]  client_id  The authenticated client identifier.
     * @param[out] digest_out Receives the 32-byte digest.
     * @return CryptoStatus::kOk on success; error code on failure.
     */
    [[nodiscard]] CryptoStatus ComputeChallengeDigest(
        const Nonce&    nonce,
        const ClientId& client_id,
        Sha256Digest&   digest_out) noexcept;

    /**
     * @brief Sanitizes all secret material in the instance using a
     *        volatile byte-write loop to prevent compiler elimination.
     *
     * Called whenever a handshake ends: with success, by a fault, by Revoke(), by
     * Reset() and by the destructor. No key material persists in RAM (THREAT-04).
     */
    void SanitiseSecretMaterial() noexcept;

    // ── Member variables ──────────────────────────────────────────────────────

    CryptoPlatformInterface& crypto_pal_;          ///< Injected PAL reference.
    const KnownPeerEntry*    peer_table_;           ///< .rodata peer table pointer.
    std::size_t              peer_count_;           ///< Number of entries in peer_table_.

    State    state_;                               ///< Current FSM state.
    Nonce    pending_nonce_;                       ///< Challenge nonce (valid in kChallengeSent).
    ClientId pending_client_id_;                   ///< Client ID from in-flight request.
    ClientId authenticated_client_id_;             ///< Client ID confirmed after auth.

    /** @brief Supported version of the frame format. */
    static constexpr std::array<uint8_t, 4U> kSupportedVersion{{0x01U, 0x10U, 0x00U, 0x00U}};
};

} // namespace zzta

#endif // ZZTA_SPDM_PROTOCOL_ENGINE_HPP
