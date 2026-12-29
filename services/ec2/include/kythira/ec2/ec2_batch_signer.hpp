// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_batch_signer.hpp
/// @brief Batch signatures for per-server frames
///        (`.kiro/specs/ec2-controller-scale/` task 4, Requirement 2): one
///        KMS or HSM signature over the Merkle root of up to 4,096 frames,
///        each frame given its inclusion proof.
///
/// The signer worker on each data-node leader collects the per-server
/// frames that leader's groups commit, closes a batch at `_max_frames`
/// (default 4,096) or when its oldest frame has waited `_max_wait_ms`
/// (default 20 ms), makes one `Sign` call over
/// `ak::proto::batch_signed_message(key_id, root)` and hands each frame
/// its `ak::proto::BatchTrailer`. The tree, the trailer layout and the
/// verifier are antikythera's (`src/proto/batch_signature.hpp`,
/// `BatchTree`, `verify_signed_frame`), so both sides share one definition
/// and vectors 100-101 pin it; this file adds SHA-256 over OpenSSL, the
/// batching policy and the call into the module's `signer`.
///
/// The key never enters the module (ec2-compatible-api Requirement 6.1):
/// the root is signed through the same `signer` as every envelope, and
/// `checked_sign` verifies the answer against the key table's public key
/// before any trailer is built. A refused or failed signature leaves the
/// batch's frames queued, in order, for the next `close`.
///
/// What a frame carries is the frame format's business: antikythera says
/// per format (its version field or a flag bit) where the trailer starts.
/// Until a format defines its batch form the controller signs it singly,
/// which every verifier keeps accepting (Requirement 2.4); `sign_one` is
/// that path. Mailbox envelopes always stay single (Requirement 2.3).
///
/// Time is the caller's. Not thread-safe: one worker per leader owns it.

#include <kythira/ec2/ec2_ed25519.hpp>
#include <kythira/ec2/ec2_signer.hpp>

#include "proto/batch_signature.hpp"

#include <openssl/evp.h>

#include <cstddef>
#include <cstdint>
#include <deque>
#include <initializer_list>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <utility>
#include <vector>

namespace kythira::ec2 {

/// SHA-256 over parts, for antikythera's batch tree (`BatchHasher`).
struct sha256_batch_hasher {
    [[nodiscard]] auto operator()(std::initializer_list<std::span<const std::byte>> parts) const
        -> ak::proto::BatchHash {
        const std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx{EVP_MD_CTX_new(),
                                                                          &EVP_MD_CTX_free};
        if (!ctx || EVP_DigestInit_ex(ctx.get(), EVP_sha256(), nullptr) != 1) {
            throw std::runtime_error("sha256: init failed");
        }
        for (const auto p : parts) {
            if (EVP_DigestUpdate(ctx.get(), p.data(), p.size()) != 1) {
                throw std::runtime_error("sha256: update failed");
            }
        }
        ak::proto::BatchHash out{};
        unsigned int n = 0;
        if (EVP_DigestFinal_ex(ctx.get(), reinterpret_cast<unsigned char*>(out.data()), &n) != 1 ||
            n != out.size()) {
            throw std::runtime_error("sha256: final failed");
        }
        return out;
    }
};

struct batch_signer_config {
    std::size_t _max_frames = ak::proto::max_batch_leaves;  ///< 4,096 (Requirement 2.2)
    std::int64_t _max_wait_ms = 20;                         ///< Requirement 2.2
};

/// One frame's signature from a closed batch.
struct batch_signed {
    std::uint64_t _ticket = 0;
    ak::proto::BatchTrailer _trailer{};
    std::vector<std::byte> _encoded{};  ///< the trailer's bytes, to append to the frame
};

/// What `close` came to.
struct batch_close {
    bool _signed = false;  ///< false: the signer refused; frames stay queued
    std::vector<batch_signed> _frames{};
};

class batch_signer {
public:
    batch_signer(signer& s, batch_signer_config config = {}) : _signer{&s}, _config{config} {
        if (_config._max_frames == 0 || _config._max_frames > ak::proto::max_batch_leaves) {
            throw std::invalid_argument("batch_signer: max_frames must be 1..4096");
        }
    }

    /// Queues a frame's signed bytes (everything before where its trailer
    /// goes). Returns the ticket `close` answers it under.
    auto add(std::span<const std::byte> signed_bytes, std::int64_t now_ms) -> std::uint64_t {
        const auto ticket = ++_last_ticket;
        _queue.push_back({._ticket = ticket,
                          ._leaf = ak::proto::batch_leaf_hash(_hash, signed_bytes),
                          ._added_ms = now_ms});
        return ticket;
    }

    [[nodiscard]] auto queued() const -> std::size_t { return _queue.size(); }

    /// A batch is due: full, or its oldest frame has waited long enough.
    [[nodiscard]] auto due(std::int64_t now_ms) const -> bool {
        return !_queue.empty() && (_queue.size() >= _config._max_frames ||
                                   now_ms - _queue.front()._added_ms >= _config._max_wait_ms);
    }

    /// Signs the oldest `_max_frames` queued frames as one batch under
    /// `key`. Empty and unsigned when nothing is queued.
    auto close(const signing_key& key) -> batch_close {
        batch_close out;
        if (_queue.empty()) {
            return out;
        }
        const auto n = std::min(_queue.size(), _config._max_frames);
        std::vector<ak::proto::BatchHash> leaves;
        leaves.reserve(n);
        for (std::size_t i = 0; i < n; ++i) {
            leaves.push_back(_queue[i]._leaf);
        }
        auto tree = ak::proto::BatchTree<sha256_batch_hasher>::build(_hash, std::move(leaves));
        if (!tree) {
            return out;  // cannot happen: 1..4,096 leaves
        }
        const auto message = ak::proto::batch_signed_message(key._key_id, tree->root());
        const auto sig = checked_sign(*_signer, key, message);
        ++_sign_calls;
        if (!sig) {
            ++_refused;
            return out;
        }
        ak::proto::Ed25519Signature wire_sig{};
        std::ranges::copy(*sig, wire_sig.begin());
        out._signed = true;
        out._frames.reserve(n);
        for (std::size_t i = 0; i < n; ++i) {
            batch_signed f{._ticket = _queue[i]._ticket, ._trailer = tree->trailer(i, wire_sig)};
            (void)ak::proto::encode_batch_trailer(f._trailer, f._encoded);
            out._frames.push_back(std::move(f));
        }
        _queue.erase(_queue.begin(), _queue.begin() + static_cast<std::ptrdiff_t>(n));
        _frames_signed += n;
        return out;
    }

    /// Closes batches while one is due (the worker's loop body).
    auto close_due(const signing_key& key, std::int64_t now_ms) -> std::vector<batch_close> {
        std::vector<batch_close> out;
        while (due(now_ms)) {
            auto c = close(key);
            const bool ok = c._signed;
            out.push_back(std::move(c));
            if (!ok) {
                break;  // the signer refused; try again on the next pass
            }
        }
        return out;
    }

    /// Signatures asked of KMS or the HSM, and frames they covered.
    [[nodiscard]] auto sign_calls() const -> std::uint64_t { return _sign_calls; }
    [[nodiscard]] auto frames_signed() const -> std::uint64_t { return _frames_signed; }
    [[nodiscard]] auto refused() const -> std::uint64_t { return _refused; }

private:
    struct pending {
        std::uint64_t _ticket = 0;
        ak::proto::BatchHash _leaf{};
        std::int64_t _added_ms = 0;
    };

    signer* _signer;
    batch_signer_config _config;
    sha256_batch_hasher _hash{};
    std::deque<pending> _queue{};
    std::uint64_t _last_ticket = 0;
    std::uint64_t _sign_calls = 0;
    std::uint64_t _frames_signed = 0;
    std::uint64_t _refused = 0;
};

/// The single form (Requirement 2.4): a 64-byte signature over the frame's
/// signed bytes, checked against the key table.
[[nodiscard]] inline auto sign_one(signer& s, const signing_key& key,
                                   std::span<const std::byte> signed_bytes)
    -> std::optional<ed25519_signature> {
    return checked_sign(s, key, signed_bytes);
}

/// Verifies a frame in either form under `key` (what a receiver does,
/// through antikythera's `verify_signed_frame`): for tests and the
/// harness's model role.
[[nodiscard]] inline auto verify_either(const ed25519_public& key, ak::proto::KeyId key_id,
                                        ak::proto::SignatureForm form,
                                        std::span<const std::byte> signed_bytes,
                                        std::span<const std::byte> tail) -> bool {
    const auto verify = [&](std::span<const std::byte> message,
                            std::span<const std::byte, ak::proto::ed25519_signature_size> sig,
                            ak::proto::KeyId id) {
        if (id != key_id) {
            return false;
        }
        ed25519_signature s{};
        std::ranges::copy(sig, s.begin());
        return ed25519_verify(key, message, s);
    };
    return ak::proto::verify_signed_frame(sha256_batch_hasher{}, verify, form, signed_bytes, tail,
                                          key_id);
}

}  // namespace kythira::ec2
