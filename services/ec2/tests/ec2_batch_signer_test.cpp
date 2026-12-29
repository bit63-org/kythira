// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Batch signatures (`.kiro/specs/ec2-controller-scale/` task 4,
// Requirement 2): antikythera's vectors 100 and 101 reproduce byte for
// byte through the module's signer; batches close at their size and time
// bounds; every trailer verifies and any tampered frame, proof, root or
// key fails; a refused signature keeps the frames queued; the single form
// stays valid beside the batch form.

#define BOOST_TEST_MODULE ec2_batch_signer_test
#include <boost/test/unit_test.hpp>

#include "ec2_signing_test_support.hpp"

#include <kythira/ec2/ec2_batch_signer.hpp>

#include "proto/test_vectors.hpp"

#include <random>
#include <string>
#include <vector>

namespace ec2 = kythira::ec2;
namespace p = ak::proto;
namespace v = ak::proto::vectors;
using kythira::ec2::test::fixed;
using kythira::ec2::test::from_hex;

namespace {

auto key(std::uint16_t id, std::string_view secret_hex, std::string_view public_hex,
         ec2::local_signer& s, const std::string& ref) -> ec2::signing_key {
    BOOST_REQUIRE(s.add(ref, fixed<32>(secret_hex)));
    return {._key_id = id,
            ._public = fixed<32>(public_hex),
            ._backend = ec2::key_backend::local,
            ._ref = ref,
            ._state = ec2::key_state::signing};
}

auto bytes_of(std::string_view text) -> std::vector<std::byte> {
    std::vector<std::byte> out;
    for (const char c : text) {
        out.push_back(static_cast<std::byte>(c));
    }
    return out;
}

/// A signer that refuses while `_refuse` is set.
class flaky_signer final : public ec2::signer {
public:
    explicit flaky_signer(ec2::signer& inner) : _inner{&inner} {}
    bool _refuse = false;
    [[nodiscard]] auto sign(const ec2::signing_key& k, std::span<const std::byte> m)
        -> std::optional<ec2::ed25519_signature> override {
        if (_refuse) {
            return std::nullopt;
        }
        return _inner->sign(k, m);
    }

private:
    ec2::signer* _inner;
};

}  // namespace

BOOST_AUTO_TEST_CASE(vector_100_three_frames) {
    ec2::local_signer s;
    const auto k1 = key(v::batch100_key_id, v::key1_secret, ec2::test::rfc_test1_public, s, "k1");
    ec2::batch_signer b{s};
    const std::vector frames{from_hex(v::batch100_frame0), from_hex(v::batch100_frame1),
                             from_hex(v::batch100_frame2)};
    for (const auto& f : frames) {
        (void)b.add(f, 0);
    }
    const auto c = b.close(k1);
    BOOST_REQUIRE(c._signed);
    BOOST_REQUIRE_EQUAL(c._frames.size(), 3U);
    BOOST_TEST(
        (std::vector<std::byte>(c._frames[0]._trailer.root.begin(),
                                c._frames[0]._trailer.root.end()) == from_hex(v::batch100_root)));
    BOOST_TEST((std::vector<std::byte>(c._frames[0]._trailer.signature.begin(),
                                       c._frames[0]._trailer.signature.end()) ==
                from_hex(v::batch100_signature)));
    BOOST_TEST((c._frames[2]._encoded == from_hex(v::batch100_trailer2)));
    BOOST_TEST(b.sign_calls() == 1U);
    BOOST_TEST(b.frames_signed() == 3U);
    BOOST_TEST(b.queued() == 0U);
    for (std::size_t i = 0; i < 3; ++i) {
        BOOST_TEST(c._frames[i]._ticket == i + 1);
        BOOST_TEST(ec2::verify_either(k1._public, k1._key_id, p::SignatureForm::batch, frames[i],
                                      c._frames[i]._encoded));
    }
}

BOOST_AUTO_TEST_CASE(vector_101_one_frame) {
    ec2::local_signer s;
    const auto k2 = key(v::batch101_key_id, v::key2_secret, ec2::test::rfc_test2_public, s, "k2");
    ec2::batch_signer b{s};
    (void)b.add(from_hex(v::batch101_frame), 0);
    const auto c = b.close(k2);
    BOOST_REQUIRE(c._signed);
    BOOST_REQUIRE_EQUAL(c._frames.size(), 1U);
    BOOST_TEST(c._frames[0]._trailer.proof.empty());
    BOOST_TEST((c._frames[0]._encoded == from_hex(v::batch101_trailer)));
}

// Requirement 2.2: a batch closes at its size bound or when its oldest
// frame has waited 20 ms, so batching adds at most that much latency.
BOOST_AUTO_TEST_CASE(batches_close_at_size_or_time) {
    ec2::local_signer s;
    const auto k1 = key(1, v::key1_secret, ec2::test::rfc_test1_public, s, "k1");
    ec2::batch_signer b{s, {._max_frames = 4, ._max_wait_ms = 20}};
    BOOST_TEST(!b.due(0));
    (void)b.add(bytes_of("a"), 100);
    BOOST_TEST(!b.due(119));
    BOOST_TEST(b.due(120));
    (void)b.add(bytes_of("b"), 110);
    (void)b.add(bytes_of("c"), 111);
    (void)b.add(bytes_of("d"), 112);
    BOOST_TEST(b.due(112));  // full
    for (int i = 0; i < 6; ++i) {
        (void)b.add(bytes_of("x" + std::to_string(i)), 113);
    }
    // 10 queued: two full batches now, the last two wait for their time.
    auto closed = b.close_due(k1, 113);
    BOOST_REQUIRE_EQUAL(closed.size(), 2U);
    BOOST_TEST(closed[0]._frames.size() == 4U);
    BOOST_TEST(closed[1]._frames.size() == 4U);
    BOOST_TEST(b.queued() == 2U);
    BOOST_TEST(!b.due(132));
    closed = b.close_due(k1, 133);
    BOOST_REQUIRE_EQUAL(closed.size(), 1U);
    BOOST_TEST(closed[0]._frames.size() == 2U);
    BOOST_TEST(b.sign_calls() == 3U);
    BOOST_TEST(b.frames_signed() == 10U);
    BOOST_CHECK_THROW((ec2::batch_signer{s, {._max_frames = 4097}}), std::invalid_argument);
}

// Every leaf of batches of every size up to 70 verifies; changing the
// frame, a proof hash, the leaf index, the root or the key fails.
BOOST_AUTO_TEST_CASE(every_trailer_verifies_and_tampering_fails) {
    ec2::local_signer s;
    const auto k1 = key(1, v::key1_secret, ec2::test::rfc_test1_public, s, "k1");
    const auto other = fixed<32>(ec2::test::rfc_test2_public);
    std::mt19937_64 rng{7};
    for (std::size_t n = 1; n <= 70; ++n) {
        ec2::batch_signer b{s};
        std::vector<std::vector<std::byte>> frames;
        for (std::size_t i = 0; i < n; ++i) {
            std::vector<std::byte> f(1 + rng() % 64);
            for (auto& x : f) {
                x = static_cast<std::byte>(rng());
            }
            frames.push_back(f);
            (void)b.add(f, 0);
        }
        const auto c = b.close(k1);
        BOOST_REQUIRE(c._signed);
        BOOST_REQUIRE_EQUAL(c._frames.size(), n);
        BOOST_TEST(c._frames[0]._trailer.proof.size() == p::batch_depth(n));
        for (std::size_t i = 0; i < n; ++i) {
            const auto& t = c._frames[i]._encoded;
            BOOST_TEST(ec2::verify_either(k1._public, 1, p::SignatureForm::batch, frames[i], t));
            BOOST_TEST(!ec2::verify_either(other, 1, p::SignatureForm::batch, frames[i], t));
            BOOST_TEST(!ec2::verify_either(k1._public, 2, p::SignatureForm::batch, frames[i], t));
            auto bad_frame = frames[i];
            bad_frame[rng() % bad_frame.size()] ^= std::byte{0x01};
            BOOST_TEST(!ec2::verify_either(k1._public, 1, p::SignatureForm::batch, bad_frame, t));
            auto bad_root = t;
            bad_root[rng() % 32] ^= std::byte{0x80};
            BOOST_TEST(
                !ec2::verify_either(k1._public, 1, p::SignatureForm::batch, frames[i], bad_root));
            if (n > 1) {
                auto bad_proof = t;
                bad_proof[0x24 + rng() % (32 * c._frames[i]._trailer.proof.size())] ^=
                    std::byte{0x01};
                BOOST_TEST(!ec2::verify_either(k1._public, 1, p::SignatureForm::batch, frames[i],
                                               bad_proof));
                // Another leaf's place in the tree.
                auto moved = c._frames[i]._trailer;
                moved.leaf_index = static_cast<std::uint16_t>((i + 1) % n);
                std::vector<std::byte> enc;
                BOOST_REQUIRE(p::encode_batch_trailer(moved, enc).has_value());
                if (frames[(i + 1) % n] != frames[i]) {
                    BOOST_TEST(!ec2::verify_either(k1._public, 1, p::SignatureForm::batch,
                                                   frames[i], enc));
                }
            }
        }
    }
}

// The key never enters the module, and a refused signature (KMS down, the
// key disabled) leaves the batch queued in order for the next close.
BOOST_AUTO_TEST_CASE(refused_signature_keeps_the_batch) {
    ec2::local_signer inner;
    const auto k1 = key(1, v::key1_secret, ec2::test::rfc_test1_public, inner, "k1");
    flaky_signer s{inner};
    ec2::batch_signer b{s, {._max_frames = 2, ._max_wait_ms = 20}};
    (void)b.add(bytes_of("one"), 0);
    (void)b.add(bytes_of("two"), 0);
    (void)b.add(bytes_of("three"), 0);
    s._refuse = true;
    const auto failed = b.close_due(k1, 0);
    BOOST_REQUIRE_EQUAL(failed.size(), 1U);
    BOOST_TEST(!failed[0]._signed);
    BOOST_TEST(b.queued() == 3U);
    BOOST_TEST(b.refused() == 1U);
    s._refuse = false;
    const auto ok = b.close_due(k1, 20);
    BOOST_REQUIRE_EQUAL(ok.size(), 2U);
    BOOST_TEST(ok[0]._frames[0]._ticket == 1U);
    BOOST_TEST(ok[0]._frames[1]._ticket == 2U);
    BOOST_TEST(ok[1]._frames[0]._ticket == 3U);
    // A signature that does not verify under the table's key is refused
    // too (checked_sign): here the table names the wrong public key.
    auto wrong = k1;
    wrong._public = fixed<32>(ec2::test::rfc_test2_public);
    (void)b.add(bytes_of("four"), 30);
    BOOST_TEST(!b.close(wrong)._signed);
    BOOST_TEST(b.queued() == 1U);
    // A retired key signs nothing.
    auto retired = k1;
    retired._state = ec2::key_state::retired;
    BOOST_TEST(!b.close(retired)._signed);
}

// Requirement 2.4: a frame signed singly stays valid, and the verifier
// takes either form.
BOOST_AUTO_TEST_CASE(single_form_stays_valid) {
    ec2::local_signer s;
    const auto k1 = key(1, v::key1_secret, ec2::test::rfc_test1_public, s, "k1");
    const auto frame = bytes_of("a VtepCredential's signed bytes");
    const auto sig = ec2::sign_one(s, k1, frame);
    BOOST_REQUIRE(sig.has_value());
    BOOST_TEST(ec2::verify_either(k1._public, 1, p::SignatureForm::single, frame, *sig));
    auto bad = *sig;
    bad[5] ^= std::byte{1};
    BOOST_TEST(!ec2::verify_either(k1._public, 1, p::SignatureForm::single, frame, bad));
    // The same frame in a batch of one, side by side.
    ec2::batch_signer b{s};
    (void)b.add(frame, 0);
    const auto c = b.close(k1);
    BOOST_TEST(
        ec2::verify_either(k1._public, 1, p::SignatureForm::batch, frame, c._frames[0]._encoded));
    // Neither form is taken for the other.
    BOOST_TEST(
        !ec2::verify_either(k1._public, 1, p::SignatureForm::single, frame, c._frames[0]._encoded));
    BOOST_TEST(!ec2::verify_either(k1._public, 1, p::SignatureForm::batch, frame, *sig));
}

// The point of it: 4,096 frames cost one signature.
BOOST_AUTO_TEST_CASE(full_batch_is_one_signature) {
    ec2::local_signer s;
    const auto k1 = key(1, v::key1_secret, ec2::test::rfc_test1_public, s, "k1");
    ec2::batch_signer b{s};
    for (std::size_t i = 0; i < 4096 + 5; ++i) {
        (void)b.add(bytes_of("frame " + std::to_string(i)), 0);
    }
    BOOST_TEST(b.due(0));
    const auto closed = b.close_due(k1, 0);
    BOOST_REQUIRE_EQUAL(closed.size(), 1U);
    BOOST_TEST(closed[0]._frames.size() == 4096U);
    BOOST_TEST(closed[0]._frames.back()._trailer.proof.size() == 12U);
    BOOST_TEST(closed[0]._frames.back()._encoded.size() == p::batch_trailer_size(12));
    BOOST_TEST(b.sign_calls() == 1U);
    BOOST_TEST(b.queued() == 5U);
}
