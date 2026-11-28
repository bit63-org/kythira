// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0
#pragma once

// The per-role plaintext scan (.kiro/specs/hsm-independent-layers/ task 7,
// Requirement 10.4), run at the end of every split-layout test over the
// files the hsm_node processes really wrote:
//
//   * every node with the store role: every file of its data directory
//     (RocksDB, the Raft logs, snapshots) and its log holds no key value
//     the test knows, no PIN and no share of any generation; and the
//     token's label, which is stored in the clear, is found in its data
//     directory, so the scan is known to read what the node wrote;
//   * every endpoint-only node: its directory holds none of those and not
//     even the label. It relays TLS and keeps nothing of the HSM.
//
// The master key is never written anywhere (hsm_key_store_test scans the
// engine for it in memory); what could rebuild it is a quorum of shares,
// and every share the operators were handed is a needle here. Crypto-only
// nodes write no store; their directories are scanned for the same
// needles.

#include "hsm_process_cluster.hpp"

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <random>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::hsm::test {

/// A byte string that must not be on disk, and what it is.
struct scan_needle {
    std::string what;
    std::vector<std::uint8_t> bytes;
};

/// The PINs, and every share of every set in `sets`.
inline auto cluster_needles(const std::vector<share_set>& sets) -> std::vector<scan_needle> {
    std::vector<scan_needle> out{
        {"the user PIN", {k_cluster_user_pin.begin(), k_cluster_user_pin.end()}},
        {"the SO PIN", {k_cluster_so_pin.begin(), k_cluster_so_pin.end()}},
    };
    for (const auto& set : sets) {
        for (const auto& share : set.shares) {
            out.push_back({"a share of generation " + std::to_string(set.generation) + " (" +
                               share.substr(0, 12) + "...)",
                           {share.begin(), share.end()}});
        }
    }
    return out;
}

/// An AES key of 32 random bytes imported into the cluster token through
/// slot `via` and used once, so its value is a needle every replica of
/// the token must hold only sealed.
inline auto import_known_key(const process_cluster& c, std::size_t via) -> scan_needle {
    std::random_device rd;
    std::vector<std::uint8_t> value(32);
    for (auto& b : value) {
        b = static_cast<std::uint8_t>(rd());
    }
    auto u = user_session::open(c, via);
    BOOST_REQUIRE(u.has_value());
    attribute_map aes;
    aes.set_ulong(CKA_CLASS, CKO_SECRET_KEY);
    aes.set_ulong(CKA_KEY_TYPE, CKK_AES);
    aes.set_bool(CKA_TOKEN, true);
    aes.set_bool(CKA_SENSITIVE, true);
    aes.set_bool(CKA_ENCRYPT, true);
    aes.set_bool(CKA_DECRYPT, true);
    aes.set_bytes(CKA_ID, std::vector<std::uint8_t>{'s', 'c', 'a', 'n'});
    aes.set_bytes(CKA_VALUE, value);
    const auto h = u->c->create_object(u->s, aes);
    BOOST_REQUIRE(h.has_value());
    std::vector<std::uint8_t> iv(16, 0x5a);
    const CK_MECHANISM cbc{CKM_AES_CBC_PAD, iv.data(), iv.size()};
    BOOST_REQUIRE(u->c->encrypt_init(u->s, cbc, *h).has_value());
    BOOST_REQUIRE(u->c->encrypt(u->s, std::vector<std::uint8_t>{'u', 's', 'e'}).has_value());
    return {"the imported AES key's value", std::move(value)};
}

namespace detail {

inline auto slurp_bytes(const std::filesystem::path& p) -> std::vector<std::uint8_t> {
    std::ifstream in(p, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

inline auto holds(const std::vector<std::uint8_t>& hay, const std::vector<std::uint8_t>& needle)
    -> bool {
    return !needle.empty() &&
           std::search(hay.begin(), hay.end(), needle.begin(), needle.end()) != hay.end();
}

}  // namespace detail

/// Stops every node and scans each by its role (see the file comment).
/// `control` is the cluster token's label.
inline void scan_by_role(process_cluster& c, const std::vector<scan_needle>& needles,
                         std::string_view control = "alpha") {
    namespace fs = std::filesystem;
    c.stop_all();  // a clean stop: what is in memory reaches the files
    const std::vector<std::uint8_t> label(control.begin(), control.end());
    std::size_t store_nodes = 0;
    for (std::size_t i = 0; i < c.size(); ++i) {
        if (!fs::exists(c.slot_dir(i))) {
            continue;  // never started
        }
        const auto& roles = c.at(i).roles;
        const bool endpoint_only = roles == "endpoint";
        // A store slot that was wiped or never held a replica has no
        // data directory to find the label in.
        const bool stores = c.store(i) && fs::exists(c.data_dir(i));
        BOOST_TEST_CONTEXT("node " << i + 1 << " (" << (roles.empty() ? "all roles" : roles)
                                   << ")") {
            std::size_t files = 0;
            bool label_found = false;
            for (const auto& e : fs::recursive_directory_iterator(c.slot_dir(i))) {
                if (!e.is_regular_file()) {
                    continue;
                }
                const auto content = detail::slurp_bytes(e.path());
                const bool in_data = e.path().string().starts_with(c.data_dir(i).string() + "/");
                ++files;
                for (const auto& [what, bytes] : needles) {
                    BOOST_TEST(!detail::holds(content, bytes),
                               what << " is in " << e.path().string());
                }
                if (in_data && detail::holds(content, label)) {
                    label_found = true;
                    BOOST_TEST(!endpoint_only,
                               "an endpoint holds the token label in " << e.path().string());
                }
            }
            if (stores) {
                ++store_nodes;
                BOOST_TEST(label_found,
                           "the token label, stored in the clear, is in the store's files");
                BOOST_TEST(files >= 4U, "the scan read the store's files");
            }
        }
    }
    BOOST_TEST(store_nodes > 0U, "a store node was scanned");
}

}  // namespace kythira::hsm::test
