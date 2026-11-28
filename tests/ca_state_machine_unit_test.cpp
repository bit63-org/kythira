// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#define BOOST_TEST_MODULE ca_state_machine_unit_test

#include <boost/test/unit_test.hpp>

#include <raft/ca_state_machine.hpp>

#include <chrono>
#include <cstring>
#include <functional>
#include <limits>
#include <string>
#include <vector>

using namespace raft::testing;

namespace {

auto sn(std::uint64_t value) -> certificate_serial {
    return certificate_serial::from_u64(value);
}

auto make_ledger_entry(const certificate_serial& serial, const std::string& subject)
    -> ca_ledger_entry {
    ca_ledger_entry e;
    e.serial = serial;
    e.subject = subject;
    e.dns_names = {subject + ".example.com"};
    e.certificate_pem =
        "-----BEGIN CERTIFICATE-----\nMOCK-" + subject + "\n-----END CERTIFICATE-----\n";
    e.not_before = std::chrono::system_clock::now();
    e.not_after = e.not_before + std::chrono::hours(24 * 30);
    return e;
}

}  // namespace

// ── AES-256-GCM / PBKDF2 round-trip ─────────────────────────────────────────

BOOST_AUTO_TEST_CASE(encrypt_decrypt_round_trip) {
    std::string key_pem =
        "-----BEGIN PRIVATE KEY-----\nMOCK-KEY-MATERIAL\n-----END PRIVATE KEY-----\n";
    auto encrypted = encrypt_ca_private_key(key_pem, "correct horse battery staple");
    BOOST_TEST(encrypted.find("BEGIN PRIVATE KEY") ==
               std::string::npos);  // never plaintext in the ciphertext blob

    auto decrypted = decrypt_ca_private_key(encrypted, "correct horse battery staple");
    BOOST_TEST(decrypted == key_pem);
}

BOOST_AUTO_TEST_CASE(decrypt_wrong_passphrase_throws) {
    std::string key_pem =
        "-----BEGIN PRIVATE KEY-----\nMOCK-KEY-MATERIAL\n-----END PRIVATE KEY-----\n";
    auto encrypted = encrypt_ca_private_key(key_pem, "correct passphrase");
    BOOST_CHECK_THROW(decrypt_ca_private_key(encrypted, "wrong passphrase"), std::invalid_argument);
}

BOOST_AUTO_TEST_CASE(encrypt_produces_distinct_ciphertext_each_call) {
    // Fresh salt/nonce per call — same plaintext must not produce identical
    // ciphertext (a static nonce would be a catastrophic GCM misuse).
    std::string key_pem = "-----BEGIN PRIVATE KEY-----\nMOCK\n-----END PRIVATE KEY-----\n";
    auto a = encrypt_ca_private_key(key_pem, "passphrase");
    auto b = encrypt_ca_private_key(key_pem, "passphrase");
    BOOST_TEST(a != b);
    BOOST_TEST(decrypt_ca_private_key(a, "passphrase") == key_pem);
    BOOST_TEST(decrypt_ca_private_key(b, "passphrase") == key_pem);
}

// ── apply() dispatch ─────────────────────────────────────────────────────────

BOOST_AUTO_TEST_CASE(bootstrap_ca_sets_root_material) {
    ca_state_machine sm;
    BOOST_TEST(!sm.has_root_material());

    auto encrypted_key = encrypt_ca_private_key("mock-key-pem", "unseal-passphrase");
    auto cmd = encode_bootstrap_ca_command("mock-root-cert-pem", encrypted_key);
    auto result = sm.apply(cmd, 1);

    BOOST_TEST(result.empty());
    BOOST_TEST(sm.has_root_material());
    BOOST_TEST(sm.root_certificate_pem() == "mock-root-cert-pem");
    BOOST_TEST(sm.encrypted_bootstrap_material() == encrypted_key);
}

BOOST_AUTO_TEST_CASE(duplicate_bootstrap_ca_rejected_deterministically) {
    ca_state_machine sm;
    auto cmd1 = encode_bootstrap_ca_command("root-1", encrypt_ca_private_key("key-1", "pass"));
    auto result1 = sm.apply(cmd1, 1);
    BOOST_TEST(result1.empty());

    auto cmd2 = encode_bootstrap_ca_command("root-2", encrypt_ca_private_key("key-2", "pass"));
    auto result2 = sm.apply(cmd2, 2);

    // Structured error, not a thrown exception — and the original material is untouched.
    BOOST_TEST(!result2.empty());
    std::string result2_str(reinterpret_cast<const char*>(result2.data()), result2.size());
    BOOST_TEST(result2_str.find("already_bootstrapped") != std::string::npos);
    BOOST_TEST(sm.root_certificate_pem() == "root-1");
}

BOOST_AUTO_TEST_CASE(record_issuance_appends_to_ledger) {
    ca_state_machine sm;
    auto entry = make_ledger_entry(sn(42), "client-a");
    auto cmd = encode_record_issuance_command(entry);
    auto result = sm.apply(cmd, 1);

    BOOST_TEST(result.empty());
    BOOST_REQUIRE(sm.ledger().size() == 1);
    BOOST_TEST(sm.ledger()[0].serial == sn(42));
    BOOST_TEST(sm.ledger()[0].subject == "client-a");
    BOOST_TEST(sm.ledger()[0].certificate_pem == entry.certificate_pem);
    BOOST_TEST(!sm.ledger()[0].revoked_at.has_value());
}

// Regression: certificate serial numbers are std::uint64_t and legitimately
// use the full width (RFC 5280 wants high-entropy, non-sequential serials —
// certificate_authority generates them accordingly), so roughly half of all
// real serials have bit 63 set and don't fit in an int64_t. json_to_ledger_entry()
// previously decoded via to_number<std::int64_t>() instead of
// to_number<std::uint64_t>(), which boost::json rejects with a "not exact"
// error for such values — surfacing only probabilistically (whichever random
// serial a test happened to generate), which is exactly how this escaped
// coverage the first time: every other test here uses small, hand-picked
// serials that never exercise the high bit.
BOOST_AUTO_TEST_CASE(record_issuance_survives_serial_exceeding_int64_max) {
    ca_state_machine sm;
    std::uint64_t large_serial = std::numeric_limits<std::uint64_t>::max();
    auto entry = make_ledger_entry(sn(large_serial), "client-large-serial");
    auto result = sm.apply(encode_record_issuance_command(entry), 1);

    BOOST_TEST(result.empty());
    BOOST_REQUIRE(sm.ledger().size() == 1);
    BOOST_TEST(sm.ledger()[0].serial == sn(large_serial));

    // Also exercise revocation of that same over-int64_t-range serial.
    auto revoked_at = std::chrono::system_clock::now();
    auto revoke_result =
        sm.apply(encode_record_revocation_command(sn(large_serial), revoked_at), 2);
    BOOST_TEST(revoke_result.empty());
    BOOST_REQUIRE(sm.ledger()[0].revoked_at.has_value());

    // And the snapshot round-trip, which serializes/deserializes the whole
    // ledger through the same JSON encoding.
    auto snapshot = sm.get_state();
    ca_state_machine restored;
    restored.restore_from_snapshot(snapshot, 2);
    BOOST_REQUIRE(restored.ledger().size() == 1);
    BOOST_TEST(restored.ledger()[0].serial == sn(large_serial));
}

BOOST_AUTO_TEST_CASE(record_revocation_marks_matching_serial) {
    ca_state_machine sm;
    sm.apply(encode_record_issuance_command(make_ledger_entry(sn(7), "client-b")), 1);

    auto revoked_at = std::chrono::system_clock::now();
    auto result = sm.apply(encode_record_revocation_command(sn(7), revoked_at), 2);

    BOOST_TEST(result.empty());
    BOOST_REQUIRE(sm.ledger().size() == 1);
    BOOST_REQUIRE(sm.ledger()[0].revoked_at.has_value());
    // Round-tripped through epoch-seconds encoding — compare at second granularity.
    auto expected = std::chrono::duration_cast<std::chrono::seconds>(revoked_at.time_since_epoch());
    auto actual = std::chrono::duration_cast<std::chrono::seconds>(
        sm.ledger()[0].revoked_at->time_since_epoch());
    BOOST_TEST(expected.count() == actual.count());
}

BOOST_AUTO_TEST_CASE(record_revocation_unknown_serial_rejected_deterministically) {
    ca_state_machine sm;
    sm.apply(encode_record_issuance_command(make_ledger_entry(sn(1), "client-c")), 1);

    auto result =
        sm.apply(encode_record_revocation_command(sn(999), std::chrono::system_clock::now()), 2);

    BOOST_TEST(!result.empty());
    std::string result_str(reinterpret_cast<const char*>(result.data()), result.size());
    BOOST_TEST(result_str.find("serial_not_found") != std::string::npos);
    // Untouched — the ledger's one entry is still unrevoked.
    BOOST_TEST(!sm.ledger()[0].revoked_at.has_value());
}

BOOST_AUTO_TEST_CASE(record_rpc_tls_ready_tracks_node_ids) {
    ca_state_machine sm;

    auto result = sm.apply(encode_record_rpc_tls_ready_command(2), 1);

    BOOST_TEST(result.empty());
    BOOST_TEST((sm.rpc_tls_ready_node_ids() == std::set<std::uint64_t>{2}));

    sm.apply(encode_record_rpc_tls_ready_command(1), 2);
    // Idempotent — a node re-submitting after a retry doesn't duplicate.
    sm.apply(encode_record_rpc_tls_ready_command(2), 3);

    BOOST_TEST((sm.rpc_tls_ready_node_ids() == std::set<std::uint64_t>{1, 2}));
}

BOOST_AUTO_TEST_CASE(noop_command_leaves_state_unchanged) {
    ca_state_machine sm;
    sm.apply(encode_bootstrap_ca_command("root", encrypt_ca_private_key("key", "pass")), 1);
    sm.apply(encode_record_issuance_command(make_ledger_entry(sn(1), "alice")), 2);
    auto state_before = sm.get_state();

    auto result = sm.apply(encode_noop_command(), 3);

    BOOST_TEST(result.empty());
    BOOST_TEST(sm.get_state() == state_before);
    BOOST_TEST(sm.last_applied_index() == 3);
}

// ── Property 15: determinism across replicas ────────────────────────────────

BOOST_AUTO_TEST_CASE(property_apply_is_deterministic_across_replicas) {
    ca_state_machine replica_a;
    ca_state_machine replica_b;

    auto encrypted_key = encrypt_ca_private_key("shared-key-pem", "shared-passphrase");
    std::vector<std::vector<std::byte>> commands = {
        encode_bootstrap_ca_command("shared-root-pem", encrypted_key),
        encode_record_issuance_command(make_ledger_entry(sn(1), "alice")),
        encode_record_issuance_command(make_ledger_entry(sn(2), "bob")),
        encode_record_revocation_command(sn(1), std::chrono::system_clock::now()),
        // A duplicate bootstrap and an unknown-serial revocation exercise the
        // deterministic-rejection paths identically on both replicas too.
        encode_bootstrap_ca_command("attempted-second-root", encrypt_ca_private_key("x", "y")),
        encode_record_revocation_command(sn(999), std::chrono::system_clock::now()),
    };

    std::uint64_t index = 1;
    for (const auto& cmd : commands) {
        auto result_a = replica_a.apply(cmd, index);
        auto result_b = replica_b.apply(cmd, index);
        BOOST_TEST(result_a == result_b);
        ++index;
    }

    BOOST_TEST(replica_a.get_state() == replica_b.get_state());
}

// ── restore_from_snapshot(get_state()) round-trip ───────────────────────────

BOOST_AUTO_TEST_CASE(snapshot_round_trip_preserves_state) {
    ca_state_machine original;
    auto encrypted_key = encrypt_ca_private_key("round-trip-key", "passphrase");
    original.apply(encode_bootstrap_ca_command("round-trip-root", encrypted_key), 1);
    original.apply(encode_record_issuance_command(make_ledger_entry(sn(1), "alice")), 2);
    original.apply(encode_record_issuance_command(make_ledger_entry(sn(2), "bob")), 3);
    original.apply(encode_record_revocation_command(sn(2), std::chrono::system_clock::now()), 4);

    auto snapshot = original.get_state();

    ca_state_machine restored;
    restored.restore_from_snapshot(snapshot, 4);

    BOOST_TEST(restored.has_root_material());
    BOOST_TEST(restored.root_certificate_pem() == "round-trip-root");
    BOOST_TEST(restored.encrypted_bootstrap_material() == encrypted_key);
    BOOST_REQUIRE(restored.ledger().size() == 2);
    BOOST_TEST(restored.ledger()[0].serial == sn(1));
    BOOST_TEST(!restored.ledger()[0].revoked_at.has_value());
    BOOST_TEST(restored.ledger()[1].serial == sn(2));
    BOOST_TEST(restored.ledger()[1].revoked_at.has_value());
    BOOST_TEST(restored.last_applied_index() == 4);

    // Byte-identical re-serialization confirms a full round-trip, not just a
    // field-by-field coincidence.
    BOOST_TEST(restored.get_state() == snapshot);

    // Decrypting the round-tripped material with the original passphrase
    // still recovers the original key — the encrypted blob itself round-trips
    // through JSON/base64 unmodified.
    BOOST_TEST(decrypt_ca_private_key(restored.encrypted_bootstrap_material(), "passphrase") ==
               "round-trip-key");
}

BOOST_AUTO_TEST_CASE(empty_snapshot_resets_unbootstrapped_state) {
    ca_state_machine sm;
    sm.apply(encode_record_issuance_command(make_ledger_entry(sn(3), "pre-bootstrap")), 1);
    BOOST_REQUIRE(!sm.has_root_material());

    sm.restore_from_snapshot({}, 0);
    BOOST_TEST(!sm.has_root_material());
    BOOST_TEST(sm.ledger().empty());
}

// ── restore_from_snapshot() treats snapshot bytes as untrusted ──────────────
//
// A snapshot arrives over Raft RPC and bypasses apply()'s checks, so once a
// replica is bootstrapped it must only accept a legitimate successor of its
// current state — never a swapped root/key or an erased revocation (the
// OpenBao/Vault snapshot-restore pattern). A rejected snapshot must leave the
// state untouched.

namespace {

auto bootstrapped_with_revoked_serial() -> ca_state_machine {
    ca_state_machine sm;
    sm.apply(encode_bootstrap_ca_command("root-A", encrypt_ca_private_key("key-A", "pass")), 1);
    sm.apply(encode_record_issuance_command(make_ledger_entry(sn(10), "client-a")), 2);
    sm.apply(encode_record_revocation_command(sn(10), std::chrono::system_clock::now()), 3);
    sm.apply(encode_record_rpc_tls_ready_command(1), 4);
    return sm;
}

auto forged_snapshot(const ca_state_machine& base,
                     const std::function<void(boost::json::object&)>& mutate)
    -> std::vector<std::byte> {
    auto bytes = base.get_state();
    std::string text(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    auto obj = boost::json::parse(text).as_object();
    mutate(obj);
    auto out = boost::json::serialize(obj);
    std::vector<std::byte> result(out.size());
    std::memcpy(result.data(), out.data(), out.size());
    return result;
}

void require_unchanged(const ca_state_machine& sm) {
    BOOST_TEST(sm.root_certificate_pem() == "root-A");
    BOOST_REQUIRE(sm.ledger().size() == 1);
    BOOST_TEST(sm.ledger()[0].revoked_at.has_value());
    BOOST_TEST(sm.rpc_tls_ready_node_ids().contains(1));
}

}  // namespace

BOOST_AUTO_TEST_CASE(bootstrapped_rejects_empty_snapshot) {
    auto sm = bootstrapped_with_revoked_serial();
    BOOST_CHECK_THROW(sm.restore_from_snapshot({}, 9), std::invalid_argument);
    require_unchanged(sm);
}

BOOST_AUTO_TEST_CASE(bootstrapped_rejects_root_swap) {
    auto sm = bootstrapped_with_revoked_serial();
    auto snap = forged_snapshot(sm, [](auto& o) { o["root_cert_pem"] = "attacker-root"; });
    BOOST_CHECK_THROW(sm.restore_from_snapshot(snap, 9), std::invalid_argument);
    require_unchanged(sm);
}

BOOST_AUTO_TEST_CASE(bootstrapped_rejects_key_swap) {
    auto sm = bootstrapped_with_revoked_serial();
    auto snap = forged_snapshot(sm, [](auto& o) { o["encrypted_ca_key_pem"] = "garbage"; });
    BOOST_CHECK_THROW(sm.restore_from_snapshot(snap, 9), std::invalid_argument);
    require_unchanged(sm);
}

BOOST_AUTO_TEST_CASE(bootstrapped_rejects_unrevocation) {
    auto sm = bootstrapped_with_revoked_serial();
    auto snap = forged_snapshot(
        sm, [](auto& o) { o["ledger"].as_array()[0].as_object().erase("revoked_at"); });
    BOOST_CHECK_THROW(sm.restore_from_snapshot(snap, 9), std::invalid_argument);
    require_unchanged(sm);
}

BOOST_AUTO_TEST_CASE(bootstrapped_rejects_dropped_ledger_entry) {
    auto sm = bootstrapped_with_revoked_serial();
    auto snap = forged_snapshot(sm, [](auto& o) { o["ledger"] = boost::json::array{}; });
    BOOST_CHECK_THROW(sm.restore_from_snapshot(snap, 9), std::invalid_argument);
    require_unchanged(sm);
}

BOOST_AUTO_TEST_CASE(bootstrapped_rejects_dropped_rpc_tls_ready) {
    auto sm = bootstrapped_with_revoked_serial();
    auto snap = forged_snapshot(sm, [](auto& o) { o["rpc_tls_ready"] = boost::json::array{}; });
    BOOST_CHECK_THROW(sm.restore_from_snapshot(snap, 9), std::invalid_argument);
    require_unchanged(sm);
}

BOOST_AUTO_TEST_CASE(bootstrapped_accepts_legitimate_successor) {
    auto sm = bootstrapped_with_revoked_serial();
    auto leader = sm;  // same root/key: the leader is ahead by two entries
    leader.apply(encode_record_issuance_command(make_ledger_entry(sn(11), "client-b")), 5);
    leader.apply(encode_record_rpc_tls_ready_command(2), 6);

    sm.restore_from_snapshot(leader.get_state(), 6);
    BOOST_TEST(sm.ledger().size() == 2);
    BOOST_TEST(sm.rpc_tls_ready_node_ids().contains(2));
    BOOST_TEST(sm.last_applied_index() == 6);
}

BOOST_AUTO_TEST_CASE(malformed_snapshot_leaves_state_untouched) {
    ca_state_machine sm;
    sm.apply(encode_record_issuance_command(make_ledger_entry(sn(5), "kept")), 1);
    std::string bad = R"({"bootstrapped":true,"encrypted_ca_key_pem":"k","root_cert_pem":"r"})";
    std::vector<std::byte> bytes(bad.size());
    std::memcpy(bytes.data(), bad.data(), bad.size());
    BOOST_CHECK_THROW(sm.restore_from_snapshot(bytes, 9), std::exception);
    BOOST_TEST(sm.ledger().size() == 1);
    BOOST_TEST(!sm.has_root_material());
}

// ── Textual node ids (.kiro/specs/cloud-composite-node-ids/ Requirement 12.4) ──

namespace {

auto json_of(const std::vector<std::byte>& bytes) -> boost::json::object {
    return boost::json::parse(
               std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size()))
        .as_object();
}

auto bytes_of(const boost::json::object& obj) -> std::vector<std::byte> {
    auto text = boost::json::serialize(obj);
    std::vector<std::byte> out(text.size());
    std::memcpy(out.data(), text.data(), text.size());
    return out;
}

}  // namespace

BOOST_AUTO_TEST_CASE(textual_rpc_tls_ready_command_is_versioned) {
    const std::string a = "docker:c1:a";
    auto cmd = encode_record_rpc_tls_ready_command(a);
    auto obj = json_of(cmd);
    BOOST_TEST(obj.at("version").to_number<int>() == k_rpc_tls_ready_textual_version);
    BOOST_TEST(obj.at("node_id").as_string() == a);
    // A replica that predates the version reads node_id as a number, which
    // boost::json refuses for a string: it rejects the command rather than
    // recording some other node as ready.
    BOOST_CHECK_THROW((void)obj.at("node_id").to_number<std::uint64_t>(), std::exception);
    // The numeric command is unchanged: no version field.
    BOOST_TEST(!json_of(encode_record_rpc_tls_ready_command(2)).contains("version"));

    ca_state_machine sm;
    BOOST_TEST(sm.apply(cmd, 1).empty());
    BOOST_TEST(sm.apply(cmd, 2).empty());  // a repeat is a no-op
    BOOST_TEST(sm.is_rpc_tls_ready(a));
    BOOST_TEST(!sm.is_rpc_tls_ready(std::string("docker:c1:b")));
    BOOST_TEST(sm.rpc_tls_ready_node_ids().empty());
    BOOST_TEST((sm.rpc_tls_ready_textual_node_ids() == std::set<std::string>{a}));

    // Composite ids go through their canonical text.
    auto ec2 = kythira::aws_ec2_node_id::parse("aws-ec2:us-east-1:i-0123456789abcdef0").value();
    sm.apply(encode_record_rpc_tls_ready_command(ec2), 3);
    BOOST_TEST(sm.is_rpc_tls_ready(ec2));
    BOOST_TEST(sm.rpc_tls_ready_textual_node_ids().contains(ec2.to_string()));
    // A numeric 7 and a textual "7" are different ids.
    sm.apply(encode_record_rpc_tls_ready_command(std::string("7")), 4);
    BOOST_TEST(!sm.is_rpc_tls_ready(std::uint64_t{7}));
}

BOOST_AUTO_TEST_CASE(textual_rpc_tls_ready_rejects_unknown_versions) {
    ca_state_machine sm;
    auto obj = json_of(encode_record_rpc_tls_ready_command(std::string("docker:c1:a")));
    obj["version"] = 3;
    BOOST_CHECK_THROW(sm.apply(bytes_of(obj), 1), std::invalid_argument);
    obj["version"] = k_rpc_tls_ready_textual_version;
    obj["node_id"] = "";
    BOOST_CHECK_THROW(sm.apply(bytes_of(obj), 2), std::invalid_argument);
    BOOST_TEST(sm.rpc_tls_ready_textual_node_ids().empty());
}

BOOST_AUTO_TEST_CASE(numeric_state_encodes_as_before) {
    // Neither new field appears unless used, so a numeric cluster's commands
    // and snapshots are byte-for-byte what they were.
    auto sm = bootstrapped_with_revoked_serial();
    auto state = json_of(sm.get_state());
    BOOST_TEST(!state.contains("rpc_tls_ready_textual"));
    BOOST_TEST(!state.at("ledger").as_array()[0].as_object().contains("uri_names"));
}

BOOST_AUTO_TEST_CASE(textual_state_survives_a_snapshot) {
    auto sm = bootstrapped_with_revoked_serial();
    auto entry = make_ledger_entry(sn(11), "peer-a");
    entry.dns_names.clear();
    entry.uri_names = {"urn:kythira:node:docker:c1:a"};
    sm.apply(encode_record_issuance_command(entry), 5);
    sm.apply(encode_record_rpc_tls_ready_command(std::string("docker:c1:a")), 6);

    ca_state_machine copy;
    copy.restore_from_snapshot(sm.get_state(), 6);
    BOOST_TEST(copy.is_rpc_tls_ready(std::string("docker:c1:a")));
    BOOST_REQUIRE(copy.ledger().size() == 2);
    BOOST_TEST((copy.ledger()[1].uri_names == entry.uri_names));

    // Dropping a textual ready id is refused like dropping a numeric one.
    auto snap = forged_snapshot(sm, [](auto& o) { o.erase("rpc_tls_ready_textual"); });
    BOOST_CHECK_THROW(sm.restore_from_snapshot(snap, 9), std::invalid_argument);
    BOOST_TEST(sm.is_rpc_tls_ready(std::string("docker:c1:a")));
}

// ── Wide certificate serials (.kiro/specs/cloud-composite-node-ids/ Requirement 12.5) ──

namespace {

// 20 octets, top bit set: the widest serial RFC 5280 allows.
auto wide_serial() -> certificate_serial {
    return certificate_serial::from_hex("8081828384858687888990919293949596979814").value();
}

auto bytes_of_text(std::string_view text) -> std::vector<std::byte> {
    std::vector<std::byte> out(text.size());
    std::memcpy(out.data(), text.data(), text.size());
    return out;
}

}  // namespace

BOOST_AUTO_TEST_CASE(numeric_serial_commands_encode_as_before) {
    // Every serial that fits 64 bits — every serial the in-house CA issues —
    // is still a bare JSON number with no "version", so a numeric cluster's
    // log is unchanged and older replicas keep reading it.
    for (std::uint64_t value : {std::uint64_t{42}, std::numeric_limits<std::uint64_t>::max()}) {
        auto issuance = json_of(encode_record_issuance_command(make_ledger_entry(sn(value), "a")));
        BOOST_TEST(!issuance.contains("version"));
        BOOST_TEST(issuance.at("serial").to_number<std::uint64_t>() == value);
        auto revocation =
            json_of(encode_record_revocation_command(sn(value), std::chrono::system_clock::now()));
        BOOST_TEST(!revocation.contains("version"));
        BOOST_TEST(revocation.at("serial").to_number<std::uint64_t>() == value);
    }
}

BOOST_AUTO_TEST_CASE(legacy_numeric_serial_entries_still_decode) {
    // Bytes exactly as the encoder wrote them before certificate_serial
    // existed: commands and a snapshot with numeric serials, one above
    // INT64_MAX.
    ca_state_machine sm;
    BOOST_TEST(sm.apply(bytes_of_text(R"({"serial":18446744073709551615,"subject":"old",)"
                                      R"("dns_names":["old.example.com"],"ip_addresses":[],)"
                                      R"("certificate_pem":"PEM-OLD","not_before":1700000000,)"
                                      R"("not_after":1800000000,"type":1})"),
                        1)
                   .empty());
    BOOST_TEST(sm.apply(bytes_of_text(
                            R"({"type":2,"serial":18446744073709551615,"revoked_at":1750000000})"),
                        2)
                   .empty());
    BOOST_REQUIRE(sm.ledger().size() == 1);
    BOOST_TEST(sm.ledger()[0].serial == sn(std::numeric_limits<std::uint64_t>::max()));
    BOOST_TEST(sm.ledger()[0].revoked_at.has_value());

    ca_state_machine restored;
    restored.restore_from_snapshot(
        bytes_of_text(R"({"bootstrapped":true,"encrypted_ca_key_pem":"k","root_cert_pem":"r",)"
                      R"("ledger":[{"serial":7,"subject":"s","dns_names":[],"ip_addresses":[],)"
                      R"("certificate_pem":"P","not_before":1,"not_after":2,"revoked_at":1}],)"
                      R"("rpc_tls_ready":[1]})"),
        3);
    BOOST_REQUIRE(restored.ledger().size() == 1);
    BOOST_TEST(restored.ledger()[0].serial == sn(7));
    BOOST_TEST(restored.ledger()[0].revoked_at.has_value());
}

BOOST_AUTO_TEST_CASE(twenty_octet_serial_round_trips_through_ledger_and_snapshot) {
    const auto wide = wide_serial();
    auto entry = make_ledger_entry(wide, "cloud-issued");

    // Versioned, with the serial as hex: a replica that predates the version
    // reads "serial" as a number, which boost::json refuses for a string, so
    // it rejects the entry rather than recording some other serial.
    auto issuance = encode_record_issuance_command(entry);
    auto obj = json_of(issuance);
    BOOST_TEST(obj.at("version").to_number<int>() ==
               ca_state_machine_detail::k_wide_serial_version);
    BOOST_TEST(obj.at("serial").as_string() == "8081828384858687888990919293949596979814");
    BOOST_CHECK_THROW((void)obj.at("serial").to_number<std::uint64_t>(), std::exception);

    ca_state_machine sm;
    sm.apply(encode_bootstrap_ca_command("root", encrypt_ca_private_key("key", "pass")), 1);
    sm.apply(encode_record_issuance_command(make_ledger_entry(sn(1), "in-house")), 2);
    BOOST_TEST(sm.apply(issuance, 3).empty());
    BOOST_REQUIRE(sm.ledger().size() == 2);
    BOOST_TEST(sm.ledger()[1].serial == wide);

    // Revoked by the full value; a serial differing only in its last octet,
    // or one sharing its low 64 bits, does not match.
    const auto now = std::chrono::system_clock::now();
    auto near_miss = certificate_serial::from_hex("8081828384858687888990919293949596979815");
    BOOST_TEST(!sm.apply(encode_record_revocation_command(near_miss.value(), now), 4).empty());
    auto low_bits = certificate_serial::from_hex("9293949596979814");
    BOOST_TEST(!sm.apply(encode_record_revocation_command(low_bits.value(), now), 5).empty());
    BOOST_TEST(!sm.ledger()[1].revoked_at.has_value());
    auto revocation = encode_record_revocation_command(wide, now);
    BOOST_TEST(json_of(revocation).at("version").to_number<int>() ==
               ca_state_machine_detail::k_wide_serial_version);
    BOOST_TEST(sm.apply(revocation, 6).empty());
    BOOST_TEST(sm.ledger()[1].revoked_at.has_value());
    BOOST_TEST(!sm.ledger()[0].revoked_at.has_value());

    // Snapshot: only the wide entry is versioned; the in-house one is as before.
    auto snapshot = sm.get_state();
    auto ledger = json_of(snapshot).at("ledger").as_array();
    BOOST_TEST(!ledger[0].as_object().contains("version"));
    BOOST_TEST(ledger[1].as_object().at("version").to_number<int>() ==
               ca_state_machine_detail::k_wide_serial_version);

    ca_state_machine restored;
    restored.restore_from_snapshot(snapshot, 6);
    BOOST_REQUIRE(restored.ledger().size() == 2);
    BOOST_TEST(restored.ledger()[1].serial == wide);
    BOOST_TEST(restored.ledger()[1].revoked_at.has_value());
    BOOST_TEST(restored.get_state() == snapshot);

    // A bootstrapped replica accepts the same snapshot as a successor, and
    // still refuses one that un-revokes the wide serial.
    restored.restore_from_snapshot(snapshot, 7);
    auto unrevoked = forged_snapshot(
        sm, [](auto& o) { o["ledger"].as_array()[1].as_object().erase("revoked_at"); });
    BOOST_CHECK_THROW(restored.restore_from_snapshot(unrevoked, 8), std::invalid_argument);
    BOOST_TEST(restored.ledger()[1].revoked_at.has_value());
}

BOOST_AUTO_TEST_CASE(serial_just_over_64_bits_is_versioned) {
    // Nine octets: the narrowest serial that needs the new form.
    auto nine = certificate_serial::from_hex("010000000000000000").value();
    auto obj = json_of(encode_record_revocation_command(nine, std::chrono::system_clock::now()));
    BOOST_TEST(obj.contains("version"));
    BOOST_TEST(obj.at("serial").as_string() == "010000000000000000");
}

BOOST_AUTO_TEST_CASE(wide_serial_rejects_unknown_versions_and_bad_hex) {
    ca_state_machine sm;
    auto base = json_of(encode_record_issuance_command(make_ledger_entry(wide_serial(), "w")));

    auto unknown = base;
    unknown["version"] = 3;
    BOOST_CHECK_THROW(sm.apply(bytes_of(unknown), 1), std::invalid_argument);

    for (const char* bad :
         {"zz", "abc", "", "0x01", "8081828384858687888990919293949596979814ff"}) {
        auto malformed = base;
        malformed["serial"] = bad;
        BOOST_CHECK_THROW(sm.apply(bytes_of(malformed), 2), std::invalid_argument);
    }
    BOOST_TEST(sm.ledger().empty());

    auto revoke =
        json_of(encode_record_revocation_command(wide_serial(), std::chrono::system_clock::now()));
    revoke["serial"] = "not-hex";
    BOOST_CHECK_THROW(sm.apply(bytes_of(revoke), 3), std::invalid_argument);
}

// ── record_time_floor (.kiro/specs/az-cold-start/ Requirement 10.2) ─────────

BOOST_AUTO_TEST_CASE(time_floor_only_rises_and_survives_snapshots) {
    ca_state_machine sm;
    BOOST_TEST(sm.time_floor() == 0);
    // No floor yet: the snapshot format is unchanged.
    BOOST_TEST(!boost::json::parse(std::string(reinterpret_cast<const char*>(sm.get_state().data()),
                                               sm.get_state().size()))
                    .as_object()
                    .contains("time_floor"));
    BOOST_TEST(sm.apply(encode_record_time_floor_command(1'795'000'000), 1).empty());
    // A new leader with a slower clock never moves it back.
    BOOST_TEST(sm.apply(encode_record_time_floor_command(1'794'000'000), 2).empty());
    BOOST_TEST(sm.time_floor() == 1'795'000'000);
    BOOST_TEST(sm.apply(encode_record_time_floor_command(1'795'000'600), 3).empty());
    BOOST_TEST(sm.time_floor() == 1'795'000'600);

    ca_state_machine restored;
    restored.restore_from_snapshot(sm.get_state(), 3);
    BOOST_TEST(restored.time_floor() == 1'795'000'600);
}

BOOST_AUTO_TEST_CASE(bootstrapped_rejects_a_lower_time_floor) {
    auto sm = bootstrapped_with_revoked_serial();
    sm.apply(encode_record_time_floor_command(1'795'000'000), 5);
    auto lower = forged_snapshot(sm, [](auto& o) { o["time_floor"] = 1'700'000'000; });
    BOOST_CHECK_THROW(sm.restore_from_snapshot(lower, 9), std::invalid_argument);
    auto dropped = forged_snapshot(sm, [](auto& o) { o.erase("time_floor"); });
    BOOST_CHECK_THROW(sm.restore_from_snapshot(dropped, 9), std::invalid_argument);
    require_unchanged(sm);
    BOOST_TEST(sm.time_floor() == 1'795'000'000);

    auto higher = forged_snapshot(sm, [](auto& o) { o["time_floor"] = 1'795'000'600; });
    sm.restore_from_snapshot(higher, 9);
    BOOST_TEST(sm.time_floor() == 1'795'000'600);
}

// ── Intermediate CAs (az-cold-start Requirements 3.4 and 9.4) ──────────────

namespace {

auto intermediate(std::string kind, std::string cert, std::int64_t not_after) -> ca_intermediate {
    return {.kind = std::move(kind),
            .certificate_pem = std::move(cert),
            .chain_pem = "root-A",
            .encrypted_key_pem = encrypt_ca_private_key("inter-key", "pass"),
            .not_after = not_after};
}

}  // namespace

BOOST_AUTO_TEST_CASE(intermediates_are_appended_and_the_newest_unexpired_signs) {
    ca_state_machine sm;
    sm.apply(encode_bootstrap_ca_command("root-A", encrypt_ca_private_key("key-A", "pass")), 1);
    BOOST_TEST(sm.current_intermediate(k_online_intermediate, 100) == nullptr);

    BOOST_TEST(sm.apply(encode_record_intermediate_command(intermediate("online", "on-1", 1000)), 2)
                   .empty());
    BOOST_TEST(
        sm.apply(encode_record_intermediate_command(intermediate("bootstrap", "bs-1", 5000)), 3)
            .empty());
    BOOST_TEST(sm.apply(encode_record_intermediate_command(intermediate("online", "on-2", 2000)), 4)
                   .empty());
    BOOST_TEST(sm.intermediates().size() == 3U);

    BOOST_REQUIRE(sm.current_intermediate(k_online_intermediate, 100) != nullptr);
    BOOST_TEST(sm.current_intermediate(k_online_intermediate, 100)->certificate_pem == "on-2");
    BOOST_TEST(sm.current_intermediate(k_bootstrap_intermediate, 100)->certificate_pem == "bs-1");
    // Past the newest's end, none: an expired intermediate never signs.
    BOOST_TEST(sm.current_intermediate(k_online_intermediate, 2000) == nullptr);

    // A repeat is refused without changing anything.
    auto err =
        sm.apply(encode_record_intermediate_command(intermediate("online", "on-1", 1000)), 5);
    BOOST_TEST(!err.empty());
    BOOST_TEST(sm.intermediates().size() == 3U);
}

BOOST_AUTO_TEST_CASE(malformed_intermediates_are_refused) {
    ca_state_machine sm;
    BOOST_CHECK_THROW(
        sm.apply(encode_record_intermediate_command(intermediate("offline", "x", 1)), 1),
        std::invalid_argument);
    auto incomplete = intermediate("online", "x", 1);
    incomplete.encrypted_key_pem.clear();
    BOOST_CHECK_THROW(sm.apply(encode_record_intermediate_command(incomplete), 2),
                      std::invalid_argument);
    BOOST_TEST(sm.intermediates().empty());
}

BOOST_AUTO_TEST_CASE(intermediates_survive_a_snapshot_and_cannot_be_dropped_by_one) {
    auto sm = bootstrapped_with_revoked_serial();
    // No intermediates: the snapshot format is unchanged.
    BOOST_TEST(json_of(sm.get_state()).if_contains("intermediates") == nullptr);

    sm.apply(encode_record_intermediate_command(intermediate("online", "on-1", 1000)), 5);
    sm.apply(encode_record_intermediate_command(intermediate("bootstrap", "bs-1", 5000)), 6);

    ca_state_machine copy;
    copy.restore_from_snapshot(sm.get_state(), 6);
    BOOST_TEST(copy.intermediates() == sm.intermediates());

    // A successor with one more is fine.
    auto grown = sm.get_state();
    {
        ca_state_machine next;
        next.restore_from_snapshot(grown, 6);
        next.apply(encode_record_intermediate_command(intermediate("online", "on-2", 2000)), 7);
        BOOST_CHECK_NO_THROW(sm.restore_from_snapshot(next.get_state(), 7));
        BOOST_TEST(sm.intermediates().size() == 3U);
    }

    // Dropping, altering or reordering one is refused.
    auto dropped = forged_snapshot(sm, [](auto& o) { o["intermediates"].as_array().pop_back(); });
    BOOST_CHECK_THROW(sm.restore_from_snapshot(dropped, 9), std::invalid_argument);
    auto swapped = forged_snapshot(sm, [](auto& o) {
        o["intermediates"].as_array()[0].as_object()["encrypted_key_pem"] = "attacker";
    });
    BOOST_CHECK_THROW(sm.restore_from_snapshot(swapped, 9), std::invalid_argument);
    auto reordered = forged_snapshot(sm, [](auto& o) {
        auto& a = o["intermediates"].as_array();
        std::swap(a[0], a[1]);
    });
    BOOST_CHECK_THROW(sm.restore_from_snapshot(reordered, 9), std::invalid_argument);
    BOOST_TEST(sm.intermediates().size() == 3U);
}
