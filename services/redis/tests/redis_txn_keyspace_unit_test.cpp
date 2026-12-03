// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// Transaction keys that name a key space (.kiro/specs/
/// redis-general-data-types/ task 33, redis_txn_keyspace.hpp): a key of the
/// other host carries a prefix, a host's own keys stay bare, and an envelope
/// or result moves between frames without losing a key.

#define BOOST_TEST_MODULE redis_txn_keyspace_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_kv_commands.hpp>
#include <kythira/redis/redis_kv_state_machine.hpp>
#include <kythira/redis/redis_txn_keyspace.hpp>

#include <raft/txn_state_machine.hpp>

#include <string>
#include <variant>
#include <vector>

using namespace kythira;
namespace tk = kythira::redis_txn_keyspace;

namespace {

constexpr auto ordered = redis_keyspace::ordered;
constexpr auto slot = redis_keyspace::slot;

auto bytes_of(const std::string& s) -> std::vector<std::byte> {
    std::vector<std::byte> out(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        out[i] = static_cast<std::byte>(s[i]);
    }
    return out;
}

}  // namespace

BOOST_AUTO_TEST_CASE(keys_name_their_host, *boost::unit_test::timeout(30)) {
    const auto f = tk::foreign(slot, "foo");
    BOOST_CHECK(tk::is_foreign(f));
    BOOST_CHECK(!tk::is_foreign("foo"));
    BOOST_CHECK(!tk::is_foreign(tk::k_foreign_prefix));  // no keyspace byte
    BOOST_CHECK(!tk::is_foreign(std::string(tk::k_foreign_prefix) + '\x07' + "x"));
    BOOST_CHECK(tk::owner(f, ordered) == std::pair(slot, std::string("foo")));
    BOOST_CHECK(tk::owner("foo", ordered) == std::pair(ordered, std::string("foo")));
    // An empty key is a key, in either frame.
    BOOST_CHECK(tk::owner(tk::foreign(ordered, ""), slot) == std::pair(ordered, std::string()));
    // Between frames and back, every key comes home unchanged.
    for (const std::string& k :
         std::vector<std::string>{"", "foo", "{t}x", std::string("\xff\xff", 2)}) {
        for (const auto from : {ordered, slot}) {
            for (const auto to : {ordered, slot}) {
                const auto there = tk::relative(k, from, to);
                BOOST_CHECK_EQUAL(tk::relative(there, to, from), k);
                BOOST_CHECK_EQUAL(tk::is_foreign(there), from != to);
            }
            const auto other = from == ordered ? slot : ordered;
            const auto theirs = tk::foreign(other, k);
            BOOST_CHECK_EQUAL(tk::relative(theirs, from, other), k);
        }
    }
}

// A move's prepare as the gateway sends it (target slot active: the source
// key is prefixed) reaches the source host with its own key bare and the
// target's prefixed, and comes back unchanged.
BOOST_AUTO_TEST_CASE(envelopes_and_results_change_frame, *boost::unit_test::timeout(30)) {
    const auto src = tk::foreign(ordered, "k");
    txn_prepare<std::string> p;
    p._txn = txn_id{1, 2};
    p._primary = "k";  // the target's put holds the record
    p._writes = {txn_write<std::string>{src, bytes_of("del")}};
    p._read_keys = {src};
    const auto at_source = tk::envelope_for(txn_envelope<std::string>{p}, slot, ordered);
    const auto& q = std::get<txn_prepare<std::string>>(at_source);
    BOOST_CHECK_EQUAL(q._writes.front()._key, "k");
    BOOST_CHECK_EQUAL(q._read_keys.front(), "k");
    BOOST_CHECK_EQUAL(q._primary, tk::foreign(slot, "k"));
    BOOST_CHECK(tk::envelope_for(at_source, ordered, slot) == txn_envelope<std::string>{p});
    // The bytes round-trip too.
    const auto wire = encode_txn_envelope<std::string>(txn_envelope<std::string>{p});
    BOOST_CHECK(
        tk::envelope_bytes_for(tk::envelope_bytes_for(wire, slot, ordered), ordered, slot) == wire);

    const txn_abort<std::string> a{txn_id{3, 4}, "k", {src}};
    const auto a2 = std::get<txn_abort<std::string>>(
        tk::envelope_for(txn_envelope<std::string>{a}, slot, ordered));
    BOOST_CHECK_EQUAL(a2._primary, tk::foreign(slot, "k"));
    BOOST_CHECK_EQUAL(a2._keys.front(), "k");

    const txn_cleanup<std::string> c{{txn_cleanup_item<std::string>{"k", txn_id{5, 6}}}};
    const auto c2 = std::get<txn_cleanup<std::string>>(
        tk::envelope_for(txn_envelope<std::string>{c}, ordered, slot));
    BOOST_CHECK_EQUAL(c2._items.front()._primary, tk::foreign(ordered, "k"));

    // A conflict names its key and holder in the caller's frame; a status
    // without a key leaves `_key` alone.
    txn_result<std::string> locked;
    locked._status = txn_result_status::key_locked;
    locked._key = "k";
    locked._holder = txn_lock_holder<std::string>{txn_id{7, 8}, tk::foreign(slot, "k")};
    const auto seen = tk::result_for(locked, ordered, slot);
    BOOST_CHECK_EQUAL(seen._key, tk::foreign(ordered, "k"));
    BOOST_CHECK_EQUAL(seen._holder->_primary, "k");
    txn_result<std::string> ok;
    BOOST_CHECK(tk::result_for(ok, ordered, slot) == ok);
}

// The source half of a move: `MOVEOUT` deletes the key, and the store
// refuses it at prepare once the key has left, so a second move of the
// same key aborts instead of installing a stale copy.
BOOST_AUTO_TEST_CASE(a_move_out_of_a_key_that_left_is_refused, *boost::unit_test::timeout(30)) {
    using inner_type = redis_kv_state_machine<std::uint64_t>;
    using sm_type = transactional_state_machine<inner_type, std::string, redis_kv_partitioner>;
    sm_type sm;
    std::uint64_t index = 0;
    const auto run = [&](const txn_envelope<std::string>& env) {
        return decode_txn_result<std::string>(sm.apply(encode_txn_envelope(env), ++index));
    };
    const auto one_phase = [&](std::uint64_t n, std::vector<std::byte> command) {
        txn_one_phase<std::string> op;
        op._txn = txn_id{n, 1};
        op._writes = {txn_write<std::string>{"k", std::move(command)}};
        return run(txn_envelope<std::string>{op});
    };
    // Past the typed-values gate, as a migration's source must be.
    BOOST_CHECK(one_phase(1, encode_redis_kv_command(
                                 redis_kv_format_gate_command{"k", k_redis_typed_values_level}))
                    ._status == txn_result_status::ok);
    BOOST_CHECK(one_phase(2, encode_redis_kv_command(redis_kv_set_command{"k", bytes_of("v"), 0}))
                    ._status == txn_result_status::ok);

    const auto out = make_redis_move_out_record("k", 1);
    BOOST_CHECK(redis_move_out_key(out) == std::optional<std::string>("k"));
    BOOST_CHECK(!redis_move_out_key(encode_redis_kv_command(redis_kv_del_command{"k"})));
    BOOST_CHECK(sm.inner().validate("k", out)._ok);
    BOOST_CHECK(one_phase(3, out)._status == txn_result_status::ok);
    BOOST_CHECK(!sm.inner().validate("k", out)._ok);

    txn_prepare<std::string> late;
    late._txn = txn_id{4, 1};
    late._primary = "k";
    late._is_primary = true;
    late._writes = {txn_write<std::string>{"k", out}};
    BOOST_CHECK(run(txn_envelope<std::string>{late})._status ==
                txn_result_status::validation_failed);
    // An ordinary delete of an absent key still prepares.
    late._txn = txn_id{5, 1};
    late._writes = {
        txn_write<std::string>{"k", encode_redis_kv_command(redis_kv_del_command{"k"})}};
    BOOST_CHECK(run(txn_envelope<std::string>{late})._status == txn_result_status::ok);
}
