// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The change log (`.kiro/specs/dynamodb-compatible-api/` task 15,
// Requirement 14.1): the record and state codecs, one record per write that
// changed an item, timestamps that never go back, restart and replay, the
// lineage of streams across a split and a merge, and a snapshot install that
// fetches the active segment so the follower appends the same bytes as the
// leader. Runs the item state machine on memory_kv_engine with a real
// record_segment_store in a temporary directory.

#define BOOST_TEST_MODULE dynamodb_change_log_test

#include <boost/test/unit_test.hpp>

#include <kythira/dynamodb/change_log.hpp>
#include <kythira/dynamodb/expr_request.hpp>
#include <kythira/dynamodb/item_state_machine.hpp>
#include <kythira/dynamodb/key_layout.hpp>

#include <raft/memory_kv_engine.hpp>
#include <raft/record_segment_store.hpp>
#include <raft/remote_segment_store.hpp>
#include <raft/segment_volume_service.hpp>

#include <boost/json.hpp>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <random>
#include <string>
#include <vector>

namespace ddb = kythira::dynamodb;
using kythira::memory_kv_engine;
using kythira::record_segment_store;

namespace {

using item_sm = ddb::dynamo_item_state_machine<>;

constexpr std::uint64_t k_table = 7;
constexpr std::uint64_t k_now = 1794300000000ULL;

auto schema() -> ddb::key_schema {
    ddb::key_schema s;
    s.partition_name = "pk";
    s.partition_type = ddb::attribute_type::S;
    s.sort_name = "sk";
    s.sort_type = ddb::attribute_type::N;
    return s;
}

auto json_item(const char* text) -> ddb::item {
    auto parsed = ddb::item_from_json(boost::json::parse(text).as_object());
    BOOST_REQUIRE(parsed.has_value());
    return *parsed;
}

auto compile(const char* op, const char* input) -> ddb::expression_set {
    ddb::request_keys keys;
    keys.table = schema();
    auto compiled = ddb::compile_request(op, boost::json::parse(input).as_object(), keys);
    BOOST_REQUIRE(compiled.has_value());
    return *compiled;
}

auto bytes_of(const std::string& s) -> std::vector<std::byte> {
    std::vector<std::byte> out(s.size());
    for (std::size_t i = 0; i < s.size(); ++i) {
        out[i] = static_cast<std::byte>(s[i]);
    }
    return out;
}

auto temp_dir(const std::string& what) -> std::filesystem::path {
    std::random_device rd;
    auto p = std::filesystem::temp_directory_path() /
             ("kythira-ddb-log-" + what + "-" + std::to_string(rd()));
    std::filesystem::create_directories(p);
    return p;
}

auto store_at(const std::filesystem::path& dir) -> std::unique_ptr<record_segment_store> {
    kythira::record_segment_store_options o;
    o._data_dir = dir;
    o._barriers_enabled = false;
    return std::make_unique<record_segment_store>(o);
}

/// One replica: an engine, a store and the state machine over the table.
struct replica {
    std::filesystem::path dir;
    memory_kv_engine engine;
    std::unique_ptr<record_segment_store> store;
    item_sm sm;
    std::uint64_t index = 0;

    explicit replica(const std::string& name, bool with_store = true) : dir(temp_dir(name)) {
        if (with_store) {
            store = store_at(dir);
        }
        sm.set_change_log(store.get());
        sm.open(engine, ddb::table_range(k_table));
    }
    replica(const replica&) = delete;
    auto operator=(const replica&) -> replica& = delete;
    replica(replica&&) = delete;
    auto operator=(replica&&) -> replica& = delete;
    ~replica() {
        store.reset();
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }

    auto run(const ddb::item_command& c) -> ddb::item_result {
        const auto out = sm.apply(bytes_of(ddb::encode_item_command(c)), ++index);
        auto r = ddb::decode_item_result(
            std::string_view(reinterpret_cast<const char*>(out.data()), out.size()));
        BOOST_REQUIRE(r.has_value());
        return *r;
    }

    static auto command(ddb::item_command::kind op, const char* it, const char* input,
                        std::uint64_t written_ms) -> ddb::item_command {
        ddb::item_command c;
        c.op = op;
        c.table_id = k_table;
        c.schema = schema();
        c.payload = json_item(it);
        c.expressions = compile(op == ddb::item_command::kind::put      ? "PutItem"
                                : op == ddb::item_command::kind::update ? "UpdateItem"
                                                                        : "DeleteItem",
                                input);
        c.log_changes = true;
        c.written_ms = written_ms;
        return c;
    }

    auto put(const char* it, const char* input = "{}", std::uint64_t at = k_now)
        -> ddb::item_result {
        return run(command(ddb::item_command::kind::put, it, input, at));
    }
    auto update(const char* key, const char* input, std::uint64_t at = k_now) -> ddb::item_result {
        return run(command(ddb::item_command::kind::update, key, input, at));
    }
    auto del(const char* key, const char* input = "{}", std::uint64_t at = k_now)
        -> ddb::item_result {
        return run(command(ddb::item_command::kind::delete_, key, input, at));
    }

    auto records(std::uint64_t from = 1) const
        -> std::vector<std::pair<std::uint64_t, ddb::change_record>> {
        return sm.read_changes(from);
    }
};

constexpr const char* k_a1 = R"({"pk":{"S":"a"},"sk":{"N":"1"}})";

auto key_of(const char* pk) -> std::string {
    return ddb::partition_prefix(k_table, ddb::attribute_value::string(pk));
}

}  // namespace

BOOST_AUTO_TEST_CASE(records_and_state_round_trip) {
    ddb::change_record r;
    r.event = ddb::change_event::modify;
    r.table_id = 42;
    r.keys = json_item(k_a1);
    r.old_image = json_item(R"({"pk":{"S":"a"},"sk":{"N":"1"},"v":{"N":"1"}})");
    r.new_image = json_item(R"({"pk":{"S":"a"},"sk":{"N":"1"},"v":{"N":"2"}})");
    r.ttl_delete = true;
    r.written_ms = k_now;
    BOOST_TEST((ddb::decode_change_record(ddb::encode_change_record(r)) == r));
    BOOST_TEST(!ddb::decode_change_record("").has_value());

    ddb::change_log_state s;
    s.epoch = 3;
    s.last_ms = k_now;
    s.current.key = ddb::change_stream_key("t/", 3);
    s.current.parents = {"ddb/x/2"};
    s.current.last_seq = 9;
    kythira::record_segment_descriptor d;
    d._stream = "ddb/x/2";
    d._first_seq = 1;
    d._last_seq = 4;
    d._records = 4;
    d._bytes = 300;
    d._sha256[0] = std::byte{7};
    d._sealed = true;
    s.current.sealed.push_back(d);
    s.current.active = d;
    s.closed.push_back(ddb::log_stream{"ddb/x/2", {}, {d}, std::nullopt, 1, 4});
    BOOST_TEST((ddb::decode_change_log_state(ddb::encode_change_log_state(s)) == s));
    auto bytes = ddb::encode_change_log_state(s);
    bytes.push_back('x');
    BOOST_TEST(!ddb::decode_change_log_state(bytes).has_value());
}

BOOST_AUTO_TEST_CASE(commands_without_log_fields_keep_format_two) {
    auto c = replica::command(ddb::item_command::kind::put, k_a1, "{}", 0);
    c.log_changes = false;
    BOOST_TEST(ddb::encode_item_command(c)[0] == '\2');
    c.log_changes = true;
    c.ttl_delete = true;
    c.written_ms = k_now;
    const auto bytes = ddb::encode_item_command(c);
    BOOST_TEST(bytes[0] == '\3');
    ddb::item_command back;
    BOOST_REQUIRE(ddb::decode_item_command(bytes, back) == ddb::item_command_status::ok);
    BOOST_TEST((back == c));
}

BOOST_AUTO_TEST_CASE(every_write_that_changes_an_item_appends_one_record) {
    replica r("writes");
    BOOST_TEST(!r.sm.change_log().has_value());
    (void)r.put(R"({"pk":{"S":"a"},"sk":{"N":"1"},"v":{"N":"1"}})");
    (void)r.update(k_a1, R"({"UpdateExpression":"SET v = :v",)"
                         R"("ExpressionAttributeValues":{":v":{"N":"2"}}})");
    (void)r.del(k_a1);

    const auto got = r.records();
    BOOST_REQUIRE(got.size() == 3U);
    BOOST_TEST(got[0].first == 1U);
    BOOST_TEST(got[2].first == 3U);
    BOOST_TEST((got[0].second.event == ddb::change_event::insert));
    BOOST_TEST(!got[0].second.old_image.has_value());
    BOOST_TEST((got[0].second.keys == json_item(k_a1)));
    BOOST_TEST((got[1].second.event == ddb::change_event::modify));
    BOOST_TEST(
        (got[1].second.old_image == json_item(R"({"pk":{"S":"a"},"sk":{"N":"1"},"v":{"N":"1"}})")));
    BOOST_TEST(
        (got[1].second.new_image == json_item(R"({"pk":{"S":"a"},"sk":{"N":"1"},"v":{"N":"2"}})")));
    BOOST_TEST((got[2].second.event == ddb::change_event::remove));
    BOOST_TEST(!got[2].second.new_image.has_value());

    const auto& st = r.sm.change_log();
    BOOST_REQUIRE(st.has_value());
    BOOST_TEST(st->epoch == 0U);
    BOOST_TEST(st->current.key == ddb::change_stream_key(ddb::table_range(k_table).start, 0));
    BOOST_TEST(st->current.last_seq == 3U);
}

BOOST_AUTO_TEST_CASE(writes_that_change_nothing_append_nothing) {
    replica r("noop");
    (void)r.put(R"({"pk":{"S":"a"},"sk":{"N":"1"},"v":{"N":"1"}})");
    // A failed condition, the same item again (in another attribute order),
    // an update to the value it has, and a delete of a missing item.
    (void)r.put(R"({"pk":{"S":"a"},"sk":{"N":"1"}})",
                R"j({"ConditionExpression":"attribute_not_exists(pk)"})j");
    (void)r.put(R"({"v":{"N":"1"},"sk":{"N":"1"},"pk":{"S":"a"}})");
    (void)r.update(k_a1, R"({"UpdateExpression":"SET v = :v",)"
                         R"("ExpressionAttributeValues":{":v":{"N":"1"}}})");
    (void)r.del(R"({"pk":{"S":"zz"},"sk":{"N":"1"}})");
    // A table whose changes are not logged.
    auto unlogged = replica::command(ddb::item_command::kind::put,
                                     R"({"pk":{"S":"b"},"sk":{"N":"1"}})", "{}", k_now);
    unlogged.log_changes = false;
    (void)r.run(unlogged);
    BOOST_TEST(r.records().size() == 1U);
    BOOST_TEST(r.sm.change_log()->current.last_seq == 1U);
}

BOOST_AUTO_TEST_CASE(record_times_never_go_back_and_carry_ttl_deletes) {
    replica r("times");
    (void)r.put(k_a1, "{}", k_now + 5000);
    auto ttl = replica::command(ddb::item_command::kind::delete_, k_a1, "{}", k_now);
    ttl.ttl_delete = true;
    (void)r.run(ttl);
    const auto got = r.records();
    BOOST_REQUIRE(got.size() == 2U);
    BOOST_TEST(got[1].second.written_ms == k_now + 5000);
    BOOST_TEST(got[1].second.ttl_delete);
    BOOST_TEST(!got[0].second.ttl_delete);
}

BOOST_AUTO_TEST_CASE(a_replica_without_a_store_keeps_the_same_state) {
    replica with("with");
    replica without("without", false);
    for (auto* r : {&with, &without}) {
        (void)r->put(k_a1);
        (void)r->put(R"({"pk":{"S":"b"},"sk":{"N":"1"}})");
    }
    BOOST_TEST(without.records().empty());
    BOOST_TEST(with.sm.change_log()->current.last_seq == without.sm.change_log()->current.last_seq);
    BOOST_TEST(with.sm.change_log()->epoch == without.sm.change_log()->epoch);
}

BOOST_AUTO_TEST_CASE(a_restart_drops_records_the_engine_never_covered) {
    replica r("restart");
    (void)r.put(k_a1);
    (void)r.put(R"({"pk":{"S":"b"},"sk":{"N":"1"}})");
    // A record appended whose entry never reached the engine (a crash
    // between the two): the reopened group truncates it, and the replayed
    // entry appends it again as seq 3.
    const auto key = r.sm.change_log()->current.key;
    const std::string stray = "stray";
    (void)r.store->append(
        key, kythira::segment_record_view{
                 3, static_cast<std::int64_t>(k_now),
                 std::span<const std::byte>(reinterpret_cast<const std::byte*>(stray.data()),
                                            stray.size())});
    r.store.reset();
    r.store = store_at(r.dir);
    item_sm reopened;
    reopened.set_change_log(r.store.get());
    reopened.open(r.engine, ddb::table_range(k_table));
    BOOST_TEST(r.store->last_seq(key).value_or(0) == 2U);
    BOOST_TEST(reopened.read_changes(1).size() == 2U);
}

BOOST_AUTO_TEST_CASE(a_split_closes_the_stream_and_opens_one_per_group) {
    replica r("split");
    (void)r.put(k_a1);
    (void)r.put(R"({"pk":{"S":"zzz"},"sk":{"N":"1"}})");
    const auto parent = r.sm.change_log()->current.key;
    // Split at a partition between the two items.
    const auto cut_a = key_of("a");
    const auto cut_z = key_of("zzz");
    const auto cut = std::max(cut_a, cut_z);
    const auto children = r.sm.split_at({cut});
    BOOST_REQUIRE(children.size() == 1U);

    // The parent's stream is sealed in the store and named by both groups.
    BOOST_TEST(!r.store->local_segments(parent).empty());
    const auto& mine = *r.sm.change_log();
    BOOST_TEST(mine.epoch == 1U);
    BOOST_TEST(mine.current.parents == std::vector<std::string>{parent});
    BOOST_TEST(mine.current.key == ddb::change_stream_key(ddb::table_range(k_table).start, 1));
    BOOST_REQUIRE(mine.closed.size() == 1U);
    BOOST_TEST(mine.closed[0].key == parent);
    BOOST_TEST(mine.closed[0].last_seq == 2U);
    BOOST_REQUIRE(mine.closed[0].sealed.size() == 1U);
    BOOST_TEST(mine.closed[0].sealed[0]._sealed);

    item_sm child;
    child.set_change_log(r.store.get());
    child.open(r.engine, children[0]);
    BOOST_REQUIRE(child.change_log().has_value());
    BOOST_TEST(child.change_log()->current.key == ddb::change_stream_key(cut, 1));
    BOOST_TEST(child.change_log()->current.parents == std::vector<std::string>{parent});

    // Later writes go to each group's own stream.
    const bool a_in_parent = cut_a < cut;
    const char* below = a_in_parent ? k_a1 : R"({"pk":{"S":"zzz"},"sk":{"N":"1"}})";
    (void)r.del(below);
    BOOST_TEST(r.sm.change_log()->current.last_seq == 1U);
    BOOST_TEST(r.records().size() == 1U);
    BOOST_TEST(child.change_log()->current.last_seq == 0U);
}

// A node killed after a split sealed the parent's segment but before the
// engine took the split replays it on restart and finds the segment
// already sealed. The closed stream must still name the segment: a replica
// that installs a snapshot from this node fetches only the segments the
// state names, and read every record of a segment it never fetched as never
// written (the chaos scenario's "items with no stream record").
BOOST_AUTO_TEST_CASE(a_split_replayed_after_its_seal_reached_disk_still_names_the_segment) {
    replica r("split-replayed");
    (void)r.put(k_a1);
    (void)r.put(R"({"pk":{"S":"zzz"},"sk":{"N":"1"}})");
    const auto parent = r.sm.change_log()->current.key;
    const auto cut = std::max(key_of("a"), key_of("zzz"));

    // The kill: the seal is durable, the engine never saw the split.
    BOOST_REQUIRE(r.store->seal(parent).has_value());
    r.store.reset();
    r.store = store_at(r.dir);
    item_sm reopened;
    reopened.set_change_log(r.store.get());
    reopened.open(r.engine, ddb::table_range(k_table));
    BOOST_REQUIRE(reopened.split_at({cut}).size() == 1U);
    const auto& st = *reopened.change_log();
    BOOST_REQUIRE(st.closed.size() == 1U);
    BOOST_TEST(st.closed[0].key == parent);
    BOOST_REQUIRE(st.closed[0].sealed.size() == 1U);
    BOOST_TEST(st.closed[0].sealed[0]._last_seq == 2U);

    // A replica that installs this node's snapshot fetches the segment and
    // reads both records.
    const auto snap = r.dir / "snap";
    const auto manifest = reopened.checkpoint(snap);
    const auto fdir = temp_dir("split-replayed-follower");
    memory_kv_engine fengine;
    auto fstore = store_at(fdir);
    item_sm follower;
    follower.set_change_log(fstore.get());
    follower.open(fengine, reopened.range());
    follower.ingest(snap, manifest, 3);
    const auto missing = follower.missing_change_segments(parent, 1, 0);
    BOOST_REQUIRE(missing.size() == 1U);
    const std::vector<std::string> peers{"leader"};
    BOOST_REQUIRE(fstore->fetch_segment(
        missing[0], peers,
        [&](const std::string&, const std::string& stream, std::uint64_t first,
            std::uint64_t length) { return r.store->read_segment_bytes(stream, first, length); }));
    BOOST_TEST(follower.change_page_of(parent, 1, 100).records.size() == 2U);
    fstore.reset();
    std::error_code ec;
    std::filesystem::remove_all(fdir, ec);
}

// A node killed after a split's engine batch but before the host saved the
// layout naming the children restarts with the parent on its old, wider
// range, so the host replays the split entry as one not yet made. In the
// window the child may already have applied writes of its own. The replay
// must change nothing: cutting again closed the stream the split opened
// (this node's streams were then named one epoch apart from every other
// replica's) and wrote the child's metadata back to the split point, so the
// child applied its writes again, found their items already there and
// logged nothing for them (the chaos scenario's "items with no stream
// record" with no hole in any shard).
BOOST_AUTO_TEST_CASE(a_split_replayed_on_the_old_range_after_the_engine_took_it_changes_nothing) {
    replica r("split-replayed-wide");
    (void)r.put(k_a1);
    (void)r.put(R"({"pk":{"S":"zzz"},"sk":{"N":"1"}})");
    const auto cut = std::max(key_of("a"), key_of("zzz"));
    const char* above = key_of("a") < cut ? R"({"pk":{"S":"zzz"},"sk":{"N":"2"}})"
                                          : R"({"pk":{"S":"a"},"sk":{"N":"2"}})";
    const auto children = r.sm.split_at({cut});
    BOOST_REQUIRE(children.size() == 1U);
    const auto parent_state = *r.sm.change_log();

    // The child applies a conditional put before the kill.
    item_sm child;
    child.set_change_log(r.store.get());
    child.open(r.engine, children[0]);
    const auto put = ddb::encode_item_command(
        replica::command(ddb::item_command::kind::put, above,
                         R"j({"ConditionExpression":"attribute_not_exists(pk)"})j", k_now));
    const std::uint64_t child_index = r.index + 5;
    (void)child.apply(bytes_of(put), child_index);
    BOOST_REQUIRE(child.change_log()->current.last_seq == 1U);
    const auto child_state = *child.change_log();

    // The restart: the layout still names the parent's old range.
    r.store.reset();
    r.store = store_at(r.dir);
    item_sm reopened;
    reopened.set_change_log(r.store.get());
    reopened.open(r.engine, ddb::table_range(k_table));
    const auto again = reopened.split_at({cut});
    BOOST_REQUIRE(again.size() == 1U);
    BOOST_TEST((again[0] == children[0]));
    BOOST_TEST((reopened.range() == r.sm.range()));
    BOOST_TEST((reopened.change_log() == std::optional{parent_state}));

    // The child comes back where it was, and its replayed put changes
    // nothing it has not already logged.
    item_sm child_again;
    child_again.set_change_log(r.store.get());
    child_again.open(r.engine, children[0]);
    BOOST_TEST(child_again.applied_index() == child_index);
    BOOST_TEST((child_again.change_log() == std::optional{child_state}));
    (void)child_again.apply(bytes_of(put), child_index);
    BOOST_TEST(child_again.read_changes(1).size() == 1U);
}

// A lagging node may get the child from a peer's snapshot before it applies
// the split itself. The split then still closes the parent's stream, as
// every other replica did, and leaves the installed child as it is.
BOOST_AUTO_TEST_CASE(a_split_applied_after_its_child_was_installed_keeps_the_child) {
    replica peer("split-installed-peer");
    replica lagging("split-installed-lagging");
    for (auto* r : {&peer, &lagging}) {
        (void)r->put(k_a1);
        (void)r->put(R"({"pk":{"S":"zzz"},"sk":{"N":"1"}})");
    }
    const auto cut = std::max(key_of("a"), key_of("zzz"));
    const auto children = peer.sm.split_at({cut});
    BOOST_REQUIRE(children.size() == 1U);
    item_sm peer_child;
    peer_child.set_change_log(peer.store.get());
    peer_child.open(peer.engine, children[0]);

    const auto snap = peer.dir / "child-snap";
    const auto manifest = peer_child.checkpoint(snap);
    item_sm installed;
    installed.set_change_log(lagging.store.get());
    installed.open(lagging.engine, children[0]);
    const std::uint64_t at = peer.index + 7;
    installed.ingest(snap, manifest, at);
    const auto child_record = lagging.engine.get(kythira::column_family::meta, cut);
    BOOST_REQUIRE(child_record.has_value());

    BOOST_REQUIRE(lagging.sm.split_at({cut}).size() == 1U);
    BOOST_TEST((lagging.sm.change_log() == peer.sm.change_log()));
    item_sm reread;
    reread.set_change_log(lagging.store.get());
    reread.open(lagging.engine, children[0]);
    BOOST_TEST((lagging.engine.get(kythira::column_family::meta, cut) == child_record));
    BOOST_TEST((reread.change_log() == peer_child.change_log()));
}

BOOST_AUTO_TEST_CASE(a_merge_continues_both_streams_in_one) {
    replica r("merge");
    (void)r.put(k_a1);
    const auto cut = std::max(key_of("a"), key_of("zzz"));
    const auto children = r.sm.split_at({cut});
    BOOST_REQUIRE(children.size() == 1U);
    const auto left = r.sm.change_log()->current.key;
    const auto right = ddb::change_stream_key(cut, 1);
    r.sm.adopt(children[0]);
    const auto& st = *r.sm.change_log();
    BOOST_TEST(st.epoch == 2U);
    BOOST_TEST(st.current.key == ddb::change_stream_key(ddb::table_range(k_table).start, 2));
    BOOST_TEST(st.current.parents == (std::vector<std::string>{left, right}));
    // The first stream and both halves are kept as closed streams.
    BOOST_TEST(st.closed.size() == 3U);
    BOOST_TEST(!r.engine.get(kythira::column_family::meta, ddb::change_log_state_key(cut)));
}

// A stream listed while open and empty, then closed by a second split and
// dropped by the next trim, still reads as a shard that ended with no
// records: a reader that took its iterator before the split must not get
// "Shard does not exist" (the chaos scenario's verify did, for 5 minutes,
// while the split policy kept cutting groups after the writers stopped).
BOOST_AUTO_TEST_CASE(an_empty_stream_dropped_after_a_split_reads_as_ended) {
    replica r("empty-ended");
    (void)r.put(k_a1);
    std::vector<std::string> cuts{key_of("a"), key_of("m"), key_of("zzz")};
    std::ranges::sort(cuts);
    BOOST_REQUIRE(r.sm.split_at({cuts[2]}).size() == 1U);
    // Epoch 1 is open and empty: what a reader lists and takes an
    // iterator into (TRIM_HORIZON and LATEST are both sequence 1).
    const auto empty = r.sm.change_log()->current.key;
    BOOST_TEST(r.sm.change_page_of(empty, 1, 100).open);
    BOOST_REQUIRE(r.sm.split_at({cuts[1]}).size() == 1U);
    BOOST_TEST(r.sm.change_log()->epoch == 2U);

    ddb::item_command trim;
    trim.op = ddb::item_command::kind::trim_change_log;
    trim.written_ms = 1;  // nothing is past retention; only the empty stream goes
    (void)r.run(trim);
    const auto& st = *r.sm.change_log();
    BOOST_TEST(std::ranges::none_of(st.closed, [&](const auto& c) { return c.key == empty; }));
    BOOST_TEST(r.sm.change_shards().size() == st.closed.size() + 1U);

    const auto page = r.sm.change_page_of(empty, 1, 100);
    BOOST_TEST(page.known);
    BOOST_TEST(!page.open);
    BOOST_TEST(page.records.empty());
    BOOST_TEST(page.last_seq < page.first_seq);

    // A reader past sequence 1 was in a stream with records, trimmed past
    // retention: that stays unknown, as does a stream this group never had.
    BOOST_TEST(!r.sm.change_page_of(empty, 2, 100).known);
    BOOST_TEST(!r.sm.change_page_of(ddb::change_stream_key(cuts[1], 1), 1, 100).known);
    const auto start = ddb::table_range(k_table).start;
    BOOST_TEST(!r.sm.change_page_of(ddb::change_stream_key(start, 9), 1, 100).known);
    // The first stream, with its record, is still read as before.
    const auto first = r.sm.change_page_of(ddb::change_stream_key(start, 0), 1, 100);
    BOOST_TEST(first.known);
    BOOST_TEST(first.records.size() == 1U);
}

BOOST_AUTO_TEST_CASE(an_install_fetches_the_active_segment_and_appends_the_same_bytes) {
    replica leader("leader");
    (void)leader.put(k_a1);
    (void)leader.put(R"({"pk":{"S":"b"},"sk":{"N":"1"}})");
    const auto snap = leader.dir / "snap";
    const auto manifest = leader.sm.checkpoint(snap);

    replica follower("follower");
    int fetched = 0;
    follower.sm.set_change_log(
        follower.store.get(), [&](const kythira::record_segment_descriptor& d) {
            ++fetched;
            const std::vector<std::string> peers{"leader"};
            const bool ok = follower.store->fetch_segment(
                d, peers,
                [&](const std::string&, const std::string& stream, std::uint64_t first,
                    std::uint64_t length) {
                    return leader.store->read_segment_bytes(stream, first, length);
                });
            BOOST_REQUIRE(ok);
        });
    follower.sm.ingest(snap, manifest, leader.index);
    follower.index = leader.index;
    BOOST_TEST(fetched == 1);
    BOOST_TEST(follower.records().size() == 2U);

    // Both append the next write identically.
    (void)leader.put(R"({"pk":{"S":"c"},"sk":{"N":"1"}})");
    (void)follower.put(R"({"pk":{"S":"c"},"sk":{"N":"1"}})");
    const auto key = leader.sm.change_log()->current.key;
    BOOST_TEST((leader.store->describe(key, 1) == follower.store->describe(key, 1)));
    BOOST_TEST((leader.sm.change_log() == follower.sm.change_log()));

    // Without a fetcher an install that needs the segment refuses.
    replica stranger("stranger");
    BOOST_CHECK_THROW(stranger.sm.ingest(snap, manifest, leader.index),
                      kythira::record_segment_error);
}

BOOST_AUTO_TEST_CASE(a_replaced_volume_gets_the_open_stream_back_from_a_peer) {
    // .kiro/specs/dynamodb-independent-layers/ task 6: a data node's change
    // log on a volume on a segment node. The volume is lost and the node
    // reopens under the same engine on a new, empty one: before it appends
    // again it fetches the open stream's segment from a peer, so the stream
    // has no hole and the replicas' bytes stay identical.
    replica peer("peer");
    replica node("node");
    for (auto* r : {&peer, &node}) {
        (void)r->put(k_a1);
        (void)r->put(R"({"pk":{"S":"b"},"sk":{"N":"1"}})");
    }
    const auto key = node.sm.change_log()->current.key;

    // The new volume: a segment node's service, reached in process.
    const auto seg_dir = node.dir / "segment-node";
    kythira::segment_volume_service volumes(
        kythira::segment_volume_service_options{.data_dir = seg_dir, .store = {}});
    const kythira::segment_volume_transport transport =
        [&volumes](std::vector<std::byte> request) -> std::optional<std::vector<std::byte>> {
        return volumes.handle(request);
    };
    kythira::remote_segment_store::assign(transport, "dynamodb-2", 2);
    kythira::remote_segment_store volume(transport, "dynamodb-2", 2);

    int asked = 0;
    item_sm reopened;
    const auto fetch_tail = [&](const std::string& stream, std::uint64_t first,
                                std::uint64_t last) {
        ++asked;
        const auto d = peer.store->describe(stream, first);
        BOOST_REQUIRE(d.has_value());
        BOOST_REQUIRE(d->_last_seq >= last);
        const std::vector<std::string> peers{"peer"};
        BOOST_REQUIRE(volume.fetch_segment(
            *d, peers,
            [&](const std::string&, const std::string& s, std::uint64_t f, std::uint64_t length) {
                return peer.store->read_segment_bytes(s, f, length);
            }));
    };
    reopened.set_change_log(&volume, {}, fetch_tail);
    reopened.open(node.engine, ddb::table_range(k_table));
    BOOST_TEST(reopened.change_tail_missing());
    BOOST_TEST(asked == 0);

    // The next write fetches first, then appends after what came back.
    ddb::item_command c = replica::command(ddb::item_command::kind::put,
                                           R"({"pk":{"S":"c"},"sk":{"N":"1"}})", "{}", k_now);
    (void)reopened.apply(bytes_of(ddb::encode_item_command(c)), ++node.index);
    (void)peer.run(c);
    BOOST_TEST(asked == 1);
    BOOST_TEST(!reopened.change_tail_missing());
    BOOST_TEST(reopened.read_changes(1).size() == 3U);
    BOOST_TEST((volume.describe(key, 1) == peer.store->describe(key, 1)));
    BOOST_TEST((reopened.change_log() == peer.sm.change_log()));

    // With nobody to fetch from, the write is refused rather than leaving a
    // hole: nothing reaches the engine, and the halted group retries it.
    const auto empty_dir = node.dir / "segment-node-2";
    kythira::segment_volume_service other(
        kythira::segment_volume_service_options{.data_dir = empty_dir, .store = {}});
    const kythira::segment_volume_transport to_other =
        [&other](std::vector<std::byte> request) -> std::optional<std::vector<std::byte>> {
        return other.handle(request);
    };
    kythira::remote_segment_store::assign(to_other, "dynamodb-2", 3);
    kythira::remote_segment_store lonely(to_other, "dynamodb-2", 3);
    item_sm stranded;
    stranded.set_change_log(&lonely);
    stranded.open(node.engine, ddb::table_range(k_table));
    BOOST_TEST(stranded.change_tail_missing());
    const auto before = stranded.applied_index();
    c = replica::command(ddb::item_command::kind::put, R"({"pk":{"S":"d"},"sk":{"N":"1"}})", "{}",
                         k_now);
    BOOST_CHECK_THROW((void)stranded.apply(bytes_of(ddb::encode_item_command(c)), node.index + 1),
                      kythira::record_segment_error);
    BOOST_TEST(stranded.applied_index() == before);
    BOOST_TEST(!lonely.last_seq(key).has_value());
}

BOOST_AUTO_TEST_CASE(a_write_retried_after_its_store_failed_is_logged_once) {
    // The migration scenario's "puts inserted twice in the stream" (main
    // runs 47845041091 and 48987822924, around the SIGKILL of a segment
    // node). A write's records reach the volume, then its barrier fails (or
    // the append's answer is lost): nothing reaches the engine, and the
    // halted group retries the entry. The retry must find the change log
    // as the engine has it, and the volume without the first attempt's
    // records, so the write is logged once, at the sequence every peer
    // gives it, and the replicas' bytes stay identical.
    replica peer("retry-peer");
    replica node("retry-node", false);
    const auto seg_dir = node.dir / "segment-node";
    kythira::segment_volume_service volumes(
        kythira::segment_volume_service_options{.data_dir = seg_dir, .store = {}});
    int fail_barriers = 0;
    int lose_appends = 0;
    const kythira::segment_volume_transport transport =
        [&](std::vector<std::byte> request) -> std::optional<std::vector<std::byte>> {
        kythira::volume_wire::reader rd(request);
        (void)rd.array();
        const auto o = static_cast<kythira::volume_wire::op>(rd.uint());
        if (o == kythira::volume_wire::op::barrier && fail_barriers > 0) {
            --fail_barriers;
            return std::nullopt;
        }
        auto reply = volumes.handle(request);
        if (o == kythira::volume_wire::op::append && lose_appends > 0) {
            --lose_appends;
            return std::nullopt;
        }
        return reply;
    };
    kythira::remote_segment_store::assign(transport, "dynamodb-2", 2);
    kythira::remote_segment_store volume(transport, "dynamodb-2", 2);
    item_sm sm;
    sm.set_change_log(&volume);
    sm.open(node.engine, ddb::table_range(k_table));

    std::uint64_t index = 0;
    const auto put = [&](const char* it, bool fails_once) {
        const auto c = replica::command(ddb::item_command::kind::put, it, "{}", k_now);
        const auto entry = bytes_of(ddb::encode_item_command(c));
        ++index;
        if (fails_once) {
            BOOST_CHECK_THROW((void)sm.apply(entry, index), kythira::record_segment_error);
            BOOST_TEST(sm.applied_index() == index - 1);
        }
        (void)sm.apply(entry, index);
        BOOST_TEST(sm.applied_index() == index);
        (void)peer.run(c);
    };
    put(k_a1, false);
    fail_barriers = 1;
    put(R"({"pk":{"S":"b"},"sk":{"N":"1"}})", true);
    lose_appends = 1;
    put(R"({"pk":{"S":"c"},"sk":{"N":"1"}})", true);
    put(R"({"pk":{"S":"d"},"sk":{"N":"1"}})", false);

    const auto got = sm.read_changes(1);
    BOOST_REQUIRE(got.size() == 4U);
    const char* const keys[] = {k_a1, R"({"pk":{"S":"b"},"sk":{"N":"1"}})",
                                R"({"pk":{"S":"c"},"sk":{"N":"1"}})",
                                R"({"pk":{"S":"d"},"sk":{"N":"1"}})"};
    for (std::size_t i = 0; i < got.size(); ++i) {
        BOOST_TEST(got[i].first == i + 1);
        BOOST_TEST((got[i].second.event == ddb::change_event::insert));
        BOOST_TEST((got[i].second.keys == json_item(keys[i])));
    }
    const auto key = sm.change_log()->current.key;
    BOOST_TEST(sm.change_log()->current.last_seq == 4U);
    BOOST_TEST((sm.change_log() == peer.sm.change_log()));
    BOOST_TEST((volume.describe(key, 1) == peer.store->describe(key, 1)));
}

BOOST_AUTO_TEST_CASE(a_retried_write_whose_failed_append_rolled_a_segment_keeps_it_sealed) {
    // The failed attempt's append sealed the active segment (its record is
    // a second past the segment's first) before its barrier failed. The
    // retry finds that segment sealed and nothing active: the state takes
    // the sealed segment, as the append's result would have given it, so
    // it matches a replica whose append never failed.
    replica scratch("roll", false);
    kythira::record_segment_store_options opts;
    opts._max_segment_age_ms = 1000;
    opts._barriers_enabled = false;
    kythira::segment_volume_service flaky_node(
        kythira::segment_volume_service_options{.data_dir = scratch.dir / "flaky", .store = opts});
    kythira::segment_volume_service clean_node(
        kythira::segment_volume_service_options{.data_dir = scratch.dir / "clean", .store = opts});
    int fail_barriers = 0;
    const kythira::segment_volume_transport flaky =
        [&](std::vector<std::byte> request) -> std::optional<std::vector<std::byte>> {
        kythira::volume_wire::reader rd(request);
        (void)rd.array();
        if (static_cast<kythira::volume_wire::op>(rd.uint()) == kythira::volume_wire::op::barrier &&
            fail_barriers > 0) {
            --fail_barriers;
            return std::nullopt;
        }
        return flaky_node.handle(request);
    };
    const kythira::segment_volume_transport clean =
        [&](std::vector<std::byte> request) -> std::optional<std::vector<std::byte>> {
        return clean_node.handle(request);
    };
    kythira::remote_segment_store::assign(flaky, "dynamodb-1", 1);
    kythira::remote_segment_store::assign(clean, "dynamodb-1", 1);
    kythira::remote_segment_store flaky_volume(flaky, "dynamodb-1", 1);
    kythira::remote_segment_store clean_volume(clean, "dynamodb-1", 1);
    memory_kv_engine flaky_engine;
    memory_kv_engine clean_engine;
    item_sm node;
    item_sm reference;
    node.set_change_log(&flaky_volume);
    reference.set_change_log(&clean_volume);
    node.open(flaky_engine, ddb::table_range(k_table));
    reference.open(clean_engine, ddb::table_range(k_table));

    const auto first = bytes_of(ddb::encode_item_command(
        replica::command(ddb::item_command::kind::put, k_a1, "{}", k_now)));
    const auto second = bytes_of(ddb::encode_item_command(replica::command(
        ddb::item_command::kind::put, R"({"pk":{"S":"b"},"sk":{"N":"1"}})", "{}", k_now + 2000)));
    (void)node.apply(first, 1);
    (void)reference.apply(first, 1);
    fail_barriers = 1;
    BOOST_CHECK_THROW((void)node.apply(second, 2), kythira::record_segment_error);
    (void)node.apply(second, 2);
    (void)reference.apply(second, 2);

    const auto& st = node.change_log();
    BOOST_REQUIRE(st.has_value());
    BOOST_REQUIRE(st->current.sealed.size() == 1U);
    BOOST_TEST(st->current.sealed.front()._last_seq == 1U);
    BOOST_TEST(st->current.last_seq == 2U);
    BOOST_TEST((node.change_log() == reference.change_log()));
    BOOST_TEST(node.read_changes(1).size() == 2U);
    const auto key = st->current.key;
    BOOST_TEST((flaky_volume.describe(key, 2) == clean_volume.describe(key, 2)));
}
