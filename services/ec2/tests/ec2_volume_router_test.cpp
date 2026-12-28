// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// khold-block-service task 21 (Requirement 18.3), the EC2 module's half:
// EC2_VOLUME_BACKENDS (each class's backend, `hold` by default); the
// router sending new volumes to their class's backend and everything else
// to the backend that holds the volume; and the volume group keeping hold's
// and khold's records in spaces of their own, version 1 commands and
// snapshots still read as hold's. Needs no antikythera types.

#define BOOST_TEST_MODULE ec2_volume_router_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_node_options.hpp>
#include <kythira/ec2/ec2_volume_group.hpp>
#include <kythira/ec2/ec2_volume_router.hpp>

#include <map>
#include <optional>
#include <set>
#include <string>
#include <variant>

namespace ec2 = kythira::ec2;
using ec2::volume_backend_kind;
using ec2::volume_refusal;

namespace {

// A backend that holds what it created; `leading` false answers
// `unavailable` to everything, as a master that is not leading does.
struct Fake final : ec2::volume_backend {
    std::set<std::uint64_t> held;
    bool leading = true;
    int creates = 0;
    int modifies = 0;

    auto create(const ec2::volume_spec& s) -> volume_refusal override {
        if (!leading) {
            return volume_refusal::unavailable;
        }
        ++creates;
        held.insert(s._id);
        return volume_refusal::none;
    }
    auto destroy(std::uint64_t id) -> volume_refusal override {
        if (!leading) {
            return volume_refusal::unavailable;
        }
        return held.erase(id) != 0 ? volume_refusal::none : volume_refusal::unknown;
    }
    auto modify(const ec2::volume_spec& s) -> volume_refusal override {
        if (!leading) {
            return volume_refusal::unavailable;
        }
        ++modifies;
        return held.contains(s._id) ? volume_refusal::none : volume_refusal::unknown;
    }
    auto enable_io(std::uint64_t id) -> volume_refusal override {
        if (!leading) {
            return volume_refusal::unavailable;
        }
        return held.contains(id) ? volume_refusal::none : volume_refusal::unknown;
    }
    [[nodiscard]] auto condition(std::uint64_t id) const
        -> std::optional<ec2::volume_condition> override {
        if (!held.contains(id)) {
            return std::nullopt;
        }
        return ec2::volume_condition{._members = 1, ._reported = 1, ._serving = true};
    }
};

auto spec(std::uint64_t id, bool provisioned) -> ec2::volume_spec {
    return {._id = id,
            ._lineage = id + 100,
            ._capacity_blocks = 2097152,
            ._provisioned = provisioned,
            ._iops = 3000,
            ._mib_per_s = 125,
            ._multi_attach = false};
}

auto env_of(std::map<std::string, std::string> vars) -> ec2::ec2_env {
    return [vars = std::move(vars)](std::string_view k) -> std::optional<std::string> {
        const auto it = vars.find(std::string(k));
        return it == vars.end() ? std::nullopt : std::optional{it->second};
    };
}

}  // namespace

BOOST_AUTO_TEST_CASE(each_class_defaults_to_hold) {
    const auto none = ec2::parse_volume_backends("");
    BOOST_REQUIRE(none.has_value());
    BOOST_TEST((*none == ec2::volume_backend_classes{}));
    BOOST_TEST((none->of(false) == volume_backend_kind::hold));
    BOOST_TEST((none->of(true) == volume_backend_kind::hold));

    const auto one = ec2::parse_volume_backends("general=khold");
    BOOST_REQUIRE(one.has_value());
    BOOST_TEST((one->_general == volume_backend_kind::khold));
    BOOST_TEST((one->_provisioned == volume_backend_kind::hold));
    BOOST_TEST(one->uses(volume_backend_kind::khold));

    const auto both = ec2::parse_volume_backends("provisioned=khold,general=hold");
    BOOST_REQUIRE(both.has_value());
    BOOST_TEST((both->_provisioned == volume_backend_kind::khold));

    for (const auto* bad : {"general", "general=", "general=ceph", "gp3=khold", "general=khold,",
                            "general=khold,general=hold", ",general=khold", "General=khold"}) {
        BOOST_TEST_CONTEXT(bad) {
            BOOST_TEST(!ec2::parse_volume_backends(bad).has_value());
        }
    }
}

BOOST_AUTO_TEST_CASE(the_node_reads_EC2_VOLUME_BACKENDS) {
    std::map<std::string, std::string> vars{{"EC2_ALLOW_PLAINTEXT", "on"},
                                            {"EC2_STATIC_KEYS_FILE", "/k"}};
    auto plain = ec2::ec2_node_options_from_env(env_of(vars));
    BOOST_REQUIRE(std::holds_alternative<ec2::ec2_node_options>(plain));
    BOOST_TEST(
        (std::get<ec2::ec2_node_options>(plain)._volume_backends == ec2::volume_backend_classes{}));

    vars["EC2_VOLUME_BACKENDS"] = "general=khold";
    auto set = ec2::ec2_node_options_from_env(env_of(vars));
    BOOST_REQUIRE(std::holds_alternative<ec2::ec2_node_options>(set));
    BOOST_TEST((std::get<ec2::ec2_node_options>(set)._volume_backends._general ==
                volume_backend_kind::khold));

    vars["EC2_VOLUME_BACKENDS"] = "general=zfs";
    auto bad = ec2::ec2_node_options_from_env(env_of(vars));
    BOOST_REQUIRE(std::holds_alternative<std::string>(bad));
    BOOST_TEST(std::get<std::string>(bad).find("EC2_VOLUME_BACKENDS") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(new_volumes_go_to_their_classs_backend) {
    Fake hold;
    Fake khold;
    ec2::volume_backend_router r{
        {._general = volume_backend_kind::khold, ._provisioned = volume_backend_kind::hold},
        hold,
        &khold};
    BOOST_TEST((r.create(spec(1, false)) == volume_refusal::none));
    BOOST_TEST((r.create(spec(2, true)) == volume_refusal::none));
    BOOST_TEST(khold.held.contains(1));
    BOOST_TEST(hold.held.contains(2));
    BOOST_TEST(r.condition(1).has_value());
    BOOST_TEST(r.condition(2).has_value());
    BOOST_TEST(!r.condition(3).has_value());

    // Everything else follows the volume.
    BOOST_TEST((r.modify(spec(1, false)) == volume_refusal::none));
    BOOST_TEST(khold.modifies == 1);
    BOOST_TEST((r.enable_io(2) == volume_refusal::none));
    // A class change stays with the volume's backend (moving it would be
    // a mirror migration), which decides whether it can.
    BOOST_TEST((r.modify(spec(1, true)) == volume_refusal::none));
    BOOST_TEST((r.modify(spec(2, false)) == volume_refusal::none));
    BOOST_TEST(khold.modifies == 2);
    BOOST_TEST(hold.modifies == 1);

    BOOST_TEST((r.destroy(1) == volume_refusal::none));
    BOOST_TEST(!khold.held.contains(1));
    BOOST_TEST((r.destroy(1) == volume_refusal::unknown));  // both asked
}

BOOST_AUTO_TEST_CASE(a_volume_stays_where_it_was_created) {
    Fake hold;
    Fake khold;
    {
        ec2::volume_backend_router before{{}, hold, &khold};
        BOOST_REQUIRE((before.create(spec(1, false)) == volume_refusal::none));
    }
    // The operator moves general to khold: volume 1 stays on hold, a retry
    // of its create answers there, and new volumes go to khold.
    ec2::volume_backend_router after{{._general = volume_backend_kind::khold}, hold, &khold};
    BOOST_TEST((after.create(spec(1, false)) == volume_refusal::none));
    BOOST_TEST(hold.creates == 2);
    BOOST_TEST(khold.creates == 0);
    BOOST_TEST((after.modify(spec(1, false)) == volume_refusal::none));
    BOOST_TEST(hold.modifies == 1);
    BOOST_TEST((after.create(spec(2, false)) == volume_refusal::none));
    BOOST_TEST(khold.held.contains(2));
}

BOOST_AUTO_TEST_CASE(an_unheld_volume_is_unknown_only_when_every_backend_says_so) {
    Fake hold;
    Fake khold;
    ec2::volume_backend_router r{{._general = volume_backend_kind::khold}, hold, &khold};
    hold.leading = false;
    BOOST_TEST((r.destroy(5) == volume_refusal::unavailable));
    BOOST_TEST((r.enable_io(5) == volume_refusal::unavailable));
    hold.leading = true;
    khold.leading = false;
    BOOST_TEST((r.destroy(5) == volume_refusal::unavailable));
    BOOST_TEST((r.modify(spec(5, false)) == volume_refusal::unavailable));
    khold.leading = true;
    BOOST_TEST((r.enable_io(5) == volume_refusal::unknown));

    // No khold backend: its classes refuse creates; hold carries on.
    ec2::volume_backend_router alone{{._general = volume_backend_kind::khold}, hold, nullptr};
    BOOST_TEST((alone.create(spec(6, false)) == volume_refusal::other));
    BOOST_TEST((alone.create(spec(7, true)) == volume_refusal::none));
    BOOST_TEST((alone.destroy(6) == volume_refusal::unknown));
}

BOOST_AUTO_TEST_CASE(each_backend_has_its_own_record_space) {
    ec2::volume_master_state_machine sm;
    const auto run = [&](ec2::volume_backend_space space, const ec2::volume_master_batch& b) {
        return ec2::volume_master_state_machine::decode_result(
            sm.apply(ec2::encode_volume_group_batch(space, b), sm.last_applied_index() + 1));
    };
    ec2::volume_master_batch b;
    b._puts.emplace_back("v/0000000000000001", std::vector<std::byte>{std::byte{1}});
    BOOST_TEST((run(ec2::volume_backend_space::hold, b) == ec2::volume_master_status::ok));
    // khold's space starts at version 0 whatever hold's is at, and its keys
    // are its own.
    BOOST_TEST((run(ec2::volume_backend_space::khold, b) == ec2::volume_master_status::ok));
    BOOST_TEST((run(ec2::volume_backend_space::khold, b) == ec2::volume_master_status::stale));
    b._base = 1;
    b._puts.front().second = {std::byte{2}};
    BOOST_TEST((run(ec2::volume_backend_space::khold, b) == ec2::volume_master_status::ok));
    BOOST_TEST(sm.view()._version == 1U);
    BOOST_TEST(sm.view(ec2::volume_backend_space::khold)._version == 2U);
    BOOST_TEST(
        (sm.view()._records.at("v/0000000000000001") == std::vector<std::byte>{std::byte{1}}));
    BOOST_TEST((sm.view(ec2::volume_backend_space::khold)._records.at("v/0000000000000001") ==
                std::vector<std::byte>{std::byte{2}}));

    // A hold batch still encodes as task 9's version 1, and an unknown
    // space is refused.
    const auto v1 = ec2::encode_volume_group_batch(ec2::volume_backend_space::hold, b);
    BOOST_TEST((v1 == ec2::encode_volume_master_batch(b)));
    BOOST_TEST(static_cast<int>(v1.front()) == 1);
    auto bad = ec2::encode_volume_group_batch(ec2::volume_backend_space::khold, b);
    bad[1] = std::byte{9};
    BOOST_TEST((ec2::volume_master_state_machine::decode_result(sm.apply(bad, 99)) ==
                ec2::volume_master_status::invalid));
    BOOST_CHECK_THROW((void)ec2::decode_volume_master_batch(
                          ec2::encode_volume_group_batch(ec2::volume_backend_space::khold, b)),
                      ec2::ec2_codec_error);

    // Every space survives a snapshot.
    ec2::volume_master_state_machine copy;
    copy.restore_from_snapshot(sm.get_state(), sm.last_applied_index());
    BOOST_TEST((copy.view()._records == sm.view()._records));
    BOOST_TEST((copy.view(ec2::volume_backend_space::khold)._records ==
                sm.view(ec2::volume_backend_space::khold)._records));
    BOOST_TEST(copy.view(ec2::volume_backend_space::khold)._version == 2U);
}

BOOST_AUTO_TEST_CASE(a_version_1_snapshot_restores_as_hold) {
    // Task 9's layout: version, version count, taken, records.
    ec2::codec::writer w;
    w.u8(1).u64(4).i64(77).u32(1).str("x").bytes(std::vector<std::byte>{std::byte{5}});
    ec2::volume_master_state_machine sm;
    sm.restore_from_snapshot(w.take(), 10);
    BOOST_TEST(sm.view()._version == 4U);
    BOOST_TEST(sm.view()._taken == 77);
    BOOST_TEST(sm.view()._records.contains("x"));
    BOOST_TEST(sm.view(ec2::volume_backend_space::khold)._records.empty());
    BOOST_TEST(sm.last_applied_index() == 10U);
}
