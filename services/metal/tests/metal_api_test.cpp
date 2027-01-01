// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 3: the admin API (.kiro/specs/metal-host-lifecycle/ Requirements
// 2.1-2.5). Requests are signed with metal_signer.hpp exactly as the CLI
// signs them and handed to metal_api over a local registry: every call of
// Requirement 2.2, SigV4 and `metal:` authorization with static-key roles,
// client tokens scoped to the caller, BMC credentials sealed before they
// are committed and never answered, and the KMS sealer's Encrypt call.

#define BOOST_TEST_MODULE metal_api_test

#include <boost/test/unit_test.hpp>

#include <kythira/metal/metal_api.hpp>
#include <kythira/metal/workflow.hpp>
#include <kythira/metal/metal_signer.hpp>

#include <raft/static_key_authorizer.hpp>

#include <boost/json.hpp>

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace m = kythira::metal;
namespace json = boost::json;
namespace auth = kythira::aws_auth;

namespace {

constexpr std::string_view account = "111111111111";
constexpr std::string_view password = "hunter2-bmc-password";

/// Seals by tagging: the "ciphertext" names the plaintext's length only,
/// so a test can tell sealed bytes from the password.
class tagging_sealer final : public m::credential_sealer {
public:
    auto seal(const auth::principal_context& who, std::string_view plaintext)
        -> m::tpm2::decoded<m::bytes> override {
        ++calls;
        last_principal = who.arn;
        last_plaintext = std::string(plaintext);
        const std::string ct = "sealed-" + std::to_string(plaintext.size());
        return m::bytes(ct.begin(), ct.end());
    }
    int calls = 0;
    std::string last_principal;
    std::string last_plaintext;
};

/// A registry that never commits.
class down_registry final : public m::registry_access {
public:
    auto propose(const m::registry_command&) -> std::optional<m::registry_result> override {
        return std::nullopt;
    }
    auto read(const std::function<void(const m::registry_state_machine<>&)>&) -> bool override {
        return false;
    }
};

struct fixture {
    auth::static_key_authorizer authorizer{{
        {.access_key_id = "AKIAADMIN",
         .secret = "admin-secret",
         .account = std::string(account),
         .name = "admin",
         .role = auth::static_role::admin},
        {.access_key_id = "AKIAOPS",
         .secret = "ops-secret",
         .account = std::string(account),
         .name = "ops",
         .role = auth::static_role::read_write},
        {.access_key_id = "AKIAREAD",
         .secret = "read-secret",
         .account = std::string(account),
         .name = "reader",
         .role = auth::static_role::read_only},
    }};
    m::local_registry registry;
    tagging_sealer sealer;
    m::metal_api<auth::static_key_authorizer> api{authorizer, registry, &sealer};

    fixture() { authorizer.register_service(m::metal_static_roles()); }

    struct reply {
        int status;
        json::object body;
        std::string raw;
    };

    auto send(std::string_view op, const json::object& body, std::string_view key = "AKIAADMIN",
              std::string_view secret = "admin-secret") -> reply {
        auto s = m::sign_api_request(
            op, json::serialize(body),
            {.access_key_id = std::string(key), .secret_access_key = std::string(secret)},
            "us-east-1", "metal.test:8443", std::chrono::system_clock::now());
        const auto r = api.handle(
            {.method = "POST", .path = "/", .query = "", .headers = s.headers, .body = s.body});
        return {r.status, json::parse(r.body).as_object(), r.body};
    }

    auto put_boot_node() -> void {
        BOOST_TEST_REQUIRE(send("PutBootNode", {{"BootNodeId", "bn-1"},
                                                {"CertificateFingerprint", std::string(64, 'a')},
                                                {"Address", "10.0.0.2"}})
                               .status == 200);
    }

    auto put_image(std::string name = "khold-1") -> std::uint64_t {
        const auto r = send("PutImage", {{"Name", name},
                                         {"Role", "khold"},
                                         {"S3Bucket", "images"},
                                         {"S3Key", "khold/" + name + ".efi"},
                                         {"Digest", std::string(64, 'b')},
                                         {"Pcr11", std::string(64, 'c')}});
        BOOST_TEST_REQUIRE(r.status == 200, r.raw);
        return r.body.at("ImageId").to_number<std::uint64_t>();
    }

    auto register_host(std::uint64_t machine, std::string_view key = "AKIAADMIN",
                       std::string_view secret = "admin-secret", std::string token = {}) -> reply {
        json::object body{
            {"Class", "storage"},
            {"Role", "khold"},
            {"Identity",
             {{"EkHash", std::string(63, '0') + std::to_string(machine % 10)},
              {"Macs", json::array{"02:00:00:00:00:0" + std::to_string(machine % 10)}},
              {"Serial", "SN-" + std::to_string(machine)}}},
            {"Power",
             {{"Driver", "ipmi"},
              {"Address", "10.1.0." + std::to_string(machine)},
              {"Credentials", {{"Username", "root"}, {"Password", password}}}}}};
        if (!token.empty()) {
            body["ClientToken"] = token;
        }
        return send("RegisterHost", body, key, secret);
    }

    /// What the workflow engine (task 4) will do: transitions straight
    /// into the registry.
    auto workflow(std::uint64_t id, std::initializer_list<m::host_state> path) -> void {
        for (auto to : path) {
            m::host_state from{};
            BOOST_TEST_REQUIRE(registry.read(
                [&](const m::registry_state_machine<>& sm) { from = sm.host(id)->state; }));
            m::transition_command t{.host_id = id, .from = from, .to = to};
            if (to == m::host_state::checking) {
                t.certificate_serial = "01";
            }
            const auto r = registry.propose({.now_ms = 1, .actor = "workflow", .op = t});
            BOOST_TEST_REQUIRE(r->ok(), r->detail);
        }
    }

    auto host(std::uint64_t id) -> json::object {
        const auto r = send("DescribeHosts", {{"HostIds", json::array{id}}});
        BOOST_TEST_REQUIRE(r.status == 200);
        BOOST_TEST_REQUIRE(r.body.at("Hosts").as_array().size() == 1U);
        return r.body.at("Hosts").as_array().front().as_object();
    }
};

auto type_of(const fixture::reply& r) -> std::string {
    return r.body.contains("__type") ? std::string(r.body.at("__type").as_string()) : "";
}

}  // namespace

BOOST_AUTO_TEST_CASE(every_operation_through_one_host_lifecycle) {
    fixture f;
    f.put_boot_node();
    const auto image = f.put_image();
    auto r = f.register_host(1);
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    const auto id = r.body.at("HostId").to_number<std::uint64_t>();
    BOOST_TEST(r.body.at("Arn").as_string() == "arn:aws:metal:us-east-1:111111111111:host/1");
    BOOST_TEST(r.body.at("State").as_string() == "registered");

    // The credentials were sealed as the caller, and only ciphertext is
    // in the registry.
    BOOST_TEST(f.sealer.calls == 1);
    BOOST_TEST(f.sealer.last_principal == "arn:aws:iam::111111111111:user/admin");
    BOOST_TEST(f.sealer.last_plaintext.find(password) != std::string::npos);
    BOOST_TEST(f.registry.read([&](const m::registry_state_machine<>& sm) {
        const auto& ct = sm.host(id)->power.credentials;
        BOOST_TEST(std::string(ct.begin(), ct.end()).starts_with("sealed-"));
    }));

    r = f.send("UpdateHost", {{"HostId", id}, {"ImageId", image}, {"BootNode", "bn-1"}});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    r = f.send("ProvisionHost", {{"HostId", id}});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    auto h = f.host(id);
    BOOST_TEST(h.at("Goal").as_string() == "in_service");
    BOOST_TEST(h.at("Power").as_object().at("HasCredentials").as_bool());
    BOOST_TEST(h.at("ImageId").to_number<std::uint64_t>() == image);

    f.workflow(id, {m::host_state::discovered, m::host_state::booting, m::host_state::enrolling,
                    m::host_state::checking, m::host_state::ready, m::host_state::in_service});
    BOOST_TEST(f.host(id).at("Goal").as_string() == "none");

    BOOST_TEST(f.send("CordonHost", {{"HostId", id}, {"Reason", "maintenance"}}).status == 200);
    BOOST_TEST(f.host(id).at("State").as_string() == "cordoned");
    // Cordoning again is a state error, not a silent success.
    r = f.send("CordonHost", {{"HostId", id}});
    BOOST_TEST(r.status == 409);
    BOOST_TEST(type_of(r) == "IncorrectStateException");
    BOOST_TEST(f.send("UncordonHost", {{"HostId", id}}).status == 200);
    BOOST_TEST(f.send("DrainHost", {{"HostId", id}}).status == 200);
    BOOST_TEST(f.host(id).at("Goal").as_string() == "drained");
    // Task 11: Force and the EC2 deadline ride on the drain.
    BOOST_TEST(f.send("DrainHost", {{"HostId", id}, {"DeadlineMinutes", 0}}).status == 400);
    BOOST_TEST(f.send("DrainHost", {{"HostId", id}, {"DeadlineMinutes", 43201}}).status == 400);
    r = f.send("DrainHost", {{"HostId", id}, {"Force", true}, {"DeadlineMinutes", 90}});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    BOOST_TEST(f.host(id).at("DrainForce").as_bool());
    BOOST_TEST(f.host(id).at("DrainDeadlineMinutes").to_number<std::int64_t>() == 90);
    BOOST_TEST(f.send("ProvisionHost", {{"HostId", id}, {"Force", true}}).status == 400);
    BOOST_TEST(f.send("DeprovisionHost", {{"HostId", id}}).status == 200);
    BOOST_TEST(f.send("ReprovisionHost", {{"HostId", id}, {"ImageId", image}}).status == 200);
    BOOST_TEST(f.host(id).at("Goal").as_string() == "reprovision");

    r = f.send("DeclareHostLost", {{"HostId", id}});
    BOOST_TEST(r.status == 400);
    r = f.send("DeclareHostLost", {{"HostId", id}, {"Reason", "rack fire"}});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    BOOST_TEST(r.body.at("State").as_string() == "lost");
    r = f.send("RetireHost", {{"HostId", id}});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);

    // A tombstone is hidden unless asked for.
    BOOST_TEST(f.send("DescribeHosts", {}).body.at("Hosts").as_array().empty());
    BOOST_TEST(
        f.send("DescribeHosts", {{"IncludeRetired", true}}).body.at("Hosts").as_array().size() ==
        1U);
    BOOST_TEST(f.send("DescribeHosts", {{"States", json::array{"retired"}}})
                   .body.at("Hosts")
                   .as_array()
                   .size() == 1U);

    r = f.send("DescribeHostEvents", {{"HostId", id}});
    BOOST_TEST_REQUIRE(r.status == 200);
    const auto& events = r.body.at("Events").as_array();
    BOOST_TEST(events.front().as_object().at("Kind").as_string() == "registered");
    BOOST_TEST(events.back().as_object().at("To").as_string() == "retired");
    BOOST_TEST(events.back().as_object().at("Actor").as_string() ==
               "arn:aws:iam::111111111111:user/admin");

    // Requirement 2.5: no answer and no event names the password or the
    // ciphertext.
    const auto all = f.send("DescribeHosts", {{"IncludeRetired", true}}).raw +
                     f.send("DescribeHostEvents", {{"HostId", id}}).raw;
    BOOST_TEST(all.find(password) == std::string::npos);
    BOOST_TEST(all.find("sealed-") == std::string::npos);
    BOOST_TEST(all.find("root") == std::string::npos);

    // The catalog.
    BOOST_TEST(f.send("DescribeImages", {}).body.at("Images").as_array().size() == 1U);
    auto nodes = f.send("DescribeBootNodes", {});
    BOOST_TEST(nodes.body.at("BootNodes")
                   .as_array()
                   .front()
                   .as_object()
                   .at("AssignedHosts")
                   .to_number<std::uint64_t>() == 0U);
    BOOST_TEST(f.send("DeleteImage", {{"ImageId", image}}).status == 200);
    BOOST_TEST(f.send("RemoveBootNode", {{"BootNodeId", "bn-1"}}).status == 200);
}

BOOST_AUTO_TEST_CASE(enrollment_windows_and_unclaimed_reports) {
    fixture f;
    const auto id = f.register_host(1).body.at("HostId").to_number<std::uint64_t>();
    BOOST_TEST(f.send("OpenEnrollmentWindow", {{"HostId", id}, {"Minutes", 0}}).status == 400);
    BOOST_TEST(f.send("OpenEnrollmentWindow", {{"HostId", id}, {"Minutes", 61}}).status == 400);
    auto r = f.send("OpenEnrollmentWindow", {{"HostId", id}, {"Minutes", 30}});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    BOOST_TEST(f.host(id).contains("EnrollmentWindowExpiresAt"));
    // Confirmation of the console fingerprint is on unless turned off
    // (Requirement 6.2, task 21b), and the operator confirms it.
    BOOST_TEST(f.host(id).at("EnrollmentWindowConfirmFingerprint").as_bool());
    BOOST_TEST(!f.host(id).contains("EnrollmentWindowFingerprint"));
    const auto fp = std::string(64, 'b');
    BOOST_TEST(f.send("ConfirmEnrollmentWindow", {{"HostId", id}, {"Fingerprint", "b1"}}).status ==
               400);
    BOOST_TEST(f.send("ConfirmEnrollmentWindow", {{"HostId", id}, {"Fingerprint", fp}}, "AKIAREAD",
                      "read-secret")
                   .status == 403);
    r = f.send("ConfirmEnrollmentWindow", {{"HostId", id}, {"Fingerprint", std::string(64, 'B')}});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    BOOST_TEST(f.host(id).at("EnrollmentWindowFingerprint").as_string() == fp);
    r = f.send("OpenEnrollmentWindow",
               {{"HostId", id}, {"Minutes", 30}, {"ConfirmFingerprint", false}});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    BOOST_TEST(!f.host(id).at("EnrollmentWindowConfirmFingerprint").as_bool());
    BOOST_TEST(!f.host(id).contains("EnrollmentWindowFingerprint"));
    BOOST_TEST(f.send("ConfirmEnrollmentWindow", {{"HostId", id}, {"Fingerprint", fp}}).status ==
               409);

    // An antikythera host enrolls only with its TPM.
    json::object vm{{"Class", "diskless"},
                    {"Role", "vm_host"},
                    {"Identity", {{"Macs", json::array{"02:00:00:00:01:01"}}}},
                    {"Power", {{"Driver", "helm"}}}};
    r = f.send("RegisterHost", vm);
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    const auto vm_id = r.body.at("HostId").to_number<std::uint64_t>();
    BOOST_TEST(f.host(vm_id).at("Kind").as_string() == "antikythera");
    BOOST_TEST(f.send("OpenEnrollmentWindow", {{"HostId", vm_id}, {"Minutes", 5}}).status == 400);

    const auto pr =
        f.registry.propose({.now_ms = 1,
                            .actor = "bn-1",
                            .op = m::report_unclaimed_command{.mac = "02:00:00:00:09:09"}});
    BOOST_TEST_REQUIRE(pr->ok());
    r = f.send("DescribeUnclaimedHosts", {});
    BOOST_TEST(r.body.at("Reports").as_array().size() == 1U);
    BOOST_TEST(f.send("DiscardUnclaimedHost", {{"Mac", "02-00-00-00-09-09"}}).status == 200);
    BOOST_TEST(f.send("DiscardUnclaimedHost", {{"Mac", "02:00:00:00:09:09"}}).status == 404);
}

// Task 2b, Requirement 1.7: racks in the catalog (admin only), a host's
// rack set by the operator, and the failure domains a host shows.
BOOST_AUTO_TEST_CASE(racks_and_the_failure_domains_a_host_shows) {
    fixture f;
    auto r =
        f.send("RegisterRack", {{"RackId", "r1"}, {"Spine", "spine-a"}, {"PowerDomain", "pdu-1"}});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    BOOST_TEST(r.body.at("Version").to_number<std::uint64_t>() == 1U);
    BOOST_TEST(!r.body.at("Existing").as_bool());
    r = f.send("RegisterRack", {{"RackId", "r1"}, {"Spine", "spine-a"}, {"PowerDomain", "pdu-1"}});
    BOOST_TEST(r.body.at("Existing").as_bool());
    r = f.send("RegisterRack", {{"RackId", "r1"}, {"Spine", "spine-b"}});
    BOOST_TEST(r.status == 409);
    BOOST_TEST(type_of(r) == "ResourceExistsException");
    BOOST_TEST(f.send("RegisterRack", {{"RackId", "Rack One"}}).status == 400);
    // Racks are catalog: an operator key may name one, not make one.
    BOOST_TEST(f.send("RegisterRack", {{"RackId", "r2"}}, "AKIAOPS", "ops-secret").status == 403);

    const auto id = f.register_host(1).body.at("HostId").to_number<std::uint64_t>();
    auto h = f.host(id);
    BOOST_TEST(!h.contains("Rack"));
    BOOST_TEST(!h.contains("FailureDomain"));
    r = f.send("UpdateHost", {{"HostId", id}, {"Rack", "r9"}}, "AKIAOPS", "ops-secret");
    BOOST_TEST(r.status == 400);
    r = f.send("UpdateHost", {{"HostId", id}, {"Rack", "r1"}}, "AKIAOPS", "ops-secret");
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    h = f.host(id);
    BOOST_TEST(h.at("Rack").as_string() == "r1");
    const auto& fd = h.at("FailureDomain").as_object();
    BOOST_TEST(fd.at("Rack").as_string() == "r1");
    BOOST_TEST(fd.at("Spine").as_string() == "spine-a");
    BOOST_TEST(fd.at("PowerDomain").as_string() == "pdu-1");

    // A re-spined rack moves every host in it.
    r = f.send("UpdateRack", {{"RackId", "r1"}, {"ExpectedVersion", 1}, {"Spine", "spine-c"}});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    BOOST_TEST(r.body.at("Version").to_number<std::uint64_t>() == 2U);
    BOOST_TEST(f.host(id).at("FailureDomain").as_object().at("Spine").as_string() == "spine-c");
    r = f.send("UpdateRack", {{"RackId", "r1"}, {"ExpectedVersion", 1}, {"Spine", "spine-d"}});
    BOOST_TEST(r.status == 409);
    r = f.send("UpdateRack", {{"RackId", "r1"}, {"PowerDomain", ""}});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    BOOST_TEST(!f.host(id).at("FailureDomain").as_object().contains("PowerDomain"));
    BOOST_TEST(f.send("UpdateRack", {{"RackId", "r7"}}).status == 404);

    r = f.send("DescribeRacks", {}, "AKIAREAD", "read-secret");
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    const auto& racks = r.body.at("Racks").as_array();
    BOOST_TEST_REQUIRE(racks.size() == 1U);
    BOOST_TEST(racks.front().as_object().at("Hosts").to_number<std::uint64_t>() == 1U);
    BOOST_TEST(f.send("DescribeRacks", {{"RackIds", json::array{"r2"}}})
                   .body.at("Racks")
                   .as_array()
                   .empty());

    // A host registered straight into a rack.
    json::object body{{"Class", "storage"},
                      {"Role", "s3_storage"},
                      {"Rack", "r1"},
                      {"Identity", {{"Macs", json::array{"02:00:00:00:02:02"}}}},
                      {"Power", {{"Driver", "manual"}}}};
    r = f.send("RegisterHost", body);
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    BOOST_TEST(f.host(r.body.at("HostId").to_number<std::uint64_t>()).at("Rack").as_string() ==
               "r1");
}

#if KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS
// Task 18, Requirements 2.2 and 17.1-17.7: layouts through RegisterHost,
// UpdateHostLayout and ProvisionHost, and shown by DescribeHosts.
BOOST_AUTO_TEST_CASE(service_layouts_through_the_api) {
    fixture f;
    const json::object khold_vm{{"Service", "khold"},
                                {"Drives", json::array{"NVME-A", "NVME-B"}},
                                {"Cpus", "8-10"},
                                {"MemoryMiB", 8192},
                                {"NetworkFunction", "vf 0000:41:00.0/3"}};
    const json::object s3_vm{{"Service", "s3_storage"},
                             {"Drives", json::array{"NVME-C"}},
                             {"Cpus", "11-12"},
                             {"MemoryMiB", 6144},
                             {"NetworkFunction", "vf 0000:41:00.0/4"}};
    json::object body{
        {"Class", "storage"},
        {"Role", "vm_host"},
        {"Identity",
         {{"EkHash", std::string(64, 'e')}, {"Macs", json::array{"02:00:00:00:03:03"}}}},
        {"Power", {{"Driver", "helm"}}},
        {"Layout", {{"ServiceVms", json::array{khold_vm}}}}};
    auto r = f.send("RegisterHost", body);
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    const auto id = r.body.at("HostId").to_number<std::uint64_t>();
    auto layout = f.host(id).at("Layout").as_object();
    BOOST_TEST(layout.at("ServiceVms").as_array().size() == 1U);
    BOOST_TEST(!layout.at("Mixed").as_bool());
    BOOST_TEST(layout.at("ServiceVms").as_array().front().as_object().at("Cpus").as_string() ==
               "8-10");

    // The registry's rules come back as 400s.
    r = f.send("UpdateHostLayout",
               {{"HostId", id}, {"Layout", {{"ServiceVms", json::array{khold_vm, khold_vm}}}}});
    BOOST_TEST(r.status == 400);
    r = f.send("UpdateHostLayout",
               {{"HostId", id}, {"Layout", {{"ServiceVms", json::array{{{"Service", "redis"}}}}}}});
    BOOST_TEST(r.status == 400);

    // An operator may change the layout; a reader may not.
    r = f.send("UpdateHostLayout",
               {{"HostId", id}, {"Layout", {{"ServiceVms", json::array{khold_vm, s3_vm}}}}},
               "AKIAREAD", "read-secret");
    BOOST_TEST(r.status == 403);
    r = f.send("UpdateHostLayout",
               {{"HostId", id}, {"Layout", {{"ServiceVms", json::array{khold_vm, s3_vm}}}}},
               "AKIAOPS", "ops-secret");
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    BOOST_TEST(f.host(id).at("Layout").as_object().at("ServiceVms").as_array().size() == 2U);

    // ProvisionHost may carry the layout it should come up with.
    r = f.send("ProvisionHost",
               {{"HostId", id},
                {"ClientToken", "p1"},
                {"Layout", {{"ServiceVms", json::array{s3_vm}}, {"Mixed", true}}}});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    auto h = f.host(id);
    BOOST_TEST(h.at("Goal").as_string() == "in_service");
    BOOST_TEST(h.at("Layout").as_object().at("Mixed").as_bool());
    const auto version = h.at("Version").to_number<std::uint64_t>();
    // A retry with the token repeats neither entry.
    r = f.send("ProvisionHost",
               {{"HostId", id},
                {"ClientToken", "p1"},
                {"Layout", {{"ServiceVms", json::array{s3_vm}}, {"Mixed", true}}}});
    BOOST_TEST(r.status == 200);
    BOOST_TEST(f.host(id).at("Version").to_number<std::uint64_t>() == version);

    // While it boots the layout does not change; in service the change is
    // staged for the next boot with the relayout goal (task 19).
    f.workflow(id, {m::host_state::discovered, m::host_state::booting});
    r = f.send("UpdateHostLayout", {{"HostId", id}, {"Layout", {{"ServiceVms", json::array{}}}}});
    BOOST_TEST(r.status == 409);
    f.workflow(id, {m::host_state::enrolling, m::host_state::checking, m::host_state::ready,
                    m::host_state::in_service});
    r = f.send("UpdateHostLayout", {{"HostId", id}, {"Layout", {{"ServiceVms", json::array{}}}}});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    h = f.host(id);
    BOOST_TEST(h.at("Goal").as_string() == "relayout");
    BOOST_TEST(h.at("PendingLayout").as_object().at("ServiceVms").as_array().empty());
    BOOST_TEST(h.at("Layout").as_object().at("ServiceVms").as_array().size() == 1U);
}
#endif  // KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS

// Task 10c, Requirement 5.5: a manual host's power step is an operator
// task, shown by DescribeHosts and finished by ConfirmPowerTask.
BOOST_AUTO_TEST_CASE(a_manual_hosts_power_task_is_confirmed_by_the_operator) {
    fixture f;
    auto r = f.send("RegisterHost", {{"Class", "storage"},
                                     {"Role", "khold"},
                                     {"Identity",
                                      {{"EkHash", std::string(63, '0') + "5"},
                                       {"Macs", json::array{"02:00:00:00:00:05"}},
                                       {"Serial", "SN-5"}}},
                                     {"Power", {{"Driver", "manual"}}}});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    const auto id = r.body.at("HostId").to_number<std::uint64_t>();
    const auto ipmi = f.register_host(1).body.at("HostId").to_number<std::uint64_t>();

    // No task before the boot node posts one.
    r = f.send("ConfirmPowerTask", {{"HostId", id}});
    BOOST_TEST(r.status == 409, r.raw);
    BOOST_TEST(!f.host(id).contains("PowerTask"));

    // The engine begins a netboot step and the boot node posts the task,
    // as boot_agent does for a manual host.
    std::uint64_t entered = 0;
    BOOST_TEST_REQUIRE(f.registry.read(
        [&](const m::registry_state_machine<>& sm) { entered = sm.host(id)->state_entered; }));
    auto b = f.registry.propose({.now_ms = 2,
                                 .actor = "workflow",
                                 .op = m::begin_step_command{.host_id = id,
                                                             .state = m::host_state::registered,
                                                             .state_entered = entered,
                                                             .kind = m::step_kind::netboot,
                                                             .deadline_ms = 0}});
    BOOST_TEST_REQUIRE(b->ok(), b->detail);
    m::host_record rec;
    BOOST_TEST_REQUIRE(
        f.registry.read([&](const m::registry_state_machine<>& sm) { rec = *sm.host(id); }));
    b = f.registry.propose({.now_ms = 3,
                            .actor = "bn-1",
                            .op = m::step_power_command{.host_id = id,
                                                        .seq = rec.step.seq,
                                                        .phase = m::power_phase::started,
                                                        .detail = m::manual_power_task(rec)}});
    BOOST_TEST_REQUIRE(b->ok(), b->detail);
    const auto h = f.host(id);
    const auto& task = h.at("PowerTask").as_object();
    BOOST_TEST(task.at("Seq").to_number<std::uint64_t>() == rec.step.seq);
    BOOST_TEST(task.at("Task").as_string().starts_with("power on host " + std::to_string(id)));

    // A read-only key cannot confirm; a stale step is refused; then the
    // operator confirms once.
    BOOST_TEST(f.send("ConfirmPowerTask", {{"HostId", id}}, "AKIAREAD", "read-secret").status ==
               403);
    r = f.send("ConfirmPowerTask", {{"HostId", id}, {"Seq", rec.step.seq + 1}});
    BOOST_TEST(r.status == 409, r.raw);
    r = f.send("ConfirmPowerTask", {{"HostId", id}, {"Seq", rec.step.seq}});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    BOOST_TEST(!f.host(id).contains("PowerTask"));
    BOOST_TEST_REQUIRE(
        f.registry.read([&](const m::registry_state_machine<>& sm) { rec = *sm.host(id); }));
    BOOST_TEST((rec.step.status == m::step_status::done));
    BOOST_TEST(rec.events.back().actor == "arn:aws:iam::111111111111:user/admin");
    BOOST_TEST(f.send("ConfirmPowerTask", {{"HostId", id}}).status == 409);

    // A host with a BMC is powered by its driver, never by an operator.
    r = f.send("ConfirmPowerTask", {{"HostId", ipmi}});
    BOOST_TEST(r.status == 409, r.raw);
    BOOST_TEST(r.body.at("message").as_string().find("ipmi driver") != std::string::npos);
}

// Task 9b-2, Requirement 7.2: the operator lowers a khold host's storage
// link minimum to the floor with UpdateHost, and DescribeHosts shows it
// and the host's last self-check report.
BOOST_AUTO_TEST_CASE(the_storage_link_override_and_the_last_report) {
    fixture f;
    const auto id = f.register_host(1).body.at("HostId").to_number<std::uint64_t>();
    BOOST_TEST(!f.host(id).contains("StorageLinkMbps"));
    BOOST_TEST(!f.host(id).contains("Checks"));
    auto r = f.send("UpdateHost", {{"HostId", id}, {"StorageLinkMbps", 100}});
    BOOST_TEST(r.status == 400, r.raw);
    r = f.send("UpdateHost", {{"HostId", id}, {"StorageLinkMbps", 2'000'000}});
    BOOST_TEST(r.status == 400, r.raw);
    r = f.send("UpdateHost", {{"HostId", id}, {"StorageLinkMbps", 1000}});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    BOOST_TEST(f.host(id).at("StorageLinkMbps").to_number<std::uint32_t>() == 1000U);

    // A 1 GbE storage link now passes this host's checks.
    f.workflow(id, {m::host_state::discovered, m::host_state::booting, m::host_state::enrolling,
                    m::host_state::checking});
    std::uint64_t entered = 0;
    BOOST_TEST_REQUIRE(f.registry.read(
        [&](const m::registry_state_machine<>& sm) { entered = sm.host(id)->state_entered; }));
    auto b = f.registry.propose({.now_ms = 2,
                                 .actor = "workflow",
                                 .op = m::begin_step_command{.host_id = id,
                                                             .state = m::host_state::checking,
                                                             .state_entered = entered,
                                                             .kind = m::step_kind::checks,
                                                             .deadline_ms = 1'000'000}});
    BOOST_TEST_REQUIRE(b->ok(), b->detail);
    std::uint64_t seq = 0;
    BOOST_TEST_REQUIRE(f.registry.read(
        [&](const m::registry_state_machine<>& sm) { seq = sm.host(id)->step.seq; }));
    const m::self_check_report report{
        .memory_bytes = std::uint64_t{64} << 30U,
        .cpus = 16,
        .drives = {{.serial = "D1", .healthy = true, .iommu_group = 4, .alone = true}},
        .links = {{.name = "eth0", .mbps = 1000, .storage = true}},
        .iommu = false,
        .secure_boot = false,
        .topology = std::nullopt};
    b = f.registry.propose(
        {.now_ms = 3,
         .actor = "host",
         .op = m::report_checks_command{.host_id = id, .seq = seq, .report = report}});
    BOOST_TEST_REQUIRE(b->ok(), b->detail);
    bool done = false;
    BOOST_TEST_REQUIRE(f.registry.read([&](const m::registry_state_machine<>& sm) {
        done = sm.host(id)->step.status == m::step_status::done;
    }));
    BOOST_TEST(done);
    const auto h = f.host(id);
    const auto& checks = h.at("Checks").as_object();
    BOOST_TEST(checks.at("Cpus").to_number<std::uint32_t>() == 16U);
    BOOST_TEST(!checks.at("SecureBoot").as_bool());
    BOOST_TEST(checks.at("Links").as_array().at(0).as_object().at("Mbps").to_number<int>() == 1000);
    BOOST_TEST(checks.at("Drives").as_array().at(0).as_object().at("Serial").as_string() == "D1");

    // 0 returns the host to its role's minimum.
    r = f.send("UpdateHost", {{"HostId", id}, {"StorageLinkMbps", 0}});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    BOOST_TEST(!f.host(id).contains("StorageLinkMbps"));
}

// Task 13, Requirement 12.1: ReprovisionHost with a Role stages the
// role change with its image, which DescribeHosts shows as PendingRole
// until the host boots it. Class is never changed; Kind and Layout come
// only with a Role; a host with an image needs one for its new role.
// Before a region's link is cut (task 14a-2, Requirement 14.3): ready
// only once every host it keeps holds a certificate from the region's own
// CA; retired and lost hosts do not count.
BOOST_AUTO_TEST_CASE(verify_region_cutover_lists_the_hosts_not_on_the_regions_ca) {
    fixture f;
    const std::string region(64, 'e');
    const auto old_ca = m::bytes(32, 0xd0);
    const auto region_ca = m::bytes(32, 0xee);
    const auto a = f.register_host(1).body.at("HostId").to_number<std::uint64_t>();
    const auto b = f.register_host(2).body.at("HostId").to_number<std::uint64_t>();
    const auto c = f.register_host(3).body.at("HostId").to_number<std::uint64_t>();
    f.workflow(a, {m::host_state::discovered, m::host_state::booting, m::host_state::enrolling,
                   m::host_state::checking});
    f.workflow(b, {m::host_state::discovered, m::host_state::booting, m::host_state::enrolling,
                   m::host_state::checking});
    auto set = [&](std::uint64_t id, const m::bytes& issuer, const std::string& serial) {
        const auto r = f.registry.propose(
            {.now_ms = 3,
             .actor = "host",
             .op = m::set_certificate_command{
                 .host_id = id, .certificate_serial = serial, .certificate_issuer = issuer}});
        BOOST_TEST_REQUIRE(r->ok(), r->detail);
    };
    set(a, region_ca, "0a");
    set(b, old_ca, "0b");

    auto r = f.send("VerifyRegionCutover", {{"IssuerKeySha256", region}});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    BOOST_TEST(!r.body.at("Ready").as_bool());
    BOOST_TEST(r.body.at("HostsCounted").to_number<std::size_t>() == 3U);
    std::map<std::uint64_t, std::string> why;
    for (const auto& v : r.body.at("HostsNotReady").as_array()) {
        why[v.at("HostId").to_number<std::uint64_t>()] = std::string(v.at("Reason").as_string());
    }
    BOOST_TEST(why.size() == 2U);
    BOOST_TEST(why[b] == "certificate from another CA");
    BOOST_TEST(why[c] == "not enrolled");
    BOOST_TEST(f.host(a).at("CertificateIssuer").as_string() == region);

    // b renews against the region's CA, and c is declared lost.
    set(b, region_ca, "0c");
    f.workflow(c, {m::host_state::discovered, m::host_state::booting, m::host_state::enrolling,
                   m::host_state::checking});
    const auto lost = f.send("DeclareHostLost", {{"HostId", c}, {"Reason", "stolen"}});
    BOOST_TEST_REQUIRE(lost.status == 200, lost.raw);
    r = f.send("VerifyRegionCutover", {{"IssuerKeySha256", region}});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    BOOST_TEST(r.body.at("Ready").as_bool(), r.raw);
    BOOST_TEST(r.body.at("HostsCounted").to_number<std::size_t>() == 2U);

    BOOST_TEST(f.send("VerifyRegionCutover", {{"IssuerKeySha256", "ee"}}).status == 400);
    BOOST_TEST(f.send("VerifyRegionCutover", {}).status == 400);
}

BOOST_AUTO_TEST_CASE(reprovision_host_takes_a_new_role) {
    fixture f;
    const auto khold = f.put_image();
    auto r = f.send("PutImage", {{"Name", "s3-1"},
                                 {"Role", "s3_storage"},
                                 {"S3Bucket", "images"},
                                 {"S3Key", "s3/s3-1.efi"},
                                 {"Digest", std::string(64, 'd')},
                                 {"Pcr11", std::string(64, 'e')}});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    const auto s3 = r.body.at("ImageId").to_number<std::uint64_t>();
    const auto id = f.register_host(1).body.at("HostId").to_number<std::uint64_t>();
    BOOST_TEST_REQUIRE(f.send("UpdateHost", {{"HostId", id}, {"ImageId", khold}}).status == 200);
    f.workflow(id, {m::host_state::discovered, m::host_state::booting, m::host_state::enrolling,
                    m::host_state::checking, m::host_state::ready, m::host_state::in_service});

    BOOST_TEST(f.send("ReprovisionHost", {{"HostId", id}, {"Class", "diskless"}}).status == 400);
    BOOST_TEST(f.send("ReprovisionHost", {{"HostId", id}, {"Kind", "linux"}}).status == 400);
    r = f.send("ReprovisionHost", {{"HostId", id}, {"Role", "s3_storage"}});
    BOOST_TEST(r.status == 400, r.raw);
    BOOST_TEST(r.body.at("message").as_string().find("an image for the new role") !=
               std::string::npos);
    r = f.send("ReprovisionHost", {{"HostId", id}, {"Role", "s3_storage"}, {"ImageId", khold}});
    BOOST_TEST(r.status == 400, r.raw);
    // An update cannot change the role of an enrolled host.
    r = f.send("UpdateHost", {{"HostId", id}, {"Role", "s3_storage"}});
    BOOST_TEST(r.status == 409, r.raw);

    r = f.send("ReprovisionHost", {{"HostId", id}, {"Role", "s3_storage"}, {"ImageId", s3}});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    const auto h = f.host(id);
    BOOST_TEST(h.at("Goal").as_string() == "reprovision");
    BOOST_TEST(h.at("Role").as_string() == "khold");
    BOOST_TEST(h.at("ImageId").to_number<std::uint64_t>() == khold);  // until the boot
    const auto& pending = h.at("PendingRole").as_object();
    BOOST_TEST(pending.at("Role").as_string() == "s3_storage");
    BOOST_TEST(pending.at("Kind").as_string() == "linux");
    BOOST_TEST(pending.at("ImageId").to_number<std::uint64_t>() == s3);
    BOOST_TEST(!pending.contains("Layout"));

    // Without a Role the reprovision keeps the role, and drops the change.
    BOOST_TEST(f.send("ReprovisionHost", {{"HostId", id}}).status == 200);
    BOOST_TEST(!f.host(id).contains("PendingRole"));
}

// Task 7c: a vm_host image records the PCR 13 its slot's extra files
// leave, which DescribeImages shows; no other role's image carries one.
BOOST_AUTO_TEST_CASE(a_vm_host_image_records_its_pcr13) {
    fixture f;
    const json::object hull{{"Name", "hull-1"},
                            {"Role", "vm_host"},
                            {"S3Bucket", "images"},
                            {"S3Key", "hull/hull-1.efi"},
                            {"Digest", std::string(64, 'd')},
                            {"Pcr11", std::string(64, 'e')},
                            {"Pcr13", std::string(64, 'f')}};
    auto r = f.send("PutImage", hull);
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    const auto id = r.body.at("ImageId").to_number<std::uint64_t>();
    auto bad = hull;
    bad["Pcr13"] = "abcd";
    BOOST_TEST(f.send("PutImage", bad).status == 400);
    bad["Name"] = "khold-9";
    bad["Role"] = "khold";
    bad["Pcr13"] = std::string(64, 'f');
    BOOST_TEST(f.send("PutImage", bad).status == 400);
    r = f.send("DescribeImages", {});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    bool found = false;
    for (const auto& v : r.body.at("Images").as_array()) {
        const auto& o = v.as_object();
        if (o.at("ImageId").to_number<std::uint64_t>() == id) {
            found = true;
            BOOST_TEST(o.at("Pcr13").as_string() == std::string(64, 'f'));
        } else {
            BOOST_TEST(!o.contains("Pcr13"));
        }
    }
    BOOST_TEST(found);
}

// Task 16c-3: a vm_host image names antikythera's signed hull descriptor
// and the model profile its hosts boot with, which DescribeImages shows.
BOOST_AUTO_TEST_CASE(a_vm_host_image_names_its_hull_descriptor_and_profile) {
    fixture f;
    // 'AKHI', version 1, image key 9, kind hull, the digest at 0x20.
    std::string descriptor =
        "414b4849"
        "0100"
        "0900" +
        std::string(32, '0') + "01" + std::string(14, '0') + std::string(64, 'd') +
        std::string(128, '5');
    BOOST_TEST_REQUIRE(descriptor.size() == 256U);
    json::object hull{{"Name", "hull-41-r640"},         {"Role", "vm_host"},
                      {"S3Bucket", "images"},           {"S3Key", "hull/41.efi"},
                      {"Digest", std::string(64, 'd')}, {"Pcr11", std::string(64, 'e')},
                      {"Descriptor", descriptor},       {"ProfileSha256", std::string(64, 'c')}};
    auto r = f.send("PutImage", hull);
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    const auto id = r.body.at("ImageId").to_number<std::uint64_t>();
    auto bad = hull;
    bad["Name"] = "bad";
    bad["ProfileSha256"] = "abcd";
    BOOST_TEST(f.send("PutImage", bad).status == 400);
    bad["ProfileSha256"] = std::string(64, 'c');
    bad["Descriptor"] = "zz";
    BOOST_TEST(f.send("PutImage", bad).status == 400);
    bad["Descriptor"] = descriptor;
    bad["Digest"] = std::string(64, 'a');  // the descriptor names another image
    BOOST_TEST(f.send("PutImage", bad).status == 400);
    r = f.send("DescribeImages", {});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    const auto& images = r.body.at("Images").as_array();
    BOOST_TEST_REQUIRE(images.size() == 1U);
    const auto& o = images[0].as_object();
    BOOST_TEST(o.at("ImageId").to_number<std::uint64_t>() == id);
    BOOST_TEST(o.at("Descriptor").as_string() == descriptor);
    BOOST_TEST(o.at("ProfileSha256").as_string() == std::string(64, 'c'));
    BOOST_TEST(!o.contains("StorageVmDescriptor"));
    // antikythera storage-vm-nvme task 6d: the storage VM image shipped
    // beside the hull, kind storage_vm (7) at byte 0x18.
    auto storage_vm = descriptor;
    storage_vm.replace(0x18 * 2, 2, "07");
    auto with = hull;
    with["Name"] = "hull-41-r640-sv";
    with["S3Key"] = "hull/41-sv.efi";
    with["StorageVmDescriptor"] = "zz";
    BOOST_TEST(f.send("PutImage", with).status == 400);
    with["StorageVmDescriptor"] = descriptor;  // a hull's, not a storage VM's
    BOOST_TEST(f.send("PutImage", with).status == 400);
    with["StorageVmDescriptor"] = storage_vm;
    r = f.send("PutImage", with);
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    r = f.send("DescribeImages", {});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    bool shown = false;
    for (const auto& i : r.body.at("Images").as_array()) {
        if (i.as_object().at("Name").as_string() == "hull-41-r640-sv") {
            shown = i.as_object().at("StorageVmDescriptor").as_string() == storage_vm;
        }
    }
    BOOST_TEST(shown);
}

#if KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS
// Task 21: an antikythera host's key custody, what its enrollment proved
// and the operator's hosted_software flag, through the API.
BOOST_AUTO_TEST_CASE(a_kvm_hosts_custody_trust_and_flag_through_the_api) {
    fixture f;
    f.put_boot_node();
    json::object body{{"Class", "diskless"},
                      {"Role", "vm_host"},
                      {"Kind", "antikythera"},
                      {"Identity",
                       {{"EkHash", std::string(64, 'a')},
                        {"Macs", json::array{"02:00:00:00:21:01"}},
                        {"Serial", "SN-21"}}},
                      {"Power", {{"Driver", "manual"}}},
                      {"KeyCustody", "software"}};
    auto bad = body;
    bad["KeyCustody"] = "card";
    BOOST_TEST(f.send("RegisterHost", bad).status == 400);
    auto r = f.send("RegisterHost", body);
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    const auto id = r.body.at("HostId").to_number<std::uint64_t>();
    auto host = [&] {
        auto d = f.send("DescribeHosts", {{"HostIds", json::array{id}}});
        BOOST_TEST_REQUIRE(d.status == 200, d.raw);
        return d.body.at("Hosts").as_array().at(0).as_object();
    };
    BOOST_TEST(host().at("KeyCustody").as_string() == "software");
    BOOST_TEST(!host().contains("Trust"));
    BOOST_TEST(!host().contains("AllowHostedSoftware"));
    // Software custody may open a window (Requirement 6.7).
    r = f.send("OpenEnrollmentWindow", {{"HostId", id}, {"Minutes", 10}});
    BOOST_TEST(r.status == 200, r.raw);
    r = f.send("UpdateHost", {{"HostId", id}, {"AllowHostedSoftware", true}});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    BOOST_TEST(host().at("AllowHostedSoftware").as_bool());
    r = f.send("UpdateHost", {{"HostId", id}, {"KeyCustody", "tpm"}});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    BOOST_TEST(host().at("KeyCustody").as_string() == "tpm");
    // Enrolled by its TPM, it is hosted_tpm, and its custody now stays.
    f.workflow(id, {m::host_state::discovered, m::host_state::booting, m::host_state::enrolling,
                    m::host_state::checking});
    BOOST_TEST(host().at("Trust").as_string() == "hosted_tpm");
    r = f.send("UpdateHost", {{"HostId", id}, {"KeyCustody", "none"}});
    BOOST_TEST(r.status == 409, r.raw);
    // A linux host reports none.
    r = f.register_host(2);
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    const auto plain = r.body.at("HostId").to_number<std::uint64_t>();
    r = f.send("UpdateHost", {{"HostId", plain}, {"KeyCustody", "tpm"}});
    BOOST_TEST(r.status == 400, r.raw);
}
#else
// antikythera's cardless-host-option, Requirement 3.2: without cardless
// hosts the API records no hosted key custody and no hosted_software
// flag, naming the option; a card host registers as before.
BOOST_AUTO_TEST_CASE(a_build_without_cardless_hosts_records_no_hosted_custody) {
    fixture f;
    f.put_boot_node();
    json::object body{{"Class", "diskless"},
                      {"Role", "vm_host"},
                      {"Kind", "antikythera"},
                      {"Identity",
                       {{"EkHash", std::string(64, 'a')},
                        {"Macs", json::array{"02:00:00:00:21:01"}},
                        {"Serial", "SN-21"}}},
                      {"Power", {{"Driver", "manual"}}},
                      {"KeyCustody", "software"}};
    const auto names_option = [](const auto& r) {
        return r.raw.find(std::string(m::cardless_hosts_off)) != std::string::npos;
    };
    auto r = f.send("RegisterHost", body);
    BOOST_TEST(r.status == 400, r.raw);
    BOOST_TEST(names_option(r), r.raw);
    body["KeyCustody"] = "tpm";
    r = f.send("RegisterHost", body);
    BOOST_TEST(r.status == 400, r.raw);
    BOOST_TEST(names_option(r), r.raw);
    body["KeyCustody"] = "none";
    r = f.send("RegisterHost", body);
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    const auto id = r.body.at("HostId").to_number<std::uint64_t>();
    r = f.send("UpdateHost", {{"HostId", id}, {"KeyCustody", "software"}});
    BOOST_TEST(r.status == 400, r.raw);
    BOOST_TEST(names_option(r), r.raw);
    r = f.send("UpdateHost", {{"HostId", id}, {"AllowHostedSoftware", true}});
    BOOST_TEST(r.status == 400, r.raw);
    BOOST_TEST(names_option(r), r.raw);
    // Nor a layout with service VMs, which hull runs only beside helm on
    // such a host; an empty one is still a layout.
    const json::object khold_vm{{"Service", "khold"},
                                {"Drives", json::array{"NVME-A", "NVME-B"}},
                                {"Cpus", "8-10"},
                                {"MemoryMiB", 8192},
                                {"NetworkFunction", "vf 0000:41:00.0/3"}};
    r = f.send("UpdateHostLayout",
               {{"HostId", id}, {"Layout", {{"ServiceVms", json::array{khold_vm}}}}});
    BOOST_TEST(r.status == 400, r.raw);
    BOOST_TEST(names_option(r), r.raw);
    body["Identity"].as_object()["Macs"] = json::array{"02:00:00:00:21:02"};
    body["Identity"].as_object()["EkHash"] = std::string(64, 'b');
    body["Layout"] = json::object{{"ServiceVms", json::array{khold_vm}}};
    r = f.send("RegisterHost", body);
    BOOST_TEST(r.status == 400, r.raw);
    BOOST_TEST(names_option(r), r.raw);
}
#endif  // KYTHIRA_ANTIKYTHERA_CARDLESS_HOSTS

BOOST_AUTO_TEST_CASE(authentication_and_authorization) {
    fixture f;
    f.put_boot_node();
    // Read-only describes; cannot register.
    BOOST_TEST(f.send("DescribeHosts", {}, "AKIAREAD", "read-secret").status == 200);
    auto r = f.register_host(1, "AKIAREAD", "read-secret");
    BOOST_TEST(r.status == 403);
    BOOST_TEST(type_of(r) == "AccessDeniedException");
    BOOST_TEST(f.sealer.calls == 0);  // refused before sealing anything
    // Read-write runs the lifecycle but not the catalog.
    r = f.register_host(1, "AKIAOPS", "ops-secret");
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    BOOST_TEST(f.send("PutImage",
                      {{"Name", "x"},
                       {"Role", "khold"},
                       {"S3Bucket", "b"},
                       {"S3Key", "k"},
                       {"Digest", std::string(64, 'b')},
                       {"Pcr11", std::string(64, 'c')}},
                      "AKIAOPS", "ops-secret")
                   .status == 403);
    BOOST_TEST(f.send("CordonHost", {{"HostId", 1}}, "AKIAREAD", "read-secret").status == 403);

    // A wrong secret, an unknown key: the AWS JSON protocol's 400s.
    r = f.send("DescribeHosts", {}, "AKIAREAD", "nope");
    BOOST_TEST(r.status == 400);
    BOOST_TEST(type_of(r) == "InvalidSignatureException");
    r = f.send("DescribeHosts", {}, "AKIAWHO", "nope");
    BOOST_TEST(r.status == 400);
    BOOST_TEST(type_of(r) == "UnrecognizedClientException");

    // Requests that are not API calls.
    auto s = m::sign_api_request("DescribeHosts", "{}", {"AKIAADMIN", "admin-secret", ""},
                                 "us-east-1", "metal.test", std::chrono::system_clock::now());
    BOOST_TEST(f.api.handle({"GET", "/", "", s.headers, s.body}).status == 405);
    BOOST_TEST(f.api.handle({"POST", "/x", "", s.headers, s.body}).status == 404);
    for (auto& [k, v] : s.headers) {
        if (k == "X-Amz-Target") {
            v = "KythiraMetal_20261127.Nope";
        }
    }
    BOOST_TEST(f.api.handle({"POST", "/", "", s.headers, s.body}).status == 400);
    // Signed for another region.
    s = m::sign_api_request("DescribeHosts", "{}", {"AKIAADMIN", "admin-secret", ""}, "eu-west-1",
                            "metal.test", std::chrono::system_clock::now());
    BOOST_TEST(f.api.handle({"POST", "/", "", s.headers, s.body}).status != 200);
    // A signature taken an hour ago.
    s = m::sign_api_request("DescribeHosts", "{}", {"AKIAADMIN", "admin-secret", ""}, "us-east-1",
                            "metal.test", std::chrono::system_clock::now() - std::chrono::hours(1));
    const auto stale = f.api.handle({"POST", "/", "", s.headers, s.body});
    BOOST_TEST(stale.status == 400);
    BOOST_TEST(stale.body.find("InvalidSignatureException") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(client_tokens_are_per_caller_and_per_request) {
    fixture f;
    auto first = f.register_host(1, "AKIAADMIN", "admin-secret", "tok-1");
    BOOST_TEST_REQUIRE(first.status == 200, first.raw);
    auto again = f.register_host(1, "AKIAADMIN", "admin-secret", "tok-1");
    BOOST_TEST(again.status == 200);
    BOOST_TEST(again.raw == first.raw);
    BOOST_TEST(f.send("DescribeHosts", {}).body.at("Hosts").as_array().size() == 1U);

    // The same token on a different request is refused.
    auto other = f.register_host(2, "AKIAADMIN", "admin-secret", "tok-1");
    BOOST_TEST(other.status == 400);
    BOOST_TEST(type_of(other) == "IdempotentParameterMismatchException");

    // Another caller's identical token is its own: the same machine is
    // then simply in use.
    auto theirs = f.register_host(1, "AKIAOPS", "ops-secret", "tok-1");
    BOOST_TEST(theirs.status == 409);
    BOOST_TEST(type_of(theirs) == "IdentityInUseException");

    BOOST_TEST(f.register_host(3, "AKIAADMIN", "admin-secret", std::string(65, 't')).status == 400);

    // A reprovision retried repeats neither of its two entries.
    const auto id = first.body.at("HostId").to_number<std::uint64_t>();
    f.workflow(id, {m::host_state::discovered, m::host_state::booting, m::host_state::enrolling,
                    m::host_state::checking, m::host_state::ready, m::host_state::in_service});
    const auto image = f.put_image();
    auto rp =
        f.send("ReprovisionHost", {{"HostId", id}, {"ImageId", image}, {"ClientToken", "rp"}});
    BOOST_TEST_REQUIRE(rp.status == 200, rp.raw);
    const auto version = f.host(id).at("Version").to_number<std::uint64_t>();
    auto rp2 =
        f.send("ReprovisionHost", {{"HostId", id}, {"ImageId", image}, {"ClientToken", "rp"}});
    BOOST_TEST(rp2.raw == rp.raw);
    BOOST_TEST(f.host(id).at("Version").to_number<std::uint64_t>() == version);
}

BOOST_AUTO_TEST_CASE(malformed_requests_are_refused) {
    fixture f;
    auto r = f.send("RegisterHost", {{"Class", "storage"},
                                     {"Role", "khold"},
                                     {"Identity", {{"Macs", json::array{"02:00:00:00:00:01"}}}},
                                     {"Colour", "red"}});
    BOOST_TEST(r.status == 400);
    BOOST_TEST(r.raw.find("Colour") != std::string::npos);
    r = f.send(
        "RegisterHost",
        {{"Class", "storage"}, {"Role", "khold"}, {"Identity", {{"Macs", json::array{"x"}}}}});
    BOOST_TEST(r.status == 400);
    r = f.send("RegisterHost", {{"Class", "big"}, {"Role", "khold"}});
    BOOST_TEST(r.status == 400);
    r = f.send("RegisterHost", {{"Class", "storage"},
                                {"Role", "khold"},
                                {"Identity", {{"Macs", json::array{"02:00:00:00:00:01"}}}},
                                {"Power", {{"Driver", "ipmi"}, {"Address", "10.0.0.1"}}}});
    BOOST_TEST(r.status == 400);  // ipmi needs credentials
    BOOST_TEST(f.send("CordonHost", {}).status == 400);
    BOOST_TEST(f.send("CordonHost", {{"HostId", 9}}).status == 404);
    BOOST_TEST(f.send("UpdateHost", {{"HostId", 9}}).status == 404);

    // Not JSON.
    auto s = m::sign_api_request("DescribeHosts", "{not json", {"AKIAADMIN", "admin-secret", ""},
                                 "us-east-1", "metal.test", std::chrono::system_clock::now());
    const auto bad = f.api.handle({"POST", "/", "", s.headers, s.body});
    BOOST_TEST(bad.status == 400);
    BOOST_TEST(bad.body.find("SerializationException") != std::string::npos);

    // Credentials without a sealer are refused rather than stored.
    m::local_registry reg;
    m::metal_api<auth::static_key_authorizer> bare{f.authorizer, reg, nullptr};
    s = m::sign_api_request(
        "RegisterHost",
        json::serialize(json::object{{"Class", "storage"},
                                     {"Role", "khold"},
                                     {"Identity", {{"Macs", json::array{"02:00:00:00:00:01"}}}},
                                     {"Power",
                                      {{"Driver", "ipmi"},
                                       {"Address", "10.0.0.1"},
                                       {"Credentials", {{"Username", "u"}, {"Password", "p"}}}}}}),
        {"AKIAADMIN", "admin-secret", ""}, "us-east-1", "metal.test",
        std::chrono::system_clock::now());
    const auto refused = bare.handle({"POST", "/", "", s.headers, s.body});
    BOOST_TEST(refused.status == 400);
    BOOST_TEST(refused.body.find("KMS") != std::string::npos);

    // A registry that cannot commit answers 503.
    down_registry down;
    m::metal_api<auth::static_key_authorizer> unavailable{f.authorizer, down, &f.sealer};
    s = m::sign_api_request("DescribeHosts", "{}", {"AKIAADMIN", "admin-secret", ""}, "us-east-1",
                            "metal.test", std::chrono::system_clock::now());
    BOOST_TEST(unavailable.handle({"POST", "/", "", s.headers, s.body}).status == 503);
    s = m::sign_api_request(
        "PutBootNode",
        json::serialize(
            json::object{{"BootNodeId", "bn"}, {"CertificateFingerprint", std::string(64, 'a')}}),
        {"AKIAADMIN", "admin-secret", ""}, "us-east-1", "metal.test",
        std::chrono::system_clock::now());
    BOOST_TEST(unavailable.handle({"POST", "/", "", s.headers, s.body}).status == 503);
}

namespace {

/// Answers KMS Encrypt, recording what was asked.
class fake_kms final : public kythira::service_node::kms_endpoint {
public:
    auto call(const kythira::service_node::caller& who, const kythira::service_node::kms_request& r)
        -> kythira::service_node::aws_json_response override {
        last_caller = who;
        last = r;
        if (fail) {
            return {400, R"({"__type":"AccessDeniedException"})"};
        }
        return {200, R"({"CiphertextBlob":"Y2lwaGVy","KeyId":"k"})"};
    }
    kythira::service_node::caller last_caller;
    kythira::service_node::kms_request last;
    bool fail = false;
};

}  // namespace

BOOST_AUTO_TEST_CASE(the_kms_sealer_encrypts_under_the_bmc_context) {
    fake_kms kms;
    m::kms_credential_sealer sealer(kms, "alias/metal-bmc");
    auth::principal_context who;
    who.arn = "arn:aws:iam::111111111111:user/admin";
    who.account = "111111111111";
    auto ct = sealer.seal(who, "secret");
    BOOST_TEST_REQUIRE(ct.ok());
    BOOST_TEST(std::string(ct.value().begin(), ct.value().end()) == "cipher");
    BOOST_TEST(kms.last.operation == "Encrypt");
    BOOST_TEST(kms.last.via_service == "metal");
    BOOST_TEST(kms.last.principal.arn == who.arn);
    const auto body = json::parse(kms.last.body).as_object();
    BOOST_TEST(body.at("KeyId").as_string() == "alias/metal-bmc");
    BOOST_TEST(body.at("Plaintext").as_string() == "c2VjcmV0");
    BOOST_TEST(body.at("EncryptionContext").as_object().at("kythira:metal:purpose").as_string() ==
               "bmc-credentials");
    kms.fail = true;
    BOOST_TEST(!sealer.seal(who, "secret").ok());
}

BOOST_AUTO_TEST_CASE(the_action_table_names_every_operation) {
    const auto t = m::metal_actions();
    BOOST_TEST(t.service_prefix == "metal");
    BOOST_TEST(t.actions.size() == m::api_operations.size());
    for (std::size_t i = 0; i < m::api_operations.size(); ++i) {
        BOOST_TEST((m::info(m::api_operations[i].op).name == m::api_operations[i].name));
        BOOST_TEST(t.actions[i].resource_templates.front() ==
                   (m::api_operations[i].on_host ? std::string(m::host_arn_template) : "*"));
    }
    // Requirement 2.2's calls are all there.
    for (const auto* name :
         {"RegisterHost", "UpdateHost", "DescribeHosts", "DescribeHostEvents",
          "OpenEnrollmentWindow", "ProvisionHost", "ReprovisionHost", "CordonHost", "UncordonHost",
          "DrainHost", "DeprovisionHost", "DeclareHostLost", "RetireHost", "ConfirmPowerTask"}) {
        BOOST_TEST(m::find_operation(name).has_value(), name);
    }
}

namespace {

/// A registry group's members as a test sets them, recording each change.
class fake_membership final : public m::registry_membership {
public:
    std::vector<std::string> voters{"1", "2", "3"};
    std::vector<std::string> asked;
    std::optional<failure> next_failure;
    bool leads = true;

    auto describe() -> std::optional<view> override {
        if (!leads) {
            return std::nullopt;
        }
        view v{.leader = voters.front(), .commit_index = 42};
        for (const auto& id : voters) {
            v.members.push_back(
                {.node_id = id,
                 .voter = true,
                 .match_index = id == v.leader ? std::nullopt : std::optional<std::uint64_t>(42)});
        }
        return v;
    }
    auto add_voter(std::string_view id) -> std::optional<failure> override {
        asked.push_back("add " + std::string(id));
        if (auto f = std::exchange(next_failure, std::nullopt)) {
            return f;
        }
        if (std::ranges::find(voters, id) == voters.end()) {
            voters.emplace_back(id);
        }
        return std::nullopt;
    }
    auto remove_voter(std::string_view id) -> std::optional<failure> override {
        asked.push_back("remove " + std::string(id));
        if (auto f = std::exchange(next_failure, std::nullopt)) {
            return f;
        }
        std::erase(voters, std::string(id));
        return std::nullopt;
    }
};

}  // namespace

// Task 14a: the registry's members through the API, admin keys only; a
// front end apart, which has no group of its own, refuses them.
BOOST_AUTO_TEST_CASE(registry_members_change_through_the_api) {
    fixture f;
    auto r = f.send("DescribeRegistryMembers", {});
    BOOST_TEST(r.status == 400, r.raw);
    BOOST_TEST(r.raw.find("front end apart") != std::string::npos, r.raw);

    fake_membership members;
    f.api.set_membership(&members);
    r = f.send("DescribeRegistryMembers", {}, "AKIAREAD", "read-secret");
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    BOOST_TEST(r.body.at("Members").as_array().size() == 3U);
    BOOST_TEST(r.body.at("Leader").as_string() == "1");
    BOOST_TEST(r.body.at("CommitIndex").to_number<std::uint64_t>() == 42U);
    BOOST_TEST(!r.body.at("Members").as_array().front().as_object().contains("MatchIndex"));

    // An operator key cannot move the data layer; an admin key can.
    BOOST_TEST(f.send("AddRegistryMember", {{"NodeId", "4"}}, "AKIAOPS", "ops-secret").status ==
               403);
    r = f.send("AddRegistryMember", {{"NodeId", "4"}, {"ClientToken", "add-4"}});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    BOOST_TEST(r.body.at("Members").as_array().size() == 4U);
    r = f.send("RemoveRegistryMember", {{"NodeId", "1"}});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    BOOST_TEST(r.body.at("Leader").as_string() == "2");

    // A change still committing asks for a retry; a refused one says why.
    members.next_failure = m::registry_membership::failure{.status = 503, .message = "retry"};
    r = f.send("AddRegistryMember", {{"NodeId", "5"}});
    BOOST_TEST(r.status == 503, r.raw);
    members.next_failure =
        m::registry_membership::failure{.status = 409, .message = "the last voter stays"};
    r = f.send("RemoveRegistryMember", {{"NodeId", "2"}});
    BOOST_TEST(r.status == 409, r.raw);
    BOOST_TEST(r.raw.find("the last voter stays") != std::string::npos, r.raw);
    BOOST_TEST(f.send("AddRegistryMember", {}).status == 400);
    BOOST_TEST(f.send("AddRegistryMember", {{"NodeId", std::string(65, '7')}}).status == 400);
    members.leads = false;
    BOOST_TEST(f.send("DescribeRegistryMembers", {}).status == 503);
    BOOST_TEST(
        (members.asked == std::vector<std::string>{"add 4", "remove 1", "add 5", "remove 2"}));
}

// az-cold-start task 2: a host's power-on tier, domain and inrush (an
// operator call), power domain budgets (catalog, admin only), and what a
// host shows of its slot, policy and BMC.
BOOST_AUTO_TEST_CASE(power_on_order_through_the_api) {
    fixture f;
    const auto a = f.register_host(1).body.at("HostId").to_number<std::uint64_t>();
    const auto b = f.register_host(2).body.at("HostId").to_number<std::uint64_t>();
    auto pa = f.host(a).at("PowerOn").as_object();
    BOOST_TEST(pa.at("Tier").to_number<int>() == 1);
    BOOST_TEST(pa.at("PowerDomain").as_string() == "");
    BOOST_TEST(pa.at("Slot").to_number<int>() == 0);
    BOOST_TEST(pa.at("Policy").as_object().at("Restore").as_string() == "always_on");
    BOOST_TEST(!pa.contains("Bmc"));

    auto r = f.send("PutPowerDomain", {{"PowerDomainId", "pdu-1"}, {"BudgetWatts", 1500}},
                    "AKIAOPS", "ops-secret");
    BOOST_TEST(r.status == 403);
    r = f.send("PutPowerDomain", {{"PowerDomainId", "pdu-1"}, {"BudgetWatts", 1500}});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    BOOST_TEST(
        f.send("PutPowerDomain", {{"PowerDomainId", "pdu-1"}, {"HostsPerSlot", 2000}}).status ==
        400);
    for (const auto id : {a, b}) {
        r = f.send("SetHostPowerOn",
                   {{"HostId", id}, {"Tier", 0}, {"PowerDomain", "pdu-1"}, {"InrushWatts", 1000}},
                   "AKIAOPS", "ops-secret");
        BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    }
    // 1000 W each in a 1500 W budget: one host per slot.
    pa = f.host(a).at("PowerOn").as_object();
    const auto pb = f.host(b).at("PowerOn").as_object();
    BOOST_TEST(pa.at("Tier").to_number<int>() == 0);
    BOOST_TEST(pa.at("OwnPowerDomain").as_bool());
    BOOST_TEST(pa.at("Slot").to_number<int>() == 0);
    BOOST_TEST(pb.at("Slot").to_number<int>() == 1);
    BOOST_TEST(pb.at("Policy").as_object().at("DelaySeconds").to_number<int>() ==
               static_cast<int>(5 + m::power_on_jitter_s(b)));
    BOOST_TEST(f.send("SetHostPowerOn", {{"HostId", a}, {"InrushWatts", 2000}}).status == 400);
    BOOST_TEST(f.send("SetHostPowerOn", {{"HostId", a}, {"Tier", 7}}).status == 400);

    r = f.send("DescribePowerDomains", {}, "AKIAREAD", "read-secret");
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    const auto& ds = r.body.at("PowerDomains").as_array();
    BOOST_TEST_REQUIRE(ds.size() == 1U);
    BOOST_TEST(ds[0].as_object().at("Hosts").to_number<int>() == 2);
    BOOST_TEST(ds[0].as_object().at("Slots").to_number<int>() == 2);
    BOOST_TEST(ds[0].as_object().at("HostsPerSlot").to_number<int>() == 4);

    // A BMC with no delay: the settings check's fault shows on the host.
    const auto want =
        m::power_on_policy{.restore = m::power_restore::always_on,
                           .delay_s = static_cast<std::uint32_t>(
                               pb.at("Policy").as_object().at("DelaySeconds").to_number<int>())};
    const auto pr =
        f.registry.propose({.now_ms = 1,
                            .actor = "bn-1",
                            .op = m::report_power_policy_command{
                                .host_id = b,
                                .policy = want,
                                .state = m::power_policy_state{
                                    .restore = m::power_restore::always_on, .delay_s = {}}}});
    BOOST_TEST_REQUIRE(pr->ok());
    const auto bmc = f.host(b).at("PowerOn").as_object();
    BOOST_TEST(bmc.at("Bmc").as_object().at("DelaySeconds").is_null());
    BOOST_TEST(!bmc.at("Bmc").as_object().at("InSync").as_bool());
    BOOST_TEST(bmc.at("Fault").as_string().find("no delayed power-on") != std::string::npos);
}

// az-cold-start task 12: the operator's drill and early end of recovery
// mode (admin only), and its status.
BOOST_AUTO_TEST_CASE(recovery_mode_through_the_api) {
    fixture f;
    auto r = f.send("DescribeRecovery", {}, "AKIAREAD", "read-secret");
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    BOOST_TEST(!r.body.at("Active").as_bool());
    BOOST_TEST(!r.body.contains("LastExit"));

    BOOST_TEST(f.send("BeginRecovery", {}, "AKIAOPS", "ops-secret").status == 403);
    BOOST_TEST(f.send("BeginRecovery", {{"DurationSeconds", 0}}).status == 400);
    BOOST_TEST(f.send("BeginRecovery", {{"DurationSeconds", 86'401}}).status == 400);
    r = f.send("BeginRecovery", {{"DurationSeconds", 600}});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    BOOST_TEST(!r.body.at("Existing").as_bool());
    BOOST_TEST(f.send("BeginRecovery", {}).body.at("Existing").as_bool());

    r = f.send("DescribeRecovery", {});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    BOOST_TEST(r.body.at("Active").as_bool());
    BOOST_TEST(r.body.at("Entry").as_string() == "operator_drill");
    BOOST_TEST(r.body.at("EndsBy").to_number<double>() - r.body.at("BeganAt").to_number<double>() ==
               600.0);
    BOOST_TEST(r.body.at("Reported").to_number<int>() == 0);

    r = f.send("EndRecovery", {});
    BOOST_TEST_REQUIRE(r.status == 200, r.raw);
    r = f.send("DescribeRecovery", {});
    BOOST_TEST(!r.body.at("Active").as_bool());
    BOOST_TEST(r.body.at("LastExit").as_string() == "operator_ended");
    BOOST_TEST(r.body.at("StillSilent").as_array().empty());
    BOOST_TEST(f.send("EndRecovery", {}).body.at("Existing").as_bool());
}
