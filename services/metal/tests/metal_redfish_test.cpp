// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 10a: the `redfish` power driver against recorded BMC exchanges
// (.kiro/specs/metal-host-lifecycle/ Requirements 5.1, 5.2 and 5.7). Each
// case replays what a BMC answered and checks every request the driver
// made, in order, with its body: an iDRAC-style BMC that lists its reset
// types, an OpenBMC-style one that lists none, the inventory where it is
// exposed and where it is not, the BMC's own error messages, a BMC that
// stops answering, one fronting several systems, and paths that are not
// the BMC's. Also the BMC credentials' plaintext, unsealed with KMS.

#define BOOST_TEST_MODULE metal_redfish_test

#include <boost/test/unit_test.hpp>

#include <kythira/metal/redfish_driver.hpp>

#include <cstddef>
#include <deque>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace m = kythira::metal;

namespace {

/// One request the driver should make and what the BMC answered; no
/// answer is a BMC that did not answer in time.
struct exchange {
    std::string method;
    std::string path;
    std::string body;
    std::optional<std::pair<unsigned, std::string>> answer;
};

/// Replays `exchanges` in order and fails on any request that differs.
struct recording {
    std::deque<exchange> exchanges;
    std::vector<std::string> logins;

    auto transport() -> m::redfish_transport {
        return
            [this](std::string_view method, std::string_view path, std::string_view body,
                   const m::bmc_login& login) -> std::optional<std::pair<unsigned, std::string>> {
                logins.push_back(login.username + ":" + login.password);
                BOOST_TEST_REQUIRE(!exchanges.empty(), "unexpected " << method << " " << path);
                auto e = std::move(exchanges.front());
                exchanges.pop_front();
                BOOST_TEST(method == e.method);
                BOOST_TEST(path == e.path);
                BOOST_TEST(body == e.body);
                return e.answer;
            };
    }
    [[nodiscard]] auto done() const -> bool { return exchanges.empty(); }
};

auto ok(std::string body) -> std::optional<std::pair<unsigned, std::string>> {
    return std::pair{200U, std::move(body)};
}

const std::string idrac_systems = R"({
  "@odata.id": "/redfish/v1/Systems",
  "Members": [{"@odata.id": "/redfish/v1/Systems/System.Embedded.1"}],
  "Members@odata.count": 1})";

auto idrac_system(const std::string& power) -> std::string {
    return R"({
  "@odata.id": "/redfish/v1/Systems/System.Embedded.1",
  "PowerState": ")" +
           power + R"(",
  "SerialNumber": "CN7475158T0123",
  "TrustedModules": [{"InterfaceType": "TPM2_0", "Status": {"State": "Enabled"}}],
  "SecureBoot": {"@odata.id": "/redfish/v1/Systems/System.Embedded.1/SecureBoot"},
  "Actions": {"#ComputerSystem.Reset": {
    "target": "/redfish/v1/Systems/System.Embedded.1/Actions/ComputerSystem.Reset",
    "ResetType@Redfish.AllowableValues": ["On", "ForceOff", "ForceRestart", "GracefulShutdown",
                                          "PushPowerButton", "Nmi", "PowerCycle"]}}})";
}

const std::string idrac_reset =
    "/redfish/v1/Systems/System.Embedded.1/Actions/ComputerSystem.Reset";
const std::string idrac = "/redfish/v1/Systems/System.Embedded.1";

const std::string openbmc_systems =
    R"({"Members": [{"@odata.id": "/redfish/v1/Systems/system"}], "Members@odata.count": 1})";
const std::string openbmc_system = R"({
  "@odata.id": "/redfish/v1/Systems/system",
  "PowerState": "Off",
  "Actions": {"#ComputerSystem.Reset": {
    "target": "/redfish/v1/Systems/system/Actions/ComputerSystem.Reset"}}})";

const m::bmc_login login{.username = "root", .password = "calvin"};

}  // namespace

// Power state, every power action and both boot overrides on an iDRAC-style
// BMC that lists its reset types: one request each, the system found once.
BOOST_AUTO_TEST_CASE(an_idrac_style_bmc_through_every_call) {
    recording rec;
    rec.exchanges = {
        {"GET", "/redfish/v1/Systems", "", ok(idrac_systems)},
        {"GET", idrac, "", ok(idrac_system("PoweringOn"))},
        {"PATCH", idrac,
         R"({"Boot":{"BootSourceOverrideEnabled":"Once","BootSourceOverrideTarget":"Pxe","BootSourceOverrideMode":"UEFI"}})",
         std::pair{200U, std::string("{}")}},
        {"GET", idrac, "", ok(idrac_system("On"))},
        {"POST", idrac_reset, R"({"ResetType":"PowerCycle"})", std::pair{204U, std::string()}},
        {"POST", idrac_reset, R"({"ResetType":"ForceOff"})", std::pair{204U, std::string()}},
        {"POST", idrac_reset, R"({"ResetType":"On"})", std::pair{204U, std::string()}},
        {"PATCH", idrac,
         R"({"Boot":{"BootSourceOverrideEnabled":"Once","BootSourceOverrideTarget":"Hdd"}})",
         std::pair{202U, std::string()}},
    };
    m::redfish_driver d(rec.transport(), login);
    auto s = d.read_state();
    BOOST_TEST_REQUIRE(s.ok(), s.error());
    BOOST_TEST((s.value() == m::power_state::on));
    BOOST_TEST(!d.set_next_boot(m::boot_source::network_once).has_value());
    BOOST_TEST(!d.power_cycle().has_value());
    BOOST_TEST(!d.power_off().has_value());
    BOOST_TEST(!d.power_on().has_value());
    BOOST_TEST(!d.set_next_boot(m::boot_source::local).has_value());
    BOOST_TEST(rec.done());
    // Every request carried the host's login.
    for (const auto& l : rec.logins) {
        BOOST_TEST(l == "root:calvin");
    }
}

// An OpenBMC-style BMC lists no reset types: a cycle is PowerCycle, and
// the driver asks nothing it was not told it could.
BOOST_AUTO_TEST_CASE(an_openbmc_style_bmc_without_allowable_values) {
    recording rec;
    const std::string reset = "/redfish/v1/Systems/system/Actions/ComputerSystem.Reset";
    rec.exchanges = {
        {"GET", "/redfish/v1/Systems", "", ok(openbmc_systems)},
        {"GET", "/redfish/v1/Systems/system", "", ok(openbmc_system)},
        {"POST", reset, R"({"ResetType":"PowerCycle"})", std::pair{204U, std::string()}},
    };
    m::redfish_driver d(rec.transport(), login);
    BOOST_TEST(!d.power_cycle().has_value());
    BOOST_TEST(rec.done());

    // A BMC that allows ForceRestart but not PowerCycle restarts instead;
    // one that does not allow On says so without asking.
    recording strict;
    auto sys = idrac_system("On");
    sys.replace(sys.find(R"(, "PowerCycle")"), 14, "");
    sys.replace(sys.find(R"(["On", )"), 7, "[");
    strict.exchanges = {
        {"GET", "/redfish/v1/Systems", "", ok(idrac_systems)},
        {"GET", idrac, "", ok(sys)},
        {"POST", idrac_reset, R"({"ResetType":"ForceRestart"})", std::pair{204U, std::string()}},
    };
    m::redfish_driver d2(strict.transport(), login);
    BOOST_TEST(!d2.power_cycle().has_value());
    const auto e = d2.power_on();
    BOOST_TEST_REQUIRE(e.has_value());
    BOOST_TEST(*e == "Redfish: the BMC does not allow ResetType On");
    BOOST_TEST(strict.done());
}

// Requirement 5.2: serial, TPM and Secure Boot where the BMC exposes them,
// and nothing claimed where it does not.
BOOST_AUTO_TEST_CASE(the_inventory_reads_what_the_bmc_exposes) {
    recording rec;
    rec.exchanges = {
        {"GET", "/redfish/v1/Systems", "", ok(idrac_systems)},
        {"GET", idrac, "", ok(idrac_system("On"))},
        {"GET", idrac + "/SecureBoot", "",
         ok(R"({"SecureBootEnable": true, "SecureBootCurrentBoot": "Enabled"})")},
    };
    m::redfish_driver d(rec.transport(), login);
    auto inv = d.inventory();
    BOOST_TEST_REQUIRE(inv.ok(), inv.error());
    BOOST_TEST(
        (inv.value() == m::redfish_inventory{
                            .serial = "CN7475158T0123", .tpm_present = true, .secure_boot = true}));
    BOOST_TEST(rec.done());

    recording bare;
    bare.exchanges = {
        {"GET", "/redfish/v1/Systems", "", ok(openbmc_systems)},
        {"GET", "/redfish/v1/Systems/system", "", ok(openbmc_system)},
    };
    m::redfish_driver d2(bare.transport(), login);
    inv = d2.inventory();
    BOOST_TEST_REQUIRE(inv.ok(), inv.error());
    BOOST_TEST((inv.value() == m::redfish_inventory{}));
    BOOST_TEST(bare.done());

    // A disabled TPM is not a TPM present.
    recording off;
    auto sys = idrac_system("On");
    sys.replace(sys.find(R"("State": "Enabled")"), 18, R"("State": "Disabled")");
    off.exchanges = {
        {"GET", "/redfish/v1/Systems", "", ok(idrac_systems)},
        {"GET", idrac, "", ok(sys)},
        {"GET", idrac + "/SecureBoot", "", ok(R"({"SecureBootEnable": false})")},
    };
    m::redfish_driver d3(off.transport(), login);
    inv = d3.inventory();
    BOOST_TEST_REQUIRE(inv.ok(), inv.error());
    BOOST_TEST((inv.value().tpm_present == std::optional<bool>(false)));
    BOOST_TEST((inv.value().secure_boot == std::optional<bool>(false)));
}

// Requirement 5.7: a BMC's refusal is the step's error with the BMC's own
// message; a BMC that does not answer is an error too, never a retry.
BOOST_AUTO_TEST_CASE(refusals_and_silence_are_the_drivers_error) {
    recording rec;
    rec.exchanges = {
        {"GET", "/redfish/v1/Systems", "", ok(idrac_systems)},
        {"GET", idrac, "", ok(idrac_system("Off"))},
        {"POST", idrac_reset, R"({"ResetType":"On"})",
         std::pair{409U, std::string(R"({"error": {"code": "Base.1.8.GeneralError",
           "message": "A general error has occurred.",
           "@Message.ExtendedInfo": [{"MessageId": "IDRAC.2.8.PSU501",
             "Message": "Unable to perform the operation because the server is in lockdown."}]}})")}},
        {"POST", idrac_reset, R"({"ResetType":"ForceOff"})",
         std::pair{401U, std::string(R"({"error": {"message": "Unauthorized"}})")}},
        {"PATCH", idrac,
         R"({"Boot":{"BootSourceOverrideEnabled":"Once","BootSourceOverrideTarget":"Pxe","BootSourceOverrideMode":"UEFI"}})",
         std::nullopt},
        {"GET", idrac, "", std::pair{500U, std::string("<html>oops</html>")}},
    };
    m::redfish_driver d(rec.transport(), login);
    auto e = d.power_on();
    BOOST_TEST_REQUIRE(e.has_value());
    BOOST_TEST(*e ==
               "Redfish reset On: HTTP 409: Unable to perform the operation because the "
               "server is in lockdown.");
    e = d.power_off();
    BOOST_TEST_REQUIRE(e.has_value());
    BOOST_TEST(*e == "Redfish reset ForceOff: HTTP 401: Unauthorized");
    e = d.set_next_boot(m::boot_source::network_once);
    BOOST_TEST_REQUIRE(e.has_value());
    BOOST_TEST(*e == "Redfish boot override: the BMC did not answer");
    const auto s = d.read_state();
    BOOST_TEST_REQUIRE(!s.ok());
    BOOST_TEST(s.error() == "Redfish system: HTTP 500");
    BOOST_TEST(rec.done());
}

// What one host record cannot name, and paths that are not the BMC's.
BOOST_AUTO_TEST_CASE(a_bmc_answering_what_a_host_cannot_be_is_refused) {
    auto first_error = [](std::string systems, std::string system = {}) {
        recording rec;
        rec.exchanges.push_back({"GET", "/redfish/v1/Systems", "", ok(std::move(systems))});
        if (!system.empty()) {
            rec.exchanges.push_back({"GET", idrac, "", ok(std::move(system))});
        }
        m::redfish_driver d(rec.transport(), login);
        auto e = d.power_on();
        return e.value_or("");
    };
    BOOST_TEST(first_error(R"({"Members": [{"@odata.id": "/redfish/v1/Systems/1"},
                                           {"@odata.id": "/redfish/v1/Systems/2"}]})") ==
               "Redfish: the BMC manages 2 systems; a host's BMC manages one");
    BOOST_TEST(first_error(R"({"Members": []})") ==
               "Redfish: the BMC manages 0 systems; a host's BMC manages one");
    BOOST_TEST(first_error(R"({"Members": [{"@odata.id": "https://elsewhere/redfish/v1/x"}]})") ==
               "Redfish: the system's @odata.id is not a Redfish path");
    BOOST_TEST(first_error("not json") == "Redfish: the Systems collection has no Members");
    auto sys = idrac_system("On");
    sys.replace(sys.find(idrac_reset), idrac_reset.size(), "/redfish/v1/../../etc?x");
    BOOST_TEST(first_error(idrac_systems, sys) ==
               "Redfish: the reset action's target is not a Redfish path");
    BOOST_TEST(first_error(idrac_systems, R"({"PowerState": "On"})") ==
               "Redfish: the system has no ComputerSystem.Reset action");

    recording odd;
    odd.exchanges = {{"GET", "/redfish/v1/Systems", "", ok(idrac_systems)},
                     {"GET", idrac, "", ok(R"({"PowerState": "Paused"})")}};
    m::redfish_driver d(odd.transport(), login);
    BOOST_TEST(d.read_state().error() == "Redfish: PowerState Paused is not On or Off");
}

// The credentials' plaintext as the API seals it.
BOOST_AUTO_TEST_CASE(bmc_credentials_decode_strictly) {
    auto l = m::decode_bmc_login(R"({"Username": "root", "Password": "calvin"})");
    BOOST_TEST_REQUIRE(l.ok(), l.error());
    BOOST_TEST((l.value() == login));
    BOOST_TEST(!m::decode_bmc_login(R"({"Username": "", "Password": "x"})").ok());
    BOOST_TEST(!m::decode_bmc_login(R"({"Username": "root"})").ok());
    BOOST_TEST(!m::decode_bmc_login(R"({"Username": "root", "Password": "x", "Token": 1})").ok());
    BOOST_TEST(!m::decode_bmc_login("root:calvin").ok());
}

namespace {

/// A KMS that decrypts what the API's sealer produced in tests:
/// `sealed-<plaintext>`, under the BMC context only.
namespace sn = kythira::service_node;

struct fake_kms final : sn::kms_endpoint {
    std::string last_body;
    auto call(const sn::caller& /*who*/, const sn::kms_request& req)
        -> sn::aws_json_response override {
        last_body = req.body;
        if (req.operation != "Decrypt") {
            return {400, "{}"};
        }
        auto o = boost::json::parse(req.body).as_object();
        const auto& ctx = o.at("EncryptionContext").as_object();
        if (ctx.at(m::bmc_encryption_context_key).as_string() != m::bmc_encryption_context_value) {
            return {400, "{}"};
        }
        auto blob = m::base64_decode(o.at("CiphertextBlob").as_string()).value();
        std::string text(blob.begin(), blob.end());
        if (!text.starts_with("sealed-")) {
            return {400, "{}"};
        }
        text = text.substr(7);
        const m::bytes plain(text.begin(), text.end());
        return {200, boost::json::serialize(
                         boost::json::object{{"Plaintext", m::base64_encode(plain)}})};
    }
};

}  // namespace

// The boot node unseals a host's credentials with KMS under the BMC
// context.
BOOST_AUTO_TEST_CASE(credentials_unseal_through_kms) {
    fake_kms kms;
    m::kms_credential_unsealer u(
        kms, {.account = "111111111111", .arn = "arn:aws:iam::111111111111:role/metal"});
    const std::string sealed = R"(sealed-{"Username":"root","Password":"calvin"})";
    auto l = u.unseal(m::bytes(sealed.begin(), sealed.end()));
    BOOST_TEST_REQUIRE(l.ok(), l.error());
    BOOST_TEST((l.value() == login));
    BOOST_TEST(kms.last_body.find("bmc-credentials") != std::string::npos);
    BOOST_TEST(!u.unseal({}).ok());
    const std::string junk = "garbage";
    BOOST_TEST(u.unseal(m::bytes(junk.begin(), junk.end())).error().find("HTTP 400") !=
               std::string::npos);
}

// az-cold-start task 3 (Requirements 5.2-5.3): a BMC that shows both
// settings takes the restore policy and the delay in one PATCH, and what
// it reads back carries the policy out.
BOOST_AUTO_TEST_CASE(a_bmc_with_a_power_on_delay_takes_the_whole_policy) {
    const std::string before = R"({"@odata.id": "/redfish/v1/Systems/system",
      "PowerRestorePolicy": "AlwaysOff", "PowerOnDelaySeconds": 0})";
    const std::string after = R"({"@odata.id": "/redfish/v1/Systems/system",
      "PowerRestorePolicy": "AlwaysOn", "PowerOnDelaySeconds": 67})";
    recording rec;
    rec.exchanges = {
        {"GET", "/redfish/v1/Systems", "", ok(openbmc_systems)},
        {"GET", "/redfish/v1/Systems/system", "", ok(before)},
        {"PATCH", "/redfish/v1/Systems/system",
         R"({"PowerRestorePolicy":"AlwaysOn","PowerOnDelaySeconds":67})",
         std::pair{204U, std::string()}},
        {"GET", "/redfish/v1/Systems/system", "", ok(after)},
    };
    m::redfish_driver d(rec.transport(), login);
    const m::power_on_policy want{.restore = m::power_restore::always_on, .delay_s = 67};
    auto got = d.apply_power_policy(want);
    BOOST_TEST_REQUIRE(got.ok(), got.error());
    BOOST_TEST((got.value() ==
                m::power_policy_state{.restore = m::power_restore::always_on, .delay_s = 67U}));
    BOOST_TEST(!m::power_policy_fault(want, got.value()).has_value());
    BOOST_TEST(rec.done());
}

// Most BMCs show PowerRestorePolicy and no PowerOnDelaySeconds: the PATCH
// names only what the system shows, and the settings check says the host
// will not wait (Requirement 5.7).
BOOST_AUTO_TEST_CASE(a_bmc_without_a_delay_takes_the_restore_setting_and_is_flagged) {
    recording rec;
    const std::string sys = R"({"PowerState": "On", "PowerRestorePolicy": "LastState"})";
    rec.exchanges = {
        {"GET", "/redfish/v1/Systems", "", ok(idrac_systems)},
        {"GET", idrac, "", ok(sys)},
        {"PATCH", idrac, R"({"PowerRestorePolicy":"AlwaysOn"})", std::pair{200U, "{}"}},
        {"GET", idrac, "", ok(R"({"PowerState": "On", "PowerRestorePolicy": "AlwaysOn"})")},
        // A host with no wait in its policy (tier 0, slot 0) is no fault.
        {"GET", idrac, "", ok(R"({"PowerState": "On", "PowerRestorePolicy": "AlwaysOn"})")},
    };
    m::redfish_driver d(rec.transport(), login);
    const m::power_on_policy want{.restore = m::power_restore::always_on, .delay_s = 185};
    auto got = d.apply_power_policy(want);
    BOOST_TEST_REQUIRE(got.ok(), got.error());
    BOOST_TEST(!got.value().delay_s.has_value());
    const auto fault = m::power_policy_fault(want, got.value());
    BOOST_TEST_REQUIRE(fault.has_value());
    BOOST_TEST(fault->find("no delayed power-on") != std::string::npos, *fault);
    auto now = d.read_power_policy();
    BOOST_TEST_REQUIRE(now.ok(), now.error());
    BOOST_TEST(
        !m::power_policy_fault({.restore = m::power_restore::always_on, .delay_s = 0}, now.value())
             .has_value());
    BOOST_TEST(rec.done());
}

// With AlwaysOff nothing powers on by itself, so the delay is left alone;
// a system with no PowerRestorePolicy at all, a refused PATCH and a value
// Redfish does not name are the driver's errors.
BOOST_AUTO_TEST_CASE(power_on_policy_refusals) {
    {
        recording rec;
        const std::string sys = R"({"PowerRestorePolicy": "AlwaysOn", "PowerOnDelaySeconds": 5})";
        rec.exchanges = {
            {"GET", "/redfish/v1/Systems", "", ok(idrac_systems)},
            {"GET", idrac, "", ok(sys)},
            {"PATCH", idrac, R"({"PowerRestorePolicy":"AlwaysOff"})", std::pair{204U, ""}},
            {"GET", idrac, "",
             ok(R"({"PowerRestorePolicy": "AlwaysOff", "PowerOnDelaySeconds": 5})")},
        };
        m::redfish_driver d(rec.transport(), login);
        const m::power_on_policy want{.restore = m::power_restore::always_off, .delay_s = 0};
        auto got = d.apply_power_policy(want);
        BOOST_TEST_REQUIRE(got.ok(), got.error());
        BOOST_TEST(!m::power_policy_fault(want, got.value()).has_value());
        BOOST_TEST(rec.done());
    }
    {
        recording rec;
        rec.exchanges = {{"GET", "/redfish/v1/Systems", "", ok(openbmc_systems)},
                         {"GET", "/redfish/v1/Systems/system", "", ok(openbmc_system)}};
        m::redfish_driver d(rec.transport(), login);
        auto got = d.apply_power_policy({});
        BOOST_TEST_REQUIRE(!got.ok());
        BOOST_TEST(got.error().find("no PowerRestorePolicy") != std::string::npos, got.error());
        BOOST_TEST(rec.done());
    }
    {
        recording rec;
        rec.exchanges = {
            {"GET", "/redfish/v1/Systems", "", ok(idrac_systems)},
            {"GET", idrac, "", ok(R"({"PowerRestorePolicy": "AlwaysOff"})")},
            {"PATCH", idrac, R"({"PowerRestorePolicy":"AlwaysOn"})",
             std::pair{400U, R"({"error": {"message": "Property is read-only"}})"}},
        };
        m::redfish_driver d(rec.transport(), login);
        auto got = d.apply_power_policy({});
        BOOST_TEST_REQUIRE(!got.ok());
        BOOST_TEST(got.error().find("read-only") != std::string::npos, got.error());
        BOOST_TEST(rec.done());
    }
    {
        recording rec;
        rec.exchanges = {
            {"GET", "/redfish/v1/Systems", "", ok(idrac_systems)},
            {"GET", idrac, "", ok(R"({"PowerRestorePolicy": "Sometimes"})")},
            {"GET", idrac, "",
             ok(R"({"PowerRestorePolicy": "AlwaysOn", "PowerOnDelaySeconds": -3})")},
        };
        m::redfish_driver d(rec.transport(), login);
        BOOST_TEST(!d.read_power_policy().ok());
        BOOST_TEST(!d.read_power_policy().ok());
        BOOST_TEST(rec.done());
    }
}

// The settings check's other faults: the wrong restore setting, a BMC
// waiting a different time, and one that exposes no setting at all.
BOOST_AUTO_TEST_CASE(the_settings_check_names_what_differs) {
    const m::power_on_policy want{.restore = m::power_restore::always_on, .delay_s = 60};
    auto f = m::power_policy_fault(want, {.restore = m::power_restore::last_state, .delay_s = 60U});
    BOOST_TEST_REQUIRE(f.has_value());
    BOOST_TEST(*f == "the BMC restores power last_state, not always_on");
    f = m::power_policy_fault(want, {.restore = m::power_restore::always_on, .delay_s = 0U});
    BOOST_TEST_REQUIRE(f.has_value());
    BOOST_TEST(*f == "the BMC waits 0 s before powering on, not 60 s");
    f = m::power_policy_fault(want, {});
    BOOST_TEST_REQUIRE(f.has_value());
    BOOST_TEST(*f == "the BMC exposes no power-restore setting");
    BOOST_TEST(
        !m::power_policy_fault(want, {.restore = m::power_restore::always_on, .delay_s = 60U})
             .has_value());
}
