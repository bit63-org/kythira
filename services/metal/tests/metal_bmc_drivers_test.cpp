// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 10d: the boot node's per-host BMC drivers (bmc_drivers.hpp,
// .kiro/specs/metal-host-lifecycle/ Requirements 5.1-5.3 and 16.5). A
// host's driver is built once from its power settings, the login unsealed
// then and not again, and rebuilt when the settings change; a login that
// does not unseal or an address that is not a BMC's is a driver that
// fails every call saying why, tried again on the next lookup; hosts whose
// driver is not a BMC's get none.

#define BOOST_TEST_MODULE metal_bmc_drivers_test

#include <boost/test/unit_test.hpp>

#include <kythira/metal/bmc_drivers.hpp>

#include <cstddef>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace m = kythira::metal;

namespace {

/// Unseals `sealed` as its own bytes ("user:password"), or refuses.
struct fake_unsealer final : m::credential_unsealer {
    std::size_t calls = 0;
    bool refuse = false;

    [[nodiscard]] auto unseal(const m::bytes& sealed) -> m::tpm2::decoded<m::bmc_login> override {
        ++calls;
        if (refuse) {
            return m::tpm2::decoded<m::bmc_login>::fail("KMS refused to unseal (HTTP 400)");
        }
        const std::string text(sealed.begin(), sealed.end());
        const auto colon = text.find(':');
        return m::bmc_login{.username = text.substr(0, colon), .password = text.substr(colon + 1)};
    }
};

auto sealed(const std::string& text) -> m::bytes {
    return {text.begin(), text.end()};
}

auto redfish_host(std::uint64_t id, std::string address) -> m::host_record {
    m::host_record h;
    h.host_id = id;
    h.power.driver = m::power_driver::redfish;
    h.power.address = std::move(address);
    h.power.credentials = sealed("root:calvin");
    h.power.certificate_pin = m::bytes(32, 0xab);
    return h;
}

/// A BMC with one system, powered on; records each login it saw.
struct fake_bmc {
    std::vector<std::string> logins;
    std::vector<std::string> addresses;

    auto factory() -> m::bmc_drivers::transport_factory {
        return [this](const m::power_settings& p) -> m::tpm2::decoded<m::redfish_transport> {
            addresses.push_back(p.address);
            if (p.address == "https://not-a-bmc/") {
                return m::tpm2::decoded<m::redfish_transport>::fail("not a BMC address");
            }
            return m::redfish_transport(
                [this](
                    std::string_view, std::string_view path, std::string_view,
                    const m::bmc_login& login) -> std::optional<std::pair<unsigned, std::string>> {
                    logins.push_back(login.username + ":" + login.password);
                    if (path == "/redfish/v1/Systems") {
                        return std::pair{200U, std::string(R"({"Members":[{"@odata.id":)"
                                                           R"("/redfish/v1/Systems/1"}]})")};
                    }
                    return std::pair{200U, std::string(R"({"PowerState":"On"})")};
                });
        };
    }
};

}  // namespace

BOOST_AUTO_TEST_CASE(a_redfish_driver_is_built_once_and_rebuilt_when_its_settings_change) {
    fake_unsealer u;
    fake_bmc bmc;
    m::bmc_drivers drivers([&]() -> m::credential_unsealer* { return &u; }, bmc.factory());

    auto h = redfish_host(7, "https://10.0.0.7");
    auto* first = drivers.lookup(h);
    BOOST_TEST_REQUIRE(first != nullptr);
    auto state = first->read_state();
    BOOST_TEST_REQUIRE(state.ok(), state.error());
    BOOST_TEST((state.value() == m::power_state::on));
    BOOST_TEST(bmc.logins.front() == "root:calvin");

    // The same settings: the same driver, no second unseal.
    BOOST_TEST(drivers.lookup(h) == first);
    BOOST_TEST(u.calls == 1U);
    BOOST_TEST(drivers.unseals() == 1U);

    // UpdateHost changed the BMC's login: a new driver with it.
    h.power.credentials = sealed("admin:new-secret");
    auto* second = drivers.lookup(h);
    BOOST_TEST_REQUIRE(second != nullptr);
    BOOST_TEST(u.calls == 2U);
    BOOST_TEST(second->read_state().ok());
    BOOST_TEST(bmc.logins.back() == "admin:new-secret");

    // Another host has a driver of its own.
    BOOST_TEST(drivers.lookup(redfish_host(8, "https://10.0.0.8")) != second);
    BOOST_TEST(u.calls == 3U);
    BOOST_TEST(bmc.addresses.size() == 3U);
}

BOOST_AUTO_TEST_CASE(a_login_that_does_not_unseal_fails_each_call_and_is_tried_again) {
    fake_unsealer u;
    u.refuse = true;
    fake_bmc bmc;
    m::bmc_drivers drivers([&]() -> m::credential_unsealer* { return &u; }, bmc.factory());
    const auto h = redfish_host(3, "https://10.0.0.3");

    auto* d = drivers.lookup(h);
    BOOST_TEST_REQUIRE(d != nullptr);
    const auto state = d->read_state();
    BOOST_TEST(!state.ok());
    BOOST_TEST(state.error() == "redfish: KMS refused to unseal (HTTP 400)");
    BOOST_TEST(d->power_on().value_or("") == "redfish: KMS refused to unseal (HTTP 400)");
    BOOST_TEST(bmc.addresses.empty());

    // The KMS is back: the next lookup unseals again and builds the driver.
    u.refuse = false;
    auto* again = drivers.lookup(h);
    BOOST_TEST(u.calls == 2U);
    BOOST_TEST_REQUIRE(again != nullptr);
    BOOST_TEST(again->read_state().ok());
}

BOOST_AUTO_TEST_CASE(no_kms_and_bad_addresses_are_drivers_that_say_why) {
    fake_unsealer u;
    fake_bmc bmc;
    m::credential_unsealer* available = nullptr;
    m::bmc_drivers drivers([&] { return available; }, bmc.factory());

    auto h = redfish_host(4, "https://10.0.0.4");
    BOOST_TEST(drivers.lookup(h)->power_cycle().value_or("") ==
               "redfish: this boot node has no KMS to unseal BMC credentials with");
    available = &u;  // looked up at each build
    BOOST_TEST(drivers.lookup(h)->read_state().ok());

    h.power.address = "https://not-a-bmc/";
    BOOST_TEST(drivers.lookup(h)->set_next_boot(m::boot_source::network_once).value_or("") ==
               "redfish: not a BMC address");

    m::host_record ipmi;
    ipmi.host_id = 5;
    ipmi.power.driver = m::power_driver::ipmi;
    ipmi.power.address = "10.0.0.5; reboot";
    ipmi.power.credentials = sealed("ADMIN:ADMIN");
    const auto why = drivers.lookup(ipmi)->power_off().value_or("");
    BOOST_TEST(why.starts_with("ipmi: "), why);
}

BOOST_AUTO_TEST_CASE(an_ipmi_driver_runs_ipmitool_with_the_unsealed_login) {
    fake_unsealer u;
    std::vector<std::vector<std::string>> runs;
    std::vector<std::vector<std::string>> envs;
    m::ipmi_settings settings;
    settings.ipmitool = "/opt/bin/ipmitool";
    m::bmc_drivers drivers(
        [&]() -> m::credential_unsealer* { return &u; }, {}, settings,
        [&](const std::vector<std::string>& argv,
            const std::vector<std::string>& env) -> m::tpm2::decoded<m::command_result> {
            runs.push_back(argv);
            envs.push_back(env);
            return m::command_result{.status = 0, .output = "Chassis Power is off\n"};
        });
    m::host_record h;
    h.host_id = 9;
    h.power.driver = m::power_driver::ipmi;
    h.power.address = "10.0.0.9:6623";
    h.power.credentials = sealed("ADMIN:hunter2");

    auto state = drivers.lookup(h)->read_state();
    BOOST_TEST_REQUIRE(state.ok(), state.error());
    BOOST_TEST((state.value() == m::power_state::off));
    BOOST_TEST_REQUIRE(runs.size() == 1U);
    BOOST_TEST(runs[0].front() == "/opt/bin/ipmitool");
    BOOST_TEST(runs[0][6] == "10.0.0.9");
    BOOST_TEST(envs[0].front() == "IPMI_PASSWORD=hunter2");
    BOOST_TEST(drivers.lookup(h) == drivers.lookup(h));
    BOOST_TEST(u.calls == 1U);

    // A Redfish host with no HTTPS client is a driver that says so.
    BOOST_TEST(drivers.lookup(redfish_host(10, "https://10.0.0.10"))->power_on().value_or("") ==
               "redfish: no HTTPS client");
}

BOOST_AUTO_TEST_CASE(hosts_without_a_bmc_driver_get_none) {
    fake_unsealer u;
    m::bmc_drivers drivers([&]() -> m::credential_unsealer* { return &u; }, {});
    m::host_record h;
    h.host_id = 1;
    for (const auto d :
         {m::power_driver::manual, m::power_driver::simulated, m::power_driver::helm}) {
        h.power.driver = d;
        BOOST_TEST(drivers.lookup(h) == nullptr);
    }
    BOOST_TEST(u.calls == 0U);
}
