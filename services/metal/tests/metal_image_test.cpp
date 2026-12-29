// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Task 6b, Requirements 3.1-3.4: the discovery image's program apart from
// the machine. The TPM commands byte for byte and through a scripted TPM,
// the hardware inventory over a made-up sysfs, the HTTPS client over a
// socket pair against a test PKI, and the discovery steps (provisioning
// file, measurement, report, retries). The `swtpm` suite runs the same
// TPM commands against swtpm (`metal_host_tpm_swtpm`, registered only
// where swtpm is installed).

#define BOOST_TEST_MODULE metal_image_test
#include <boost/test/unit_test.hpp>

#include "metal_swtpm.hpp"
#include "metal_test_pki.hpp"
#include "test_ports.hpp"

#include <kythira/metal/boot_layer.hpp>
#include <kythira/metal/discovery.hpp>
#include <kythira/metal/enrollment.hpp>
#include <kythira/metal/hardware_inventory.hpp>
#include <kythira/metal/host_tpm.hpp>
#include <kythira/metal/image_heartbeat.hpp>
#include <kythira/metal/image_https.hpp>
#include <kythira/metal/image_init.hpp>
#include <kythira/metal/simulated_tpm.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <chrono>
#include <csignal>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <optional>
#include <random>
#include <string>
#include <thread>
#include <vector>

namespace m = kythira::metal;
namespace t2 = kythira::metal::tpm2;
namespace ht = kythira::metal::host_tpm;
namespace inv = kythira::metal::inventory;
namespace https = kythira::metal::image_https;
namespace init = kythira::metal::image_init;
namespace fs = std::filesystem;

namespace {

auto hex(const t2::bytes& b) -> std::string {
    static constexpr std::string_view digits = "0123456789abcdef";
    std::string out;
    for (const auto v : b) {
        out += digits[v >> 4U];
        out += digits[v & 0xFU];
    }
    return out;
}

auto unhex(std::string_view s) -> t2::bytes {
    t2::bytes out;
    for (std::size_t i = 0; i + 1 < s.size(); i += 2) {
        out.push_back(
            static_cast<std::uint8_t>(std::stoi(std::string(s.substr(i, 2)), nullptr, 16)));
    }
    return out;
}

auto sha256(std::string_view s) -> t2::bytes {
    const auto* p = reinterpret_cast<const std::uint8_t*>(s.data());
    return t2::digest(t2::alg::sha256, t2::byte_view(p, s.size()));
}

/// A response: header, then `body`.
auto response(std::uint16_t tag, std::uint32_t code, const t2::bytes& body = {}) -> t2::bytes {
    t2::writer w;
    w.u16(tag);
    w.u32(static_cast<std::uint32_t>(10 + body.size()));
    w.u32(code);
    w.raw(body);
    return std::move(w).take();
}

/// A TPM with one endorsement key and SHA-256 PCRs, answering the three
/// commands host_tpm sends from their bytes.
struct scripted_tpm {
    m::simulated_tpm keys{"SIM-IMAGE-1"};
    std::array<t2::bytes, 24> pcrs = [] {
        std::array<t2::bytes, 24> zero;
        zero.fill(t2::bytes(32, 0));
        return zero;
    }();
    std::vector<std::uint32_t> commands;
    bool handle_loaded = false;

    auto operator()(t2::byte_view c) -> t2::decoded<t2::bytes> {
        t2::reader r(c);
        (void)r.u16();
        (void)r.u32();
        const auto code = r.u32();
        commands.push_back(code);
        if (code == ht::cc::create_primary) {
            if (r.u32() != ht::rh_endorsement) {
                return response(ht::st_sessions, 0x184);
            }
            handle_loaded = true;
            t2::writer body;
            body.u32(0x80000000);
            t2::writer params;
            params.tpm2b(keys.ek_public().marshaled);
            params.u16(0);  // creationData (empty for the test)
            params.u16(0);  // creationHash
            params.u16(0x8021);
            params.u32(ht::rh_endorsement);
            params.u16(0);  // ticket digest
            params.u16(0);  // name
            body.u32(static_cast<std::uint32_t>(params.view().size()));
            body.raw(params.view());
            body.raw(t2::bytes{0, 0, 1, 0, 0});  // the password session's answer
            return response(ht::st_sessions, 0, std::move(body).take());
        }
        if (code == ht::cc::flush_context) {
            const bool ok = r.u32() == 0x80000000 && handle_loaded;
            handle_loaded = false;
            return response(ht::st_no_sessions, ok ? 0 : 0x18B);
        }
        if (code == ht::cc::pcr_extend) {
            const auto pcr = r.u32();
            (void)r.take(13);  // the password session
            (void)r.u32();
            (void)r.u16();
            auto d = r.take(32);
            t2::bytes in = pcrs.at(pcr);
            in.insert(in.end(), d.begin(), d.end());
            pcrs.at(pcr) = t2::digest(t2::alg::sha256, in);
            return response(ht::st_sessions, 0, t2::bytes{0, 0, 1, 0, 0});
        }
        if (code == ht::cc::pcr_read) {
            (void)r.u32();
            (void)r.u16();
            (void)r.u8();
            auto sel = r.take(3);
            unsigned pcr = 0;
            for (unsigned i = 0; i < 24; ++i) {
                if ((sel[i / 8] & (1U << (i % 8))) != 0) {
                    pcr = i;
                }
            }
            t2::writer body;
            body.u32(7);
            body.u32(1);
            body.u16(t2::alg::sha256);
            body.u8(3);
            body.raw(sel);
            body.u32(1);
            body.tpm2b(pcrs.at(pcr));
            return response(ht::st_no_sessions, 0, std::move(body).take());
        }
        return response(ht::st_no_sessions, 0x143);
    }

    auto transport() -> ht::transport {
        return [this](t2::byte_view c) { return (*this)(c); };
    }
};

/// A made-up machine under a temporary root.
class fake_root {
public:
    fake_root() {
        std::random_device rd;
        _dir = fs::temp_directory_path() / ("kythira-metal-image-" + std::to_string(rd()));
        fs::create_directories(_dir);
    }
    ~fake_root() {
        std::error_code ec;
        fs::remove_all(_dir, ec);
    }
    fake_root(const fake_root&) = delete;
    auto operator=(const fake_root&) -> fake_root& = delete;
    fake_root(fake_root&&) = delete;
    auto operator=(fake_root&&) -> fake_root& = delete;

    void write(const std::string& rel, std::string_view content) const {
        const auto p = _dir / rel;
        fs::create_directories(p.parent_path());
        std::ofstream(p, std::ios::binary) << content;
    }
    void device(const std::string& node) const { fs::create_directories(_dir / node / "device"); }
    [[nodiscard]] auto path() const -> const fs::path& { return _dir; }

private:
    fs::path _dir;
};

void make_machine(const fake_root& root) {
    root.write("sys/class/dmi/id/product_serial", "SRV-0042  \n");
    root.write("proc/cpuinfo",
               "processor\t: 0\nmodel name\t: AMD EPYC 7443 24-Core Processor\nphysical id\t: 0\n"
               "core id\t\t: 0\n\nprocessor\t: 1\nmodel name\t: AMD EPYC 7443 24-Core Processor\n"
               "physical id\t: 0\ncore id\t\t: 0\n\nprocessor\t: 2\nphysical id\t: 0\n"
               "core id\t\t: 1\n\nprocessor\t: 3\nphysical id\t: 1\ncore id\t\t: 0\n");
    root.write("proc/meminfo", "MemTotal:       263842752 kB\nMemFree:        1000 kB\n");
    // Two physical NICs, loopback and a bridge (no device behind them).
    root.device("sys/class/net/eno1");
    root.write("sys/class/net/eno1/address", "3C:EC:EF:00:00:01\n");
    root.write("sys/class/net/eno1/speed", "25000\n");
    root.device("sys/class/net/eno2");
    root.write("sys/class/net/eno2/address", "3c:ec:ef:00:00:02\n");
    // eno2's link is down: no speed file to read.
    root.write("sys/class/net/lo/address", "00:00:00:00:00:00\n");
    root.write("sys/class/net/br0/address", "3c:ec:ef:00:00:09\n");
    // NVMe (serial and model under device), SATA (serial in VPD page
    // 0x80), virtio (serial on the block device), a loop device and an
    // empty optical drive.
    root.device("sys/block/nvme0n1");
    root.write("sys/block/nvme0n1/size", "7814037168\n");
    root.write("sys/block/nvme0n1/queue/rotational", "0\n");
    root.write("sys/block/nvme0n1/device/model", "SAMSUNG MZQL23T8HCLS-00A07              \n");
    root.write("sys/block/nvme0n1/device/serial", "S64HNE0R123456      \n");
    root.device("sys/block/sda");
    root.write("sys/block/sda/size", "23437770752\n");
    root.write("sys/block/sda/queue/rotational", "1\n");
    root.write("sys/block/sda/device/model", "ST12000NM001G-2M\n");
    root.write("sys/block/sda/device/vpd_pg80", std::string("\0\x80\0\x08ZL2ABCD\x01", 12));
    root.device("sys/block/vda");
    root.write("sys/block/vda/size", "2097152\n");
    root.write("sys/block/vda/queue/rotational", "1\n");
    root.write("sys/block/vda/serial", "kythira-data\n");
    root.write("sys/block/loop0/size", "1024\n");
    root.device("sys/block/sr0");
    root.write("sys/block/sr0/size", "0\n");
}

}  // namespace

BOOST_AUTO_TEST_SUITE(host_tpm_commands)

BOOST_AUTO_TEST_CASE(commands_are_framed_byte_for_byte) {
    // TPM2_PCR_Extend(15, 32 x 0xab) with the empty password session.
    std::string ab;
    for (int i = 0; i < 32; ++i) {
        ab += "ab";
    }
    BOOST_TEST(hex(ht::pcr_extend_command(15, t2::bytes(32, 0xab))) ==
               "800200000041"
               "00000182"
               "0000000f"
               "00000009"
               "40000009"
               "0000"
               "00"
               "0000"
               "00000001"
               "000b" +
                   ab);
    BOOST_TEST(hex(ht::flush_context_command(0x80000001)) == "80010000000e0000016580000001");
    BOOST_TEST(hex(ht::pcr_read_command(11)) ==
               "800100000014"
               "0000017e"
               "00000001"
               "000b"
               "03"
               "000800");
}

BOOST_AUTO_TEST_CASE(the_ek_template_is_tcg_l2) {
    // EK Credential Profile 2.0, template L-2 (ECC NIST P256), as
    // tpm2_createek -G ecc sends it.
    BOOST_TEST(
        hex(ht::ek_template().marshaled) ==
        "0023000b000300b20020837197674484b3f81a90cc8d46a5d724fd52d76e06520b64f2a1da1b331469aa"
        "0006008000430010000300100020" +
            std::string(64, '0') + "0020" + std::string(64, '0'));
    const auto c = ht::create_primary_command(ht::rh_endorsement, ht::ek_template());
    BOOST_TEST(hex(c).starts_with("80020000"));
    BOOST_TEST(hex(c).substr(12, 16) == "000001314000000b");
    BOOST_TEST(c.size() == 10 + 4 + 13 + 6 + 2 + ht::ek_template().marshaled.size() + 2 + 4);
}

BOOST_AUTO_TEST_CASE(the_endorsement_key_comes_back_and_its_handle_is_flushed) {
    scripted_tpm tpm;
    auto ek = ht::endorsement_key(tpm.transport());
    BOOST_TEST_REQUIRE(ek.ok(), (ek.ok() ? "" : ek.error()));
    BOOST_TEST(ek->marshaled == tpm.keys.ek_public().marshaled);
    BOOST_TEST(m::ek_hash(*ek) == m::simulated_ek_hash("SIM-IMAGE-1"));
    BOOST_TEST(!tpm.handle_loaded);
    BOOST_TEST(tpm.commands ==
               (std::vector<std::uint32_t>{ht::cc::create_primary, ht::cc::flush_context}));
}

BOOST_AUTO_TEST_CASE(a_pcr_extends_as_a_tpm_does) {
    scripted_tpm tpm;
    const auto d = sha256("kythira-metal-discovery 1\n");
    BOOST_TEST_REQUIRE(ht::extend(tpm.transport(), 15, d).ok());
    auto v = ht::read_pcr(tpm.transport(), 15);
    BOOST_TEST_REQUIRE(v.ok());
    t2::bytes in(32, 0);
    in.insert(in.end(), d.begin(), d.end());
    BOOST_TEST(*v == t2::digest(t2::alg::sha256, in));
}

BOOST_AUTO_TEST_CASE(bad_responses_are_named) {
    BOOST_TEST(!ht::response_code(t2::bytes{0x80, 0x01, 0, 0}).ok());
    auto wrong_size = response(ht::st_no_sessions, 0);
    wrong_size[5] = 11;
    BOOST_TEST(ht::response_code(wrong_size).error().find("says 11 bytes") != std::string::npos);
    auto refused = ht::parse_create_primary_response(response(ht::st_no_sessions, 0x902));
    BOOST_TEST(refused.error().find("0x00000902") != std::string::npos);
    ht::transport failing = [](t2::byte_view) {
        return t2::decoded<t2::bytes>(response(ht::st_no_sessions, 0x101));
    };
    BOOST_TEST(ht::extend(failing, 15, t2::bytes(32, 0)).error() ==
               "TPM2_PCR_Extend: response code 0x00000101");
    BOOST_TEST(!ht::read_pcr(failing, 11).ok());
    ht::transport dead = [](t2::byte_view) {
        return t2::decoded<t2::bytes>::fail("TPM read: EIO");
    };
    BOOST_TEST(ht::endorsement_key(dead).error() == "TPM read: EIO");
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(inventory)

BOOST_AUTO_TEST_CASE(a_machine_is_read_from_sysfs_and_procfs) {
    fake_root root;
    make_machine(root);
    const auto r = inv::read(root.path());
    BOOST_TEST(r.serial == "SRV-0042");
    BOOST_TEST(r.cpu_model == "AMD EPYC 7443 24-Core Processor");
    BOOST_TEST(r.cpu_cores == 3U);  // (0,0) (0,1) (1,0): hyperthreads counted once
    BOOST_TEST(r.memory_bytes == 263842752ULL * 1024);
    BOOST_TEST_REQUIRE(r.nics.size() == 2U);
    BOOST_TEST(r.nics[0].mac == "3c:ec:ef:00:00:01");
    BOOST_TEST(r.nics[0].speed_mbps == 25000U);
    BOOST_TEST(r.nics[1].mac == "3c:ec:ef:00:00:02");
    BOOST_TEST(r.nics[1].speed_mbps == 0U);
    BOOST_TEST(r.macs == (std::vector<std::string>{"3c:ec:ef:00:00:01", "3c:ec:ef:00:00:02"}));
    BOOST_TEST_REQUIRE(r.drives.size() == 3U);
    BOOST_TEST(r.drives[0].model == "SAMSUNG MZQL23T8HCLS-00A07");
    BOOST_TEST(r.drives[0].serial == "S64HNE0R123456");
    BOOST_TEST(r.drives[0].bytes == 7814037168ULL * 512);
    BOOST_TEST(!r.drives[0].rotational);
    BOOST_TEST(r.drives[1].serial == "ZL2ABCD?");
    BOOST_TEST(r.drives[1].rotational);
    BOOST_TEST(r.drives[2].serial == "kythira-data");
    BOOST_TEST(r.drives[2].model.empty());
    for (const auto& d : r.drives) {
        BOOST_TEST(!d.boot);
    }
}

BOOST_AUTO_TEST_CASE(a_report_from_it_passes_the_data_layers_decoder) {
    fake_root root;
    make_machine(root);
    const auto r = init::discovery_report_for(inv::read(root.path()), "3c:ec:ef:00:00:02",
                                              m::simulated_ek_hash("SRV-0042"));
    auto back = m::decode_discovery_report(m::encode_discovery_report(r));
    BOOST_TEST_REQUIRE(back.ok(), (back.ok() ? "" : back.error()));
    BOOST_TEST((*back == r));
    BOOST_TEST((m::derived_class(*back) == m::host_class::storage));
}

BOOST_AUTO_TEST_CASE(an_empty_machine_still_reports) {
    fake_root root;
    const auto r = init::discovery_report_for(inv::read(root.path()), "02:00:00:00:0a:01", {});
    BOOST_TEST(r.macs == (std::vector<std::string>{"02:00:00:00:0a:01"}));
    auto back = m::decode_discovery_report(m::encode_discovery_report(r));
    BOOST_TEST_REQUIRE(back.ok(), (back.ok() ? "" : back.error()));
    BOOST_TEST((m::derived_class(*back) == m::host_class::diskless));
}

BOOST_AUTO_TEST_CASE(firmware_text_is_cleaned_not_dropped) {
    BOOST_TEST(inv::clean_text(std::string("  To Be Filled By O.E.M.\0\0", 26)) ==
               "To Be Filled By O.E.M.");
    BOOST_TEST(inv::clean_text(std::string("A\tB\x7f"
                                           "C")) == "A?B?C");
    BOOST_TEST(inv::clean_text(std::string(300, 'x')).size() == m::discovery_limits::text);
    BOOST_TEST(!inv::nic_mac("00:00:00:00:00:00").has_value());
    BOOST_TEST(!inv::nic_mac("3c:ec:ef:00:00").has_value());
    BOOST_TEST(inv::nic_mac("3C-EC-EF-00-00-0A").value() == "3c:ec:ef:00:00:0a");
    BOOST_TEST(inv::vpd_serial(std::string("\0\x83\0\x02XY", 6)).empty());
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(https_client)

BOOST_AUTO_TEST_CASE(urls_are_parsed_strictly) {
    auto u = https::parse_url("https://10.0.0.5:8480");
    BOOST_TEST_REQUIRE(u.has_value());
    BOOST_TEST(u->host == "10.0.0.5");
    BOOST_TEST(u->port == 8480);
    BOOST_TEST(u->path == "/");
    u = https::parse_url("https://[fd00::5]:8480/v1/discovery");
    BOOST_TEST_REQUIRE(u.has_value());
    BOOST_TEST(u->host == "fd00::5");
    BOOST_TEST(u->path == "/v1/discovery");
    BOOST_TEST(https::host_header(*u) == "[fd00::5]:8480");
    u = https::parse_url("https://boot-1.az1.test/v1/x");
    BOOST_TEST_REQUIRE(u.has_value());
    BOOST_TEST(u->port == 443);
    BOOST_TEST(https::host_header(*u) == "boot-1.az1.test");
    for (const auto* bad : {"http://10.0.0.5", "https://", "https://10.0.0.5:", "https://h:0",
                            "https://h:70000", "https://[fd00::5", "https://h/a b"}) {
        BOOST_TEST(!https::parse_url(bad).has_value(), bad);
    }
}

BOOST_AUTO_TEST_CASE(responses_are_framed) {
    auto r = https::parse_response("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}trailing");
    BOOST_TEST_REQUIRE(r.has_value());
    BOOST_TEST(r->status == 200);
    BOOST_TEST(r->body == "{}");
    r = https::parse_response(
        "HTTP/1.1 503 Service Unavailable\r\nTransfer-Encoding: "
        "chunked\r\n\r\n3\r\nabc\r\n2;x=y\r\nde\r\n0\r\n\r\n");
    BOOST_TEST_REQUIRE(r.has_value());
    BOOST_TEST(r->status == 503);
    BOOST_TEST(r->body == "abcde");
    r = https::parse_response("HTTP/1.0 404 Not Found\r\n\r\nto the end");
    BOOST_TEST(r->body == "to the end");
    BOOST_TEST(
        !https::parse_response("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort").has_value());
    BOOST_TEST(!https::parse_response("HTTP/1.1 200 OK\r\n").has_value());
    BOOST_TEST(!https::parse_response("SSH-2.0-OpenSSH\r\n\r\n").has_value());
    BOOST_TEST(!https::parse_response("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n")
                    .has_value());
}

BOOST_AUTO_TEST_CASE(requests_close_their_connection) {
    const auto u = https::parse_url("https://10.0.0.5:8480/v1/discovery").value();
    BOOST_TEST(https::request_bytes(u, {.body = "{}"}) ==
               "POST /v1/discovery HTTP/1.1\r\nHost: 10.0.0.5:8480\r\nUser-Agent: "
               "kythira-metal-image\r\nConnection: close\r\nContent-Type: "
               "application/json\r\nContent-Length: 2\r\n\r\n{}");
}

namespace {

/// A peer that gave up mid-handshake must fail the exchange, not kill the
/// test with SIGPIPE.
struct ignore_sigpipe {
    ignore_sigpipe() { ::signal(SIGPIPE, SIG_IGN); }
};
const ignore_sigpipe sigpipe_ignored;

struct ssl_ctx_free {
    void operator()(SSL_CTX* p) const { SSL_CTX_free(p); }
};

/// One TLS exchange on `fd` as a boot node with `cert`: reads the request
/// to its blank line and body, answers `answer`, closes.
void serve_once(int fd, const m::test::test_pki::files& cert, std::string answer,
                std::string* got) {
    std::unique_ptr<SSL_CTX, ssl_ctx_free> ctx(SSL_CTX_new(TLS_server_method()));
    SSL_CTX_use_certificate_chain_file(ctx.get(), cert.cert.c_str());
    SSL_CTX_use_PrivateKey_file(ctx.get(), cert.key.c_str(), SSL_FILETYPE_PEM);
    SSL* ssl = SSL_new(ctx.get());
    SSL_set_fd(ssl, fd);
    if (SSL_accept(ssl) == 1) {
        std::string in;
        std::array<char, 4096> buf{};
        while (in.find("\r\n\r\n") == std::string::npos ||
               in.size() < in.find("\r\n\r\n") + 4 + 2) {
            const int n = SSL_read(ssl, buf.data(), static_cast<int>(buf.size()));
            if (n <= 0) {
                break;
            }
            in.append(buf.data(), static_cast<std::size_t>(n));
        }
        *got = in;
        SSL_write(ssl, answer.data(), static_cast<int>(answer.size()));
        SSL_shutdown(ssl);
    }
    SSL_free(ssl);
    ::close(fd);
}

auto exchange(const m::test::test_pki& pki, const m::test::test_pki::files& server,
              const std::string& target, const std::string& ca, std::string* got)
    -> t2::decoded<https::response> {
    std::array<int, 2> sv{};
    BOOST_REQUIRE(::socketpair(AF_UNIX, SOCK_STREAM, 0, sv.data()) == 0);
    std::thread t(serve_once, sv[1], server,
                  "HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n{\"ok\":true}\n", got);
    (void)pki;
    auto r = https::request_over(sv[0], https::parse_url(target).value(), {.body = "{}"},
                                 {.ca_file = ca});
    ::shutdown(sv[0], SHUT_RDWR);
    ::close(sv[0]);
    t.join();
    return r;
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_boot_node_of_the_images_ca_is_trusted) {
    m::test::test_pki pki;
    const auto bn = pki.issue("bn-1", "IP:10.0.0.5,DNS:boot-1.az1.test");
    std::string got;
    auto r = exchange(pki, bn, "https://10.0.0.5:8480/v1/discovery", pki.ca_path(), &got);
    BOOST_TEST_REQUIRE(r.has_value(), (r ? "" : r.error()));
    BOOST_TEST(r->status == 200);
    BOOST_TEST(r->body == "{\"ok\":true}\n");
    BOOST_TEST(got.starts_with("POST /v1/discovery HTTP/1.1\r\nHost: 10.0.0.5:8480\r\n"));
    BOOST_TEST(got.ends_with("\r\n\r\n{}"));
    got.clear();
    r = exchange(pki, bn, "https://boot-1.az1.test:8480/v1/discovery", pki.ca_path(), &got);
    BOOST_TEST(r.has_value(), (r ? "" : r.error()));
}

BOOST_AUTO_TEST_CASE(another_ca_or_another_address_is_refused) {
    m::test::test_pki pki;
    m::test::test_pki other;
    const auto bn = pki.issue("bn-1", "IP:10.0.0.5");
    std::string got;
    auto r = exchange(pki, bn, "https://10.0.0.5:8480/", other.ca_path(), &got);
    BOOST_TEST_REQUIRE(!r.has_value());
    BOOST_TEST(r.error().find("certificate") != std::string::npos, r.error());
    BOOST_TEST(got.empty());
    r = exchange(pki, bn, "https://10.0.0.6:8480/", pki.ca_path(), &got);
    BOOST_TEST_REQUIRE(!r.has_value());
    BOOST_TEST(r.error().find("IP address mismatch") != std::string::npos, r.error());
    BOOST_TEST(got.empty());
    r = exchange(pki, bn, "https://10.0.0.5:8480/", "/nonexistent/ca.pem", &got);
    BOOST_TEST(!r.has_value());
}

BOOST_AUTO_TEST_SUITE_END()

BOOST_AUTO_TEST_SUITE(discovery_steps)

BOOST_AUTO_TEST_CASE(the_provisioning_file_the_boot_node_serves_is_read) {
    m::boot_node_record bn;
    bn.id = "bn-1";
    bn.address = "10.0.0.5:8480";
    const auto file = m::discovery_provisioning_file("02:00:00:00:0a:01", bn);
    auto p = init::parse_discovery_provisioning(file);
    BOOST_TEST_REQUIRE(p.has_value(), (p ? "" : p.error()));
    BOOST_TEST(p->mac == "02:00:00:00:0a:01");
    BOOST_TEST(p->boot_node == "bn-1");
    BOOST_TEST(p->boot_url == "https://10.0.0.5:8480");
}

BOOST_AUTO_TEST_CASE(a_malformed_provisioning_file_is_refused) {
    const std::string ok =
        "kythira-metal-discovery 1\nmac 02:00:00:00:0a:01\nboot_node bn-1\n"
        "boot_url https://10.0.0.5:8480\n";
    BOOST_TEST(init::parse_discovery_provisioning(ok).has_value());
    for (const auto& bad : {
             std::string("kythira-metal-provisioning 1\nhost_id 1\n"),
             ok.substr(0, ok.size() - 1),
             ok + "mac 02:00:00:00:0a:02\n",
             ok + "shell /bin/sh\n",
             std::string("kythira-metal-discovery 1\nmac 02:00:00:00:0A:01\nboot_node bn-1\n"
                         "boot_url https://10.0.0.5:8480\n"),
             std::string("kythira-metal-discovery 1\nmac 02:00:00:00:0a:01\nboot_node bn-1\n"
                         "boot_url http://10.0.0.5:8480\n"),
             std::string("kythira-metal-discovery 1\nmac 02:00:00:00:0a:01\nboot_node bn-1\n"),
             std::string("kythira-metal-discovery 1\nmac\n"),
         }) {
        BOOST_TEST(!init::parse_discovery_provisioning(bad).has_value(), bad);
    }
}

BOOST_AUTO_TEST_CASE(the_file_is_measured_into_pcr_15) {
    scripted_tpm tpm;
    const std::string file = "kythira-metal-discovery 1\nmac 02:00:00:00:0a:01\n";
    auto d = init::measure_provisioning(tpm.transport(), file);
    BOOST_TEST_REQUIRE(d.ok());
    BOOST_TEST(*d == sha256(file));
    BOOST_TEST(tpm.pcrs[15] == m::provisioning_pcr_value(t2::bytes(file.begin(), file.end())));
}

BOOST_AUTO_TEST_CASE(a_report_is_retried_only_while_it_may_succeed) {
    m::discovery_report r;
    r.mac = "02:00:00:00:0a:01";
    r.macs = {r.mac};
    std::vector<std::chrono::seconds> slept;
    const init::sleeper sleep = [&](std::chrono::seconds s) { slept.push_back(s); };
    std::vector<t2::decoded<https::response>> answers;
    std::vector<std::string> urls;
    const init::sender send = [&](std::string_view url, const https::request& req) {
        urls.emplace_back(url);
        BOOST_TEST(m::decode_discovery_report(req.body).ok());
        auto a = answers.front();
        answers.erase(answers.begin());
        return a;
    };

    answers = {t2::failed("cannot connect"), https::response{503, "uplink down"},
               https::response{200, "{}"}};
    auto out = init::post_discovery(r, "https://10.0.0.5:8480", send, sleep);
    BOOST_TEST(out.accepted);
    BOOST_TEST(out.attempts == 3);
    BOOST_TEST(urls.front() == "https://10.0.0.5:8480/v1/discovery");
    BOOST_TEST((slept == std::vector<std::chrono::seconds>{std::chrono::seconds(2),
                                                           std::chrono::seconds(4)}));

    slept.clear();
    answers = {https::response{400, "macs does not list the booting interface"}};
    out = init::post_discovery(r, "https://10.0.0.5:8480", send, sleep);
    BOOST_TEST(!out.accepted);
    BOOST_TEST(out.attempts == 1);
    BOOST_TEST(out.status == 400);
    BOOST_TEST(slept.empty());

    answers.assign(init::discovery_attempts,
                   t2::decoded<https::response>(t2::failed("cannot connect")));
    out = init::post_discovery(r, "https://10.0.0.5:8480", send, sleep);
    BOOST_TEST(!out.accepted);
    BOOST_TEST(out.attempts == init::discovery_attempts);
    BOOST_TEST(out.status == 0);
    BOOST_TEST(slept.back() == std::chrono::seconds(32));
}

BOOST_AUTO_TEST_SUITE_END()

// Task 7c-3: what hull hands a service VM (AK hull task 12), and its
// heartbeat back.
BOOST_AUTO_TEST_SUITE(service_vm_frame)

namespace {

/// A frame as antikythera's encode_provisioning writes it.
auto frame(std::uint16_t version, std::uint64_t server, std::uint64_t epoch,
           std::optional<std::uint32_t> cell, const std::string& layout,
           const std::string& profile = std::string(32, '\x5A')) -> std::string {
    std::string out;
    auto le = [&](std::uint64_t v, int n) {
        for (int i = 0; i < n; ++i) {
            out.push_back(static_cast<char>((v >> (8 * i)) & 0xFFU));
        }
    };
    le(0x5650'4B41, 4);
    le(version, 2);
    le(1, 1);  // ethernet mailbox
    le(0, 1);
    le(server, 8);
    le(epoch, 8);
    le(77, 8);
    if (version == 2) {
        le(cell.value_or(0), 4);
        le(0, 4);
    } else if (version == 3 || version == 4) {
        le(cell.value_or(0), 4);
        le(layout.size(), 2);
        le(cell ? 1 : 0, 1);
        le(0, 1);
        if (version == 4) {
            out += profile;  // profile_sha256 at 0x28
        }
        out += layout;
    }
    return out;
}

const std::string layout =
    "service-vm khold cpus 8-10 mem 8192M drives S1,S2 net vf "
    "0000:41:00.0/3\n"
    "service-vm s3_storage cpus 11-12 mem 6144M drives S3,S4 net port "
    "0000:42:00.1\n";

}  // namespace

BOOST_AUTO_TEST_CASE(frames_decode_as_antikythera_writes_them) {
    auto f = init::decode_akpv_frame(frame(3, 7, 9, 4, layout));
    BOOST_TEST_REQUIRE(f.ok(), (f.ok() ? "" : f.error()));
    BOOST_TEST(f->version == 3);
    BOOST_TEST(f->mailbox == 1);
    BOOST_TEST(f->server_id == 7U);
    BOOST_TEST(f->boot_epoch == 9U);
    BOOST_TEST(f->sequence_floor == 77U);
    BOOST_TEST((f->cell_id == std::optional<std::uint32_t>{4}));
    BOOST_TEST(f->layout == layout);
    f = init::decode_akpv_frame(frame(3, 7, 9, std::nullopt, layout));
    BOOST_TEST_REQUIRE(f.ok());
    BOOST_TEST(!f->cell_id.has_value());
    f = init::decode_akpv_frame(frame(1, 7, 9, std::nullopt, ""));
    BOOST_TEST_REQUIRE(f.ok());
    BOOST_TEST(f->layout.empty());
    f = init::decode_akpv_frame(frame(2, 7, 9, 5, ""));
    BOOST_TEST_REQUIRE(f.ok());
    BOOST_TEST((f->cell_id == std::optional<std::uint32_t>{5}));
    BOOST_TEST(init::is_akpv_frame(frame(1, 7, 9, std::nullopt, "")));
    BOOST_TEST(!init::is_akpv_frame("kythira-metal-provisioning 1\n"));
}

BOOST_AUTO_TEST_CASE(a_frame_is_refused_unless_exact) {
    const auto good = frame(3, 7, 9, std::nullopt, layout);
    auto refused = [](const std::string& b, std::string_view why) {
        const auto f = init::decode_akpv_frame(b);
        BOOST_TEST(!f.ok());
        if (!f.ok()) {
            BOOST_TEST(f.error().find(why) != std::string::npos, f.error());
        }
    };
    refused(good.substr(0, good.size() - 1), "truncated");
    refused(good + "x", "after its end");
    refused(good.substr(0, 0x1F), "truncated");
    auto b = good;
    b[0] = 'X';
    refused(b, "magic");
    b = good;
    b[4] = 5;
    refused(b, "version 5");
    b = good;
    b[7] = 1;
    refused(b, "reserved");
    b = good;
    b[0x26] = 2;  // an unknown flag
    refused(b, "reserved");
    b = good;
    b[0x20] = 1;  // a cell with the flag clear
    refused(b, "reserved");
    b = good;
    b[6] = 2;
    refused(b, "mailbox");
    refused(frame(3, 0, 9, std::nullopt, layout), "no server");
    refused(frame(3, 7, 0, std::nullopt, layout), "no server");
    refused(frame(3, 7, 9, std::nullopt, "service-vm s3\x01\n"), "lines of text");
    refused(frame(3, 7, 9, std::nullopt, "service-vm s3"), "lines of text");
    refused(frame(3, 7, 9, std::nullopt, std::string(2049, 'a')), "2049 bytes");
    // Version 3 needs a layout; version 4 does not.
    refused(frame(3, 7, 9, std::nullopt, ""), "0 bytes (1 to 2048)");
}

// antikythera host-model-profiles: version 4 names the host's model
// profile at 0x28 and moves the layout to 0x48.
BOOST_AUTO_TEST_CASE(a_version_4_frame_names_its_model_profile) {
    const std::string digest(32, '\xAB');
    auto f = init::decode_akpv_frame(frame(4, 7, 9, 4, layout, digest));
    BOOST_TEST_REQUIRE(f.ok(), (f.ok() ? "" : f.error()));
    BOOST_TEST(f->version == 4);
    BOOST_TEST(f->profile_sha256 == digest);
    BOOST_TEST(f->layout == layout);
    BOOST_TEST((f->cell_id == std::optional<std::uint32_t>{4}));
    // No layout: a host with a profile and no service VMs.
    f = init::decode_akpv_frame(frame(4, 7, 9, std::nullopt, "", digest));
    BOOST_TEST_REQUIRE(f.ok(), (f.ok() ? "" : f.error()));
    BOOST_TEST(f->layout.empty());
    BOOST_TEST(f->profile_sha256 == digest);
    // Older versions carry none.
    f = init::decode_akpv_frame(frame(3, 7, 9, std::nullopt, layout));
    BOOST_TEST_REQUIRE(f.ok());
    BOOST_TEST(f->profile_sha256.empty());

    auto refused = [](const std::string& b, std::string_view why) {
        const auto r = init::decode_akpv_frame(b);
        BOOST_TEST(!r.ok());
        if (!r.ok()) {
            BOOST_TEST(r.error().find(why) != std::string::npos, r.error());
        }
    };
    const auto good = frame(4, 7, 9, std::nullopt, layout, digest);
    refused(good.substr(0, 0x47), "truncated");
    refused(good.substr(0, good.size() - 1), "truncated");
    refused(good + "x", "after its end");
    refused(frame(4, 7, 9, std::nullopt, layout, std::string(32, '\0')), "all-zero");
    refused(frame(4, 7, 9, std::nullopt, std::string(2049, 'a'), digest), "0 to 2048");
}

BOOST_AUTO_TEST_CASE(a_service_vm_takes_its_host_from_the_frame) {
    auto f = init::decode_akpv_frame(frame(3, 7, 9, std::nullopt, layout + "service-vm-mixed\n"));
    BOOST_TEST_REQUIRE(f.ok());
    auto p = init::service_vm_host_from_frame(*f, "https://boot.lan:8471");
    BOOST_TEST_REQUIRE(p.ok(), (p.ok() ? "" : p.error()));
    BOOST_TEST(p->host_id == 7U);
    BOOST_TEST(p->boot == 9U);
    BOOST_TEST(p->kind == "antikythera");
    BOOST_TEST(p->boot_url == "https://boot.lan:8471");
    BOOST_TEST(p->service_vm_lines.size() == 3U);
    auto line = init::service_vm_line(*p, "s3_storage");
    BOOST_TEST_REQUIRE(line.ok());
    BOOST_TEST(line->starts_with("service-vm s3_storage cpus 11-12"));

    BOOST_TEST(!init::service_vm_host_from_frame(*f, "").ok());
    BOOST_TEST(!init::service_vm_host_from_frame(*f, "http://boot.lan").ok());
    // khold's VM enrolls through helm: no boot node, but a bad one given
    // is still refused.
    auto k = init::service_vm_host_from_frame(*f, "", false);
    BOOST_TEST_REQUIRE(k.ok(), (k.ok() ? "" : k.error()));
    BOOST_TEST(k->host_id == 7U);
    BOOST_TEST(k->boot_url.empty());
    BOOST_TEST(init::service_vm_line(*k, "khold").ok());
    BOOST_TEST(!init::service_vm_host_from_frame(*f, "http://boot.lan", false).ok());
    auto none = init::decode_akpv_frame(frame(2, 7, 9, 5, ""));
    BOOST_TEST_REQUIRE(none.ok());
    auto r = init::service_vm_host_from_frame(*none, "https://boot.lan:8471");
    BOOST_TEST(!r.ok());

    BOOST_TEST(init::boot_url_from_cmdline(
                   "console=ttyS0 panic=10 ip=dhcp kythira.boot_url=https://b:8471\n") ==
               "https://b:8471");
    BOOST_TEST(init::boot_url_from_cmdline("console=ttyS0").empty());
    BOOST_TEST(init::boot_url_from_cmdline("kythira.boot_url=a kythira.boot_url=b") == "b");
}

BOOST_AUTO_TEST_CASE(the_heartbeat_goes_where_it_is_told_and_reconnects) {
    namespace hb = m::heartbeat;
    auto e = hb::parse_endpoint("vsock:2:2051");
    BOOST_TEST_REQUIRE(e.ok());
    BOOST_TEST((*e == hb::endpoint{}));
    e = hb::parse_endpoint("tcp:127.0.0.1:9");
    BOOST_TEST_REQUIRE(e.ok());
    BOOST_TEST(!e->vsock);
    BOOST_TEST(e->host == "127.0.0.1");
    for (const auto* bad :
         {"vsock:2", "udp:a:1", "tcp::1", "tcp:h:70000", "vsock:x:1", "tcp:h:0"}) {
        BOOST_TEST(!hb::parse_endpoint(bad).ok(), bad);
    }

    // A listener that takes the beats, goes away and comes back.
    const int ls = ::socket(AF_INET, SOCK_STREAM, 0);
    BOOST_TEST_REQUIRE(ls >= 0);
    const int one = 1;
    ::setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    sockaddr_in a{};
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    BOOST_TEST_REQUIRE(::bind(ls, reinterpret_cast<sockaddr*>(&a), sizeof a) == 0);
    socklen_t len = sizeof a;
    BOOST_TEST_REQUIRE(::getsockname(ls, reinterpret_cast<sockaddr*>(&a), &len) == 0);
    BOOST_TEST_REQUIRE(::listen(ls, 4) == 0);
    hb::beater b({.vsock = false, .cid = 0, .host = "127.0.0.1", .port = ntohs(a.sin_port)});
    BOOST_TEST(b.beat().empty());
    BOOST_TEST(b.beat().empty());
    int c = ::accept(ls, nullptr, nullptr);
    BOOST_TEST_REQUIRE(c >= 0);
    char got[4] = {};
    BOOST_TEST(::recv(c, got, 2, MSG_WAITALL) == 2);
    ::close(c);
    // The peer is gone: a beat or two fail, then one connects again.
    bool failed = false;
    for (int i = 0; i < 5 && !failed; ++i) {
        failed = !b.beat().empty();
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    BOOST_TEST(failed);
    BOOST_TEST(b.beat().empty());
    c = ::accept(ls, nullptr, nullptr);
    BOOST_TEST_REQUIRE(c >= 0);
    BOOST_TEST(::recv(c, got, 1, MSG_WAITALL) == 1);
    ::close(c);
    ::close(ls);
    BOOST_TEST(b.sent() >= 3U);
}

// A version 4 frame (a host booted with a model profile) gives its
// service VMs their host and lines as version 3 does.
BOOST_AUTO_TEST_CASE(a_service_vm_takes_its_host_from_a_version_4_frame) {
    auto f = init::decode_akpv_frame(frame(4, 7, 9, std::nullopt, layout));
    BOOST_TEST_REQUIRE(f.ok(), (f.ok() ? "" : f.error()));
    auto p = init::service_vm_host_from_frame(*f, "https://boot.lan:8471");
    BOOST_TEST_REQUIRE(p.ok(), (p.ok() ? "" : p.error()));
    BOOST_TEST(p->host_id == 7U);
    BOOST_TEST(init::service_vm_line(*p, "khold").ok());
    // With a profile but no layout, the host runs no service VMs.
    auto bare = init::decode_akpv_frame(frame(4, 7, 9, std::nullopt, ""));
    BOOST_TEST_REQUIRE(bare.ok());
    BOOST_TEST(!init::service_vm_host_from_frame(*bare, "https://boot.lan:8471").ok());
}

BOOST_AUTO_TEST_SUITE_END()

// ---- against swtpm -------------------------------------------------------------

BOOST_AUTO_TEST_SUITE(swtpm_suite, *boost::unit_test::disabled())

BOOST_AUTO_TEST_CASE(a_real_tpm_answers_every_command) {
    kythira::metal::testing::swtpm tpm;
    auto t = tpm.transport();
    auto ek = ht::endorsement_key(t);
    BOOST_TEST_REQUIRE(ek.ok(), (ek.ok() ? "" : ek.error()));
    BOOST_TEST(ek->has(m::ek_template_attributes));
    BOOST_TEST(ek->curve_id == t2::curve::nist_p256);
    BOOST_TEST(t2::credential_key_fault(*ek).empty());
    // The same template gives the same key: what discovery reports is
    // what enrollment will present.
    auto again = ht::endorsement_key(t);
    BOOST_TEST_REQUIRE(again.ok());
    BOOST_TEST(m::ek_hash(*again) == m::ek_hash(*ek));

    const std::string file = "kythira-metal-discovery 1\nmac 02:00:00:00:0a:01\n";
    auto d = init::measure_provisioning(t, file);
    BOOST_TEST_REQUIRE(d.ok(), (d.ok() ? "" : d.error()));
    auto pcr15 = ht::read_pcr(t, 15);
    BOOST_TEST_REQUIRE(pcr15.ok(), (pcr15.ok() ? "" : pcr15.error()));
    BOOST_TEST(*pcr15 == m::provisioning_pcr_value(t2::bytes(file.begin(), file.end())));
    auto pcr11 = ht::read_pcr(t, 11);
    BOOST_TEST_REQUIRE(pcr11.ok());
    BOOST_TEST(*pcr11 == t2::bytes(32, 0));
}

BOOST_AUTO_TEST_SUITE_END()
