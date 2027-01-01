// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// khold_testctl (.kiro/specs/khold-block-service/ tasks 11 and 13): the
// stand-in for antikythera's controller, ak-khold role and oar-blk
// initiator in test clusters and container runs.
//
//   keygen       an Ed25519 controller key: the seed to a file, the
//                public key ("ID:HEX" for KYTHIRA_KHOLD_CONTROLLER_KEYS)
//                to stdout
//   pki-ca       a throwaway storage CA
//   pki-issue    a certificate naming an antikythera server, with DNS and
//                IP SANs (IPs may be given as names, resolved here)
//   layout       a signed VolumeLayout per member, written where ak-khold
//                would put it (<out>/<server>/<volume>.vlay), plus one
//                copy for the initiator
//   load         an initiator: HELLO, writes of a known pattern, reads
//                back and compares, following REDIRECTs; exits non-zero on
//                a mismatch or when the cluster stops answering
//   bench        measurement rows (task 23)
//   controller   the controller library for one volume: placement,
//                attach, replacements of lost or drained servers (task 11),
//                and snapshots (task 27f): ops written where ak-khold
//                would put them, manifests assembled and lineages swept
//                in an S3 store; restores and clones of it (task 28d),
//                attached at the same initiator; with --metal-listen it
//                also serves metal's host link (task 33)
//   metal        metal's registry leader's calls to khold over that link:
//                join, refresh, drain (polled), absence (task 33)
//   s3           a stand-in S3 endpoint, in memory (s3_standin.hpp)
//   snapshot-check  reads a snapshot back from the store and checks it is
//                a point in time of what `load` wrote
//
// Every command prints what it did, one line, so a scenario's log reads as
// a transcript.

#include <kythira/khold/controller/controller.hpp>
#include <kythira/khold/controller/host_link.hpp>
#include <kythira/khold/gateway.hpp>
#include <kythira/khold/khold_proto.hpp>
#include <kythira/khold/node/dev_pki.hpp>
#include <kythira/khold/node/ed25519.hpp>
#if defined(KYTHIRA_KHOLD_HAS_OBJSTORE)
#include <kythira/khold/controller/snapshot_host.hpp>
#include <kythira/khold/node/snapshot_stores.hpp>

#include "objstore/image_manifest.hpp"
#endif

#include "s3_standin.hpp"

#if defined(KYTHIRA_KHOLD_TESTCTL_METAL) && KYTHIRA_KHOLD_TESTCTL_METAL
#include "metal_link.hpp"
#endif

#include <boost/asio.hpp>
#include <boost/asio/ssl.hpp>

#include <netdb.h>
#include <openssl/rand.h>
#include <sys/socket.h>

#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <set>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

namespace kn = kythira::khold::node;
namespace kh = kythira::khold;
namespace kc = kythira::khold::controller;
namespace proto = ak::proto;
namespace net = boost::asio;
namespace ssl = boost::asio::ssl;
using tcp = net::ip::tcp;
using namespace std::chrono_literals;

[[noreturn]] auto fail(const std::string& what) -> void {
    throw std::runtime_error(what);
}

// --name value pairs and repeated --name values.
class Args {
public:
    Args(int argc, char** argv, int from) {
        for (int i = from; i < argc; ++i) {
            std::string a = argv[i];
            if (!a.starts_with("--") || i + 1 >= argc) {
                fail("expected --name value, got '" + a + "'");
            }
            _v[a.substr(2)].emplace_back(argv[++i]);
        }
    }
    [[nodiscard]] auto all(const std::string& k) const -> std::vector<std::string> {
        const auto it = _v.find(k);
        return it == _v.end() ? std::vector<std::string>{} : it->second;
    }
    [[nodiscard]] auto get(const std::string& k) const -> std::string {
        const auto v = all(k);
        if (v.empty()) {
            fail("--" + k + " is required");
        }
        return v.back();
    }
    [[nodiscard]] auto get(const std::string& k, const std::string& d) const -> std::string {
        const auto v = all(k);
        return v.empty() ? d : v.back();
    }
    template<typename T> [[nodiscard]] auto num(const std::string& k) const -> T {
        return parse<T>(k, get(k));
    }
    template<typename T> [[nodiscard]] auto num(const std::string& k, T d) const -> T {
        const auto v = all(k);
        return v.empty() ? d : parse<T>(k, v.back());
    }
    template<typename T> static auto parse(const std::string& k, std::string_view s) -> T {
        T v{};
        int base = 10;
        if (s.starts_with("0x")) {
            s.remove_prefix(2);
            base = 16;
        }
        const auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), v, base);
        if (ec != std::errc{} || p != s.data() + s.size()) {
            fail("--" + k + ": '" + std::string(s) + "' is not a number");
        }
        return v;
    }

private:
    std::map<std::string, std::vector<std::string>> _v;
};

auto hex(std::span<const std::byte> b) -> std::string {
    static constexpr std::string_view digits = "0123456789abcdef";
    std::string s;
    for (const auto x : b) {
        s += digits[std::to_integer<unsigned>(x) >> 4U];
        s += digits[std::to_integer<unsigned>(x) & 0xFU];
    }
    return s;
}

auto read_text(const std::filesystem::path& p) -> std::string {
    std::ifstream in(p);
    if (!in) {
        fail("cannot read " + p.string());
    }
    std::stringstream ss;
    ss << in.rdbuf();
    return ss.str();
}

// Writes by temp file and rename, so a scanning reader never sees half.
auto write_atomic(const std::filesystem::path& p, std::span<const std::byte> bytes) -> void {
    const auto tmp = p.string() + ".tmp";
    {
        std::ofstream out(tmp, std::ios::binary | std::ios::trunc);
        out.write(reinterpret_cast<const char*>(bytes.data()),
                  static_cast<std::streamsize>(bytes.size()));
        if (!out) {
            fail("cannot write " + tmp);
        }
    }
    std::filesystem::rename(tmp, p);
}

// An address in text, or a name resolved here (IPv4 preferred, as
// container networks hand out).
auto resolve(const std::string& host) -> net::ip::address {
    boost::system::error_code ec;
    auto a = net::ip::make_address(host, ec);
    if (!ec) {
        return a;
    }
    addrinfo hints{};
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    if (::getaddrinfo(host.c_str(), nullptr, &hints, &res) != 0 || res == nullptr) {
        fail("cannot resolve '" + host + "'");
    }
    std::optional<net::ip::address> v4;
    std::optional<net::ip::address> v6;
    for (auto* r = res; r != nullptr; r = r->ai_next) {
        if (r->ai_family == AF_INET && !v4) {
            const auto* s = reinterpret_cast<const sockaddr_in*>(r->ai_addr);
            v4 = net::ip::address_v4(ntohl(s->sin_addr.s_addr));
        } else if (r->ai_family == AF_INET6 && !v6) {
            const auto* s = reinterpret_cast<const sockaddr_in6*>(r->ai_addr);
            net::ip::address_v6::bytes_type b{};
            std::memcpy(b.data(), &s->sin6_addr, b.size());
            v6 = net::ip::address_v6(b);
        }
    }
    ::freeaddrinfo(res);
    return v4 ? *v4 : *v6;
}

auto endpoint_of(const net::ip::address& a) -> proto::StorageEndpoint {
    const auto v6 = a.is_v4() ? net::ip::make_address_v6(net::ip::v4_mapped, a.to_v4()) : a.to_v6();
    proto::StorageEndpoint e{};
    const auto b = v6.to_bytes();
    for (std::size_t i = 0; i < e.size(); ++i) {
        e[i] = static_cast<std::byte>(b[i]);
    }
    return e;
}

auto address_of(const proto::StorageEndpoint& e) -> net::ip::address {
    net::ip::address_v6::bytes_type b{};
    for (std::size_t i = 0; i < b.size(); ++i) {
        b[i] = static_cast<unsigned char>(e[i]);
    }
    const net::ip::address_v6 a{b};
    if (a.is_v4_mapped()) {
        return net::ip::make_address_v4(net::ip::v4_mapped, a);
    }
    return a;
}

// ---- keygen, pki ----------------------------------------------------------

auto cmd_keygen(const Args& a) -> int {
    kn::Ed25519Seed seed{};
    if (RAND_bytes(reinterpret_cast<unsigned char*>(seed.data()), static_cast<int>(seed.size())) !=
        1) {
        fail("no randomness");
    }
    const kn::KeySigner signer{seed};
    const auto out = std::filesystem::path(a.get("out"));
    {
        std::ofstream f(out, std::ios::trunc);
        f << hex(seed) << "\n";
        if (!f) {
            fail("cannot write " + out.string());
        }
    }
    std::filesystem::permissions(
        out, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write);
    const auto pub = signer.public_key();
    std::cout << a.num<std::uint16_t>("id", 1) << ":" << hex(pub) << "\n";
    return 0;
}

auto load_seed(const std::filesystem::path& p) -> kn::Ed25519Seed {
    auto text = read_text(p);
    while (!text.empty() && (text.back() == '\n' || text.back() == ' ')) {
        text.pop_back();
    }
    kn::Ed25519Seed seed{};
    if (text.size() != seed.size() * 2) {
        fail(p.string() + " is not a 64-digit hex seed");
    }
    for (std::size_t i = 0; i < seed.size(); ++i) {
        const auto hi = kn::detail::hex_value(text[2 * i]);
        const auto lo = kn::detail::hex_value(text[(2 * i) + 1]);
        if (!hi || !lo) {
            fail(p.string() + " is not a 64-digit hex seed");
        }
        seed[i] = std::byte{static_cast<std::uint8_t>((*hi << 4U) | *lo)};
    }
    return seed;
}

auto cmd_pki_ca(const Args& a) -> int {
    kn::dev_pki::make_ca(a.get("dir"));
    std::cout << "pki-ca: " << a.get("dir") << "/ca.pem\n";
    return 0;
}

auto cmd_pki_issue(const Args& a) -> int {
    std::vector<std::string> ips;
    for (const auto& ip : a.all("ip")) {
        ips.push_back(resolve(ip).to_string());
    }
    if (ips.empty()) {
        ips = {"127.0.0.1", "::1"};
    }
    auto dns = a.all("dns");
    if (dns.empty()) {
        dns = {"localhost"};
    }
    const auto server = a.num<std::uint64_t>("server");
    kn::dev_pki::issue(a.get("dir"), a.get("name"), server, dns, ips);
    std::string list;
    for (const auto& ip : ips) {
        list += " " + ip;
    }
    std::cout << "pki-issue: " << a.get("name") << " server " << server << " ip" << list << "\n";
    return 0;
}

// ---- layout -----------------------------------------------------------------

// --member ID=HOST[:data|witness|learner]
auto parse_member(const std::string& s, std::uint16_t port) -> proto::LayoutMember {
    const auto eq = s.find('=');
    if (eq == std::string::npos) {
        fail("--member '" + s + "' is not ID=HOST[:KIND]");
    }
    proto::LayoutMember m;
    m.server_id = Args::parse<std::uint64_t>("member", std::string_view(s).substr(0, eq));
    auto rest = s.substr(eq + 1);
    m.kind = proto::MemberKind::data;
    if (const auto colon = rest.rfind(':'); colon != std::string::npos && rest.front() != '[') {
        const auto kind = rest.substr(colon + 1);
        rest.resize(colon);
        if (kind == "witness") {
            m.kind = proto::MemberKind::witness;
        } else if (kind == "learner") {
            m.kind = proto::MemberKind::learner;
        } else if (kind != "data") {
            fail("--member '" + s + "': kind '" + kind + "' is not data, witness or learner");
        }
    }
    m.endpoint = endpoint_of(resolve(rest));
    m.port = port;
    return m;
}

auto cmd_layout(const Args& a) -> int {
    const kn::KeySigner signer{load_seed(a.get("key"))};
    const auto port = a.num<std::uint16_t>("port", 7460);
    proto::VolumeLayout l;
    l.key_id = a.num<std::uint16_t>("key-id", 1);
    l.volume_id = a.num<std::uint64_t>("volume");
    l.epoch = a.num<std::uint64_t>("epoch", 1);
    l.lineage_id = a.num<std::uint64_t>("lineage", l.volume_id);
    l.capacity_blocks = a.num<std::uint64_t>("capacity-blocks");
    l.block_size = a.num<std::uint32_t>("block-size", proto::block_size_4096);
    l.stripe_unit = a.num<std::uint32_t>("stripe-unit", 1U << 20U);
    l.commit_rule = proto::CommitRule::all_in_sync;
    l.group_skew_pct = 100;
    l.qos = {a.num<std::uint32_t>("iops", 100000), a.num<std::uint32_t>("mibps", 1000),
             a.num<std::uint32_t>("iops", 100000), a.num<std::uint32_t>("mibps", 1000)};
    l.timings = {a.num<std::uint32_t>("member-deadline-ms", 1000),
                 a.num<std::uint32_t>("election-min-ms", 1000),
                 a.num<std::uint32_t>("resync-window-s", 900)};
    std::vector<proto::LayoutMember> members;
    for (const auto& m : a.all("member")) {
        members.push_back(parse_member(m, port));
    }
    if (members.empty()) {
        fail("--member is required");
    }
    std::ranges::sort(members, {}, &proto::LayoutMember::server_id);
    const auto width = a.num<std::size_t>("width", 1);
    const auto first = a.num<std::uint64_t>("first-group", l.volume_id << 6U);
    for (std::size_t g = 0; g < width; ++g) {
        l.groups.push_back({first + g, members});
    }
    for (const auto& s : a.all("gateway")) {  // ID=HOST: a split layout
        const auto m = parse_member(s, port);
        l.gateways.push_back({m.server_id, m.endpoint, m.port});
    }
    std::ranges::sort(l.gateways, {}, &proto::LayoutGateway::server_id);
    for (const auto& s : a.all("attach")) {  // ID=SERVER:GENERATION
        const auto eq = s.find('=');
        const auto colon = s.find(':', eq);
        if (eq == std::string::npos || colon == std::string::npos) {
            fail("--attach '" + s + "' is not ID=SERVER:GENERATION");
        }
        proto::VolumeAttachment at;
        at.attachment_id = Args::parse<std::uint64_t>("attach", s.substr(0, eq));
        at.server_id = Args::parse<std::uint64_t>("attach", s.substr(eq + 1, colon - eq - 1));
        at.generation = Args::parse<std::uint32_t>("attach", s.substr(colon + 1));
        at.mode = proto::AttachMode::rw;
        l.attachments.push_back(at);
    }
    std::ranges::sort(l.attachments, {}, &proto::VolumeAttachment::attachment_id);

    const std::filesystem::path out = a.get("out");
    char name[32];
    std::snprintf(name, sizeof name, "%016llx.vlay", static_cast<unsigned long long>(l.volume_id));
    auto write_for = [&](std::uint64_t server, const std::filesystem::path& p) {
        auto mine = l;
        mine.server_id = server;
        const auto frame = signer.sign_layout(mine);
        if (!frame) {
            fail("the layout does not encode (limits?)");
        }
        write_atomic(p, *frame);
    };
    std::vector<std::uint64_t> recipients;
    for (const auto& m : members) {
        recipients.push_back(m.server_id);
    }
    for (const auto& g : l.gateways) {
        recipients.push_back(g.server_id);
    }
    // Servers the layout no longer names but that held the volume (a
    // gateway dropped when a split layout goes back to co-located): helm
    // sends them the new layout too, so they learn they are out.
    for (const auto& s : a.all("notify")) {
        recipients.push_back(Args::parse<std::uint64_t>("notify", s));
    }
    for (const auto server : recipients) {
        const auto dir = out / std::to_string(server);
        std::filesystem::create_directories(dir);
        write_for(server, dir / name);
    }
    // The initiator's copy names the attached server (a layout must name
    // some server); it only reads the geometry and members from it.
    write_for(l.attachments.empty() ? members.front().server_id : l.attachments.front().server_id,
              out / "initiator.vlay");
    std::string who;
    for (const auto& m : members) {
        who += " " + std::to_string(m.server_id) + "@" + address_of(m.endpoint).to_string();
    }
    for (const auto& g : l.gateways) {
        who += " gateway " + std::to_string(g.server_id) + "@" + address_of(g.endpoint).to_string();
    }
    std::cout << "layout: volume " << l.volume_id << " epoch " << l.epoch << " width " << width
              << " members" << who << "\n";
    return 0;
}

// ---- controller ---------------------------------------------------------------

// The khold controller library (task 11) run for a container cluster: one
// volume on the storage servers it is given, placed, attached to the
// compute server (this process's initiator), and kept whole. It plays
// what the deployment around it would: decisions commit at once (one
// controller, no Raft group of its own), layouts are signed and written
// where ak-khold would put them, reports are read from each server's
// report directory with the capacity fields ak-khold's self-test would
// add, and operator commands arrive as files.
//
//   <out>/<server>/<volume>.vlay   each recipient's layout
//   <out>/initiator.vlay           the compute server's copy, for `load`
//   <out>/status                   one line, rewritten on every change:
//                                  "epoch E members A,B,C retiring N attached 0|1"
//   <reports>/<server>/*.rpt       read in name order, then deleted
//   <commands>/lost-<id>           declare server <id> lost
//   <commands>/drain-<id>          drain it
//   <commands>/undrain-<id>        take it back
//   <commands>/stop                exit 0
class TestTransport final : public kc::Transport {
public:
    TestTransport(const kn::KeySigner& signer, std::filesystem::path out, std::uint64_t volume,
                  std::uint64_t compute)
        : _signer{&signer}, _out{std::move(out)}, _volume{volume}, _compute{compute} {}

    auto propose(const kc::Decision& d) -> void override { _proposed.push_back(d); }
    auto send_layout(const proto::VolumeLayout& l) -> void override {
        const auto frame = _signer->sign_layout(l);
        if (!frame) {
            fail("a layout does not encode");
        }
        char name[32];
        std::snprintf(name, sizeof name, "%016llx.vlay",
                      static_cast<unsigned long long>(l.volume_id));
        const auto dir = _out / std::to_string(l.server_id);
        std::filesystem::create_directories(dir);
        write_atomic(dir / name, *frame);
        if (l.server_id == _compute) {
            // The first volume's at initiator.vlay, as before; restored
            // and cloned ones at initiator-<volume>.vlay.
            write_atomic(_out / (l.volume_id == _volume
                                     ? std::string("initiator.vlay")
                                     : "initiator-" + std::to_string(l.volume_id) + ".vlay"),
                         *frame);
        }
        std::cout << "controller: layout epoch " << l.epoch << " to " << l.server_id << "\n"
                  << std::flush;
    }
    auto send_volume_deleted(std::uint64_t server, std::uint64_t volume) -> void override {
        std::cout << "controller: volume " << volume << " deleted at " << server << "\n";
    }
    auto send_volume_key(const kc::KeyGrant& g) -> void override {
        std::cout << "controller: key for volume " << g.volume_id << " to " << g.server_id << "\n";
    }
    auto destroy_lineage_key(std::uint64_t lineage) -> void override {
        std::cout << "controller: lineage " << lineage << " key destroyed\n";
    }
    // Snapshot ops go where ak-khold would write them for the node:
    // <out>/<server>/ops/, named so that name order is send order across
    // restarts of this process (its start time, then a counter).
    auto send_volume_op(const proto::VolumeOp& op) -> void override {
        const auto frame = _signer->sign_volume_op(op);
        if (!frame) {
            fail("a volume op does not encode");
        }
        char name[48];
        std::snprintf(name, sizeof name, "%016llx-%08llx.vop",
                      static_cast<unsigned long long>(_started),
                      static_cast<unsigned long long>(++_ops));
        const auto dir = _out / std::to_string(op.server_id) / "ops";
        std::filesystem::create_directories(dir);
        write_atomic(dir / name, *frame);
    }
    auto assemble_manifest(const kc::AssembleRequest& r) -> void override {
        _assemble.push_back(r);
    }
    auto sweep_lineage(const kc::SweepRequest& r) -> void override { _sweep.push_back(r); }

    // The host's side of what the controller asked (snapshot_host.hpp),
    // answered at once, as a host with a worker would answer later.
    auto host(kc::Controller& c, kc::Time now) -> void {
#if defined(KYTHIRA_KHOLD_HAS_OBJSTORE)
        while (!_assemble.empty() || !_sweep.empty()) {
            const auto deadline = ak::objstore::ObjectStore::Clock::now() + 30s;
            if (!_assemble.empty()) {
                const auto r = _assemble.front();
                _assemble.pop_front();
                const auto* s = store(r.store_id);
                auto name =
                    s == nullptr
                        ? std::expected<proto::ManifestName, kc::AssembleError>{std::unexpected(
                              kc::AssembleError::store_failed)}
                        : kc::assemble_snapshot_manifest(*s->store, s->prefix, r, deadline);
                std::cout << "controller: snapshot " << r.snapshot_id << " manifest "
                          << (name ? hex(*name) : std::string("refused")) << "\n"
                          << std::flush;
                c.manifest_assembled(r.snapshot_id, r.cut_id, name, now);
                continue;
            }
            const auto r = _sweep.front();
            _sweep.pop_front();
            const auto* s = store(r.store_id);
            const bool ok =
                s != nullptr && kc::sweep_snapshot_lineage(*s->store, s->prefix, r, deadline);
            std::cout << "controller: lineage " << r.lineage_id << " swept, removed "
                      << r.remove.size() << " manifests, kept " << r.keep.size() << ": "
                      << (ok ? "ok" : "failed") << "\n"
                      << std::flush;
            c.lineage_swept(r.lineage_id, ok, now);
        }
#else
        (void)c;
        (void)now;
#endif
    }
#if defined(KYTHIRA_KHOLD_HAS_OBJSTORE)
    auto add_store(std::uint32_t id, kn::SnapshotStore s) -> void { _stores.add(id, std::move(s)); }
    [[nodiscard]] auto store(std::uint32_t id) const -> const kn::SnapshotStore* {
        return _stores.find(id);
    }
#endif

    // Commits what was proposed, including what committing proposes.
    auto commit(kc::Controller& c, kc::Time now) -> void {
        while (!_proposed.empty()) {
            auto d = std::move(_proposed.front());
            _proposed.pop_front();
            c.committed(d, now);
        }
    }

private:
    const kn::KeySigner* _signer;
    std::filesystem::path _out;
    std::uint64_t _volume;
    std::uint64_t _compute;
    std::deque<kc::Decision> _proposed;
    std::uint64_t _started{
        static_cast<std::uint64_t>(std::chrono::system_clock::now().time_since_epoch().count())};
    std::uint64_t _ops{0};
    std::deque<kc::AssembleRequest> _assemble;
    std::deque<kc::SweepRequest> _sweep;
#if defined(KYTHIRA_KHOLD_HAS_OBJSTORE)
    kn::SnapshotStores _stores;
#endif
};

auto state_name(kc::SnapshotState s) -> const char* {
    switch (s) {
        case kc::SnapshotState::queued:
            return "queued";
        case kc::SnapshotState::cutting:
            return "cutting";
        case kc::SnapshotState::uploading:
            return "uploading";
        case kc::SnapshotState::failing:
            return "failing";
        case kc::SnapshotState::failed:
            return "failed";
        case kc::SnapshotState::completed:
            return "completed";
        case kc::SnapshotState::deleting:
            return "deleting";
        case kc::SnapshotState::cloning:
            return "cloning";
    }
    return "?";
}

auto read_file(const std::filesystem::path& p) -> std::vector<std::byte> {
    std::ifstream in(p, std::ios::binary);
    std::vector<char> raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    std::vector<std::byte> b(raw.size());
    std::memcpy(b.data(), raw.data(), raw.size());
    return b;
}

auto cmd_controller(const Args& a) -> int {
    const kn::KeySigner signer{load_seed(a.get("key"))};
    const std::filesystem::path out = a.get("out");
    const std::filesystem::path reports = a.get("reports");
    const std::filesystem::path commands = a.get("commands");
    std::filesystem::create_directories(commands);
    const auto volume = a.num<std::uint64_t>("volume");
    const auto attach = a.get("attach");  // ATTACHMENT=SERVER
    const auto eq = attach.find('=');
    if (eq == std::string::npos) {
        fail("--attach '" + attach + "' is not ATTACHMENT=SERVER");
    }
    const auto attachment = Args::parse<std::uint64_t>("attach", attach.substr(0, eq));
    const auto compute = Args::parse<std::uint64_t>("attach", attach.substr(eq + 1));
    const auto link = a.num<std::uint32_t>("link-mbps", 25000);
    const auto drive_bytes = a.num<std::uint64_t>("drive-gib", 64) << 30U;
    const auto port = a.num<std::uint16_t>("port", 7460);
    const auto limit = std::chrono::seconds{a.num<std::uint32_t>("seconds", 1800)};

    kc::Inventory inv;
    std::vector<std::uint64_t> servers;
    for (const auto& s : a.all("server")) {  // ID=HOST
        const auto m = parse_member(s, port);
        kc::StorageServer srv;
        srv.server_id = m.server_id;
        srv.endpoint = m.endpoint;
        srv.port = port;
        srv.host_id = m.server_id;  // one container, one "host"
        srv.link_mbps = link;
        srv.drives.push_back({.index = 0,
                              .capacity_bytes = drive_bytes,
                              .read_iops = 400'000,
                              .write_iops = 200'000});
        if (!inv.set_server(srv)) {
            fail("--server " + s + ": that host already has a node");
        }
        servers.push_back(m.server_id);
    }
    kc::Options options;
    options.key_id = a.num<std::uint16_t>("key-id", 1);
    options.retry = kc::Time{500};
    // Ops and reports each cross a directory here, scanned on a period, so
    // a cut needs longer than the 100 ms a sideband would give it.
    options.cut_timeout = kc::Time{a.num<std::uint32_t>("cut-timeout-ms", 2000)};
    options.snapshot_store = a.num<std::uint32_t>("store-id", 1);
    TestTransport t{signer, out, volume, compute};
    const auto store_file = a.get("snapshot-store", "");
    if (!store_file.empty()) {
#if defined(KYTHIRA_KHOLD_HAS_OBJSTORE)
        auto s = kn::load_snapshot_store(store_file);
        if (!s) {
            fail("--snapshot-store: " + s.error());
        }
        t.add_store(options.snapshot_store, std::move(*s));
#else
        fail("--snapshot-store: built without the object store client");
#endif
    }
    kc::Controller c{t, inv, options};
    const auto t0 = std::chrono::steady_clock::now();
    auto now = [&] {
        return std::chrono::duration_cast<kc::Time>(std::chrono::steady_clock::now() - t0);
    };
    // The loop and metal's calls (connection threads) take turns.
    // Declared before the lock, so that on the way out the lock goes first
    // and the listener's stop() is not left joining a handler that waits
    // for it.
    std::mutex mu;
    kc::HostLink host_link{c, inv};
#if defined(KYTHIRA_KHOLD_TESTCTL_METAL) && KYTHIRA_KHOLD_TESTCTL_METAL
    std::unique_ptr<khold_testctl::MetalHostService> metal_service;
    std::unique_ptr<khold_testctl::MetalListener> metal_listener;
    if (const auto listen = a.num<std::uint16_t>("metal-listen", 0); listen != 0) {
        metal_service = std::make_unique<khold_testctl::MetalHostService>(
            mu, host_link, now, [&] { t.commit(c, now()); });
        kythira::https::server_config sc;
        sc.bind_address = "*";
        sc.port = listen;
        if (a.get("metal-plaintext", "0") == "1") {
            sc.insecure_plaintext = true;
        } else {
            sc.tls_cert_path = a.get("metal-cert");
            sc.tls_key_path = a.get("metal-key");
            sc.client_ca_path = a.get("metal-ca");
        }
        metal_listener = std::make_unique<khold_testctl::MetalListener>(sc, *metal_service);
        metal_listener->start();
        std::cout << "controller: metal host link on port " << metal_listener->port() << "\n"
                  << std::flush;
    }
#else
    if (a.num<std::uint16_t>("metal-listen", 0) != 0) {
        fail("--metal-listen: this build has no metal module");
    }
#endif
    std::unique_lock loop_lock(mu);

    kc::VolumeSpec spec;
    spec.volume_id = volume;
    spec.lineage_id = a.num<std::uint64_t>("lineage", volume);
    spec.capacity_blocks = a.num<std::uint64_t>("capacity-blocks");
    spec.stripe_unit = a.num<std::uint32_t>("stripe-unit", 1U << 20U);
    if (auto r = c.create_volume(spec, now()); !r) {
        fail(std::string("create_volume: ") + kc::to_string(r.error()));
    }
    t.commit(c, now());
    if (c.volume(volume) == nullptr) {
        fail(std::string("no placement: ") +
             (c.last_placement_error() ? kc::to_string(*c.last_placement_error()) : "?"));
    }
    bool attached = false;
    bool attach_asked = false;
    std::string last_status;
    std::string last_snapshots;
    std::set<std::uint64_t> asked;  // snapshot IDs a command named
    // Volumes a restore or clone command created (task 28d), each attached
    // at the same initiator as attachment `attachment + volume`, and the
    // status line written to <out>/status-<volume>.
    struct Made {
        bool attach_asked{false};
        bool attached{false};
        std::string last;
    };
    std::map<std::uint64_t, Made> made;
    const auto make_volume = [&](std::uint64_t id, const kc::VolumeSource& source) {
        kc::VolumeSpec v = spec;
        v.volume_id = id;
        v.source = source;
        auto r = c.create_volume(v, now());
        if (r) {
            made.emplace(id, Made{});
        }
        return r;
    };
    while (std::chrono::steady_clock::now() - t0 < limit) {
        // Reports, with what ak-khold's self-test adds to capacity.
        for (const auto id : servers) {
            const auto dir = reports / std::to_string(id);
            if (!std::filesystem::is_directory(dir)) {
                continue;
            }
            std::vector<std::filesystem::path> files;
            for (const auto& e : std::filesystem::directory_iterator(dir)) {
                if (e.path().extension() == ".rpt") {
                    files.push_back(e.path());
                }
            }
            std::ranges::sort(files);
            for (const auto& f : files) {
                auto r = proto::decode_report(read_file(f));
                std::filesystem::remove(f);
                if (!r) {
                    continue;
                }
                if (auto* cap = std::get_if<proto::Capacity>(&r->body)) {
                    cap->link_mbps = link;
                    for (auto& d : cap->drives) {
                        d.read_iops = d.read_iops != 0 ? d.read_iops : 400'000;
                        d.write_iops = d.write_iops != 0 ? d.write_iops : 200'000;
                    }
                }
                c.on_report(*r, now());
            }
        }
        // Operator commands.
        for (const auto& e : std::filesystem::directory_iterator(commands)) {
            const auto name = e.path().filename().string();
            if (name.starts_with(".")) {
                continue;  // being written; run.sh renames it into place
            }
            const auto body = read_file(e.path());
            std::filesystem::remove(e.path());
            if (name == "stop") {
                std::cout << "controller: stop\n";
                return 0;
            }
            const auto dash = name.find('-');
            if (dash == std::string::npos) {
                continue;
            }
            const auto id = Args::parse<std::uint64_t>("command", name.substr(dash + 1));
            const auto verb = name.substr(0, dash);
            std::expected<void, kc::Error> r;
            if (verb == "lost") {
                r = c.declare_lost(id, now());
            } else if (verb == "drain") {
                r = c.drain(id, now());
            } else if (verb == "undrain") {
                r = c.undrain(id, now());
            } else if (verb == "snapshot") {
                const kc::SnapshotSpec spec{.snapshot_id = id, .volume_id = volume};
                r = c.create_snapshots(std::span{&spec, 1}, now());
                if (r) {
                    asked.insert(id);
                }
            } else if (verb == "unsnapshot") {
                r = c.delete_snapshot(id, now());
            } else if (verb == "restore" || verb == "clone") {
                // restore-VOLUME holds "SNAPSHOT [fast]", clone-VOLUME
                // holds "SOURCE": the new volume's source. Its lineage is
                // the first volume's, so a restore reads with its key.
                std::istringstream in(
                    std::string(reinterpret_cast<const char*>(body.data()), body.size()));
                std::uint64_t from = 0;
                std::string flag;
                in >> from >> flag;
                kc::VolumeSource src;
                if (verb == "restore") {
                    src.kind = kc::VolumeSource::Kind::snapshot;
                    src.snapshot_id = from;
                    src.fast = flag == "fast";
                } else {
                    src.kind = kc::VolumeSource::Kind::clone;
                    src.source_volume = from;
                }
                r = make_volume(id, src);
            } else {
                continue;
            }
            std::cout << "controller: " << verb << " " << id << " "
                      << (r ? "accepted" : kc::to_string(r.error())) << "\n"
                      << std::flush;
        }
        t.commit(c, now());
        host_link.tick(now());
        t.commit(c, now());
        c.tick(now());
        t.commit(c, now());
        t.host(c, now());
        t.commit(c, now());
        // <out>/snapshots: "ID STATE MANIFEST" per snapshot, the manifest
        // in hex once completed ("-" before).
        {
            std::string snaps;
            for (const auto sid : asked) {
                const auto* sr = c.snapshot(sid);
                if (sr == nullptr) {
                    snaps += std::to_string(sid) + " gone -\n";
                    continue;
                }
                const bool named = sr->state == kc::SnapshotState::completed ||
                                   sr->state == kc::SnapshotState::deleting;
                snaps += std::to_string(sid) + " " + state_name(sr->state) + " " +
                         (named ? hex(sr->name) : std::string("-")) + "\n";
            }
            if (snaps != last_snapshots) {
                last_snapshots = snaps;
                write_atomic(out / "snapshots",
                             std::as_bytes(std::span{snaps.data(), snaps.size()}));
                std::cout << "controller: snapshots\n" << snaps << std::flush;
            }
        }
        if (!attach_asked) {
            if (auto g = c.attach(volume, attachment, compute, proto::AttachMode::rw, now())) {
                attach_asked = true;
                std::cout << "controller: attach " << attachment << " at " << compute
                          << " generation " << *g << "\n"
                          << std::flush;
                t.commit(c, now());
            }
        }
        attached = attached || c.attached(volume, attachment);
        for (auto& [id, m] : made) {
            if (!m.attach_asked) {
                if (auto g = c.attach(id, attachment + id, compute, proto::AttachMode::rw, now())) {
                    m.attach_asked = true;
                    std::cout << "controller: attach " << (attachment + id) << " to volume " << id
                              << " generation " << *g << "\n"
                              << std::flush;
                    t.commit(c, now());
                }
            }
            m.attached = m.attached || c.attached(id, attachment + id);
            const auto h = c.volume_health(id);
            const auto line = !h ? std::string("gone")
                                 : "attached " + std::string(m.attached ? "1" : "0") +
                                       " hydrated " + (h->hydrated ? "1" : "0") + " creating " +
                                       (h->creating ? "1" : "0") + " unhydrated " +
                                       std::to_string(h->unhydrated_chunks);
            if (line != m.last) {
                m.last = line;
                write_atomic(out / ("status-" + std::to_string(id)),
                             std::as_bytes(std::span{line.data(), line.size()}));
                std::cout << "controller: volume " << id << " " << line << "\n" << std::flush;
            }
        }
        // The status line run.sh waits on.
        const auto* rec = c.volume(volume);
        std::set<std::uint64_t> members;
        for (const auto& g : rec->layout.groups) {
            for (const auto& m : g.members) {
                members.insert(m.server_id);
            }
        }
        std::string list;
        for (const auto m : members) {
            list += (list.empty() ? "" : ",") + std::to_string(m);
        }
        const auto status = "epoch " + std::to_string(rec->layout.epoch) + " members " + list +
                            " retiring " + std::to_string(rec->retiring.size()) + " attached " +
                            (attached ? "1" : "0");
        if (status != last_status) {
            last_status = status;
            const auto bytes = std::as_bytes(std::span{status.data(), status.size()});
            write_atomic(out / "status", bytes);
            std::cout << "controller: " << status << "\n" << std::flush;
        }
        loop_lock.unlock();
        std::this_thread::sleep_for(50ms);
        loop_lock.lock();
    }
    fail("ran out of time");
}

#if defined(KYTHIRA_KHOLD_TESTCTL_METAL) && KYTHIRA_KHOLD_TESTCTL_METAL
// Plays metal's registry leader against `controller --metal-listen`: one
// call, or with --until a call repeated each second (as the service agent
// does on every pass) until the answer has that status. Exits 0 on the
// wanted answer, 3 on an unwanted refusal, 1 when time runs out.
auto cmd_metal(const Args& a) -> int {
    namespace km = kythira::metal;
    const auto url = a.get("url");
    kythira::mtls::client_config cc;
    cc.plaintext = url.starts_with("http://");
    if (!cc.plaintext) {
        cc.cert_path = a.get("cert");
        cc.key_path = a.get("key");
        cc.ca_path = a.get("ca");
    }
    cc.timeout = 10s;
    const kythira::mtls::client client{cc};
    const auto khold = khold_testctl::remote_khold(client, url);
    const auto call = a.get("call");
    km::service_host_view host;
    host.host_id = a.num<std::uint64_t>("host");
    host.cls = km::host_class::storage;
    host.role = km::host_role::khold;
    host.kind = km::host_kind::linux_host;
    host.rack = a.get("rack", "");
    host.spine = a.get("spine", "");
    host.power_domain = a.get("power-domain", "");
    const auto state_name = a.get("state", "in_service");
    const auto state = [&]() -> std::optional<km::host_state> {
        for (auto v = km::first_host_state; v <= km::last_host_state; ++v) {
            const auto st = static_cast<km::host_state>(v);
            if (km::to_string(st) == state_name) {
                return st;
            }
        }
        return std::nullopt;
    }();
    if (!state) {
        fail("--state '" + state_name + "' is not a metal host state");
    }
    host.state = *state;
    km::drain_request request;
    request.force = a.get("force", "0") == "1";
    const auto until = a.get("until", "");
    const auto limit = std::chrono::seconds{a.num<std::uint32_t>("seconds", 600)};
    const auto t0 = std::chrono::steady_clock::now();
    std::string last;
    while (true) {
        km::link_answer r;
        if (call == "join") {
            r = khold->join(host);
        } else if (call == "refresh") {
            r = khold->refresh(host);
        } else if (call == "drain") {
            r = khold->drain(host, request);
        } else if (call == "absence") {
            r = khold->absence(host, request);
        } else {
            fail("--call must be join, refresh, drain or absence");
        }
        std::string line = "metal: " + call + " host " + std::to_string(host.host_id) + " " +
                           std::string(km::to_string(r.status));
        if (!r.detail.empty()) {
            line += " (" + r.detail + ")";
        }
        for (const auto& d : r.degraded) {
            line += " degraded: " + d;
        }
        if (line != last) {
            last = line;
            std::cout << line << "\n" << std::flush;
        }
        if (until.empty() || km::to_string(r.status) == until) {
            return 0;
        }
        if (r.status == km::link_status::refused) {
            return 3;
        }
        if (std::chrono::steady_clock::now() - t0 >= limit) {
            std::cout << "metal: no '" << until << "' within " << limit.count() << " s\n";
            return 1;
        }
        std::this_thread::sleep_for(1s);
    }
}
#endif

// ---- load -------------------------------------------------------------------

auto read_layout(const std::filesystem::path& p) -> proto::VolumeLayout {
    std::ifstream in(p, std::ios::binary);
    std::vector<char> raw((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    std::vector<std::byte> b(raw.size());
    std::memcpy(b.data(), raw.data(), raw.size());
    auto l = proto::decode_volume_layout(b);
    if (!l) {
        fail(p.string() + " is not a VolumeLayout frame");
    }
    return *l;
}

// One TLS session to one server, opened with HELLO. Each step (connect,
// handshake, a request out, its answer back) must finish within
// `io_timeout`, like a real initiator's request timer: a server that took
// a request and never answered (a gateway told it is out, a node killed
// mid-request on a connection the kernel kept) otherwise held the load
// past every deadline. A step that times out throws; the caller drops
// the session and resends, as it does for any transport error.
inline constexpr auto io_timeout = std::chrono::seconds{15};

class Session {
public:
    Session(ssl::context& ctx, const tcp::endpoint& at) : _s{_ioc, ctx} {
        timed("connect", [&](auto done) { _s.next_layer().async_connect(at, done); });
        timed("handshake", [&](auto done) { _s.async_handshake(ssl::stream_base::client, done); });
    }
    // The answer. Its block data points into this session's buffer, so it
    // is good until the next call.
    auto call(const proto::HoldV2Frame& f) -> proto::HoldV2Frame {
        const auto bytes = proto::encode_hold_v2_frame(f);
        if (!bytes) {
            fail("a request does not encode");
        }
        send(*bytes);
        _in.resize(proto::hold_v2_header_size);
        receive(_in);
        const auto h = proto::decode_hold_v2_header(_in);
        if (!h) {
            fail("the server sent a bad header");
        }
        _in.resize(proto::hold_v2_header_size + h->payload_len);
        receive(std::span{_in}.subspan(proto::hold_v2_header_size));
        auto r = proto::decode_hold_v2_frame(_in);
        if (!r) {
            fail("the server sent a bad frame");
        }
        return *std::move(r);
    }

    // The same for hold wire version 1 (a gateway translating, task 14).
    auto call1(const proto::HoldFrame& f) -> proto::HoldFrame {
        const auto bytes = proto::encode_hold_frame(f);
        if (!bytes) {
            fail("a version 1 request does not encode");
        }
        send(*bytes);
        _in.resize(proto::hold_header_size);
        receive(_in);
        const auto h = proto::decode_hold_header(_in);
        if (!h) {
            fail("the server sent a bad version 1 header");
        }
        _in.resize(proto::hold_header_size + h->payload_len);
        receive(std::span{_in}.subspan(proto::hold_header_size));
        auto r = proto::decode_hold_frame(_in);
        if (!r) {
            fail("the server sent a bad version 1 frame");
        }
        return *std::move(r);
    }

private:
    auto send(std::span<const std::byte> bytes) -> void {
        timed("send", [&](auto done) { net::async_write(_s, net::buffer(bytes), done); });
    }
    auto receive(std::span<std::byte> into) -> void {
        timed("answer", [&](auto done) { net::async_read(_s, net::buffer(into), done); });
    }

    // Runs one asynchronous step to completion or to io_timeout. On a
    // timeout the socket is closed and the aborted handler is run before
    // returning, since it writes to this frame.
    template<typename Start> auto timed(const char* what, Start start) -> void {
        std::optional<boost::system::error_code> result;
        start([&result](const boost::system::error_code& ec, auto&&...) { result = ec; });
        _ioc.restart();
        const auto until = std::chrono::steady_clock::now() + io_timeout;
        while (!result) {
            const auto now = std::chrono::steady_clock::now();
            if (now >= until) {
                break;
            }
            _ioc.run_one_for(until - now);
        }
        if (!result) {
            boost::system::error_code ignored;
            _s.next_layer().close(ignored);
            while (!result) {
                _ioc.restart();
                _ioc.run_one();
            }
            throw std::runtime_error(std::string{what} + ": no progress within " +
                                     std::to_string(io_timeout.count()) + " s");
        }
        if (*result) {
            throw boost::system::system_error(*result);
        }
    }

    net::io_context _ioc;
    ssl::stream<tcp::socket> _s;
    std::vector<std::byte> _in;
};

struct LoadOptions {
    std::uint64_t attachment{0};
    std::uint32_t generation{0};
    std::uint64_t blocks{0};     // blocks of the volume the load covers
    std::uint32_t io_blocks{8};  // blocks per request
    std::uint32_t rounds{1};     // full write + read passes
    std::uint32_t threads{4};
    std::chrono::seconds op_deadline{60};
    // Hold wire version: 2 (parts to leaders or gateways) or 1 (whole
    // requests to a gateway that translates; the layout must name one).
    unsigned wire{2};
};

struct Stats {
    std::atomic<std::uint64_t> writes{0};
    std::atomic<std::uint64_t> reads{0};
    std::atomic<std::uint64_t> redirects{0};
    std::atomic<std::uint64_t> retries{0};
    std::atomic<std::uint64_t> mismatches{0};
    std::atomic<std::uint64_t> layout_moves{0};  // newer epochs followed, summed over workers
};

// One worker's sessions and its walk over a slice of the volume.
class Initiator {
public:
    Initiator(std::filesystem::path layout_file, ssl::context& ctx, const LoadOptions& o, Stats& st)
        : _file{std::move(layout_file)}, _l{read_layout(_file)}, _ctx{&ctx}, _o{o}, _st{&st} {
        route();
    }

    // Sends one part to the group's leader, following redirects and
    // retrying the statuses that say "shortly".
    auto part(proto::HoldV2Opcode op, const kh::StripePart& p, std::span<const std::byte> data)
        -> std::vector<std::byte> {
        using S = proto::HoldV2Status;
        const auto deadline = std::chrono::steady_clock::now() + _o.op_deadline;
        std::string last = "no answer";
        while (std::chrono::steady_clock::now() < deadline) {
            const auto server = leader_for(p.group_id);
            proto::HoldV2Frame f;
            f.header.opcode = op;
            f.header.request_id = ++_request;
            f.header.volume_id = _l.volume_id;
            f.header.epoch = _l.epoch;
            f.header.attachment_id = _o.attachment;
            f.header.generation = _o.generation;
            f.header.blocks = p.blocks;
            f.header.lba = p.lba;
            f.header.group_id = p.group_id;
            std::vector<std::byte> crcs;
            if (op == proto::HoldV2Opcode::write) {
                for (std::uint32_t b = 0; b < p.blocks; ++b) {
                    const auto c =
                        ak::crc32c::of(data.subspan(std::size_t{b} * _l.block_size, _l.block_size));
                    for (unsigned i = 0; i < 4; ++i) {
                        crcs.push_back(std::byte{static_cast<std::uint8_t>(c >> (8U * i))});
                    }
                }
                f.payload = proto::BlockData{_l.block_size, crcs, data};
            }
            proto::HoldV2Frame r;
            try {
                r = session(server).call(f);
            } catch (const std::exception& e) {
                last = "server " + std::to_string(server) + ": " + e.what();
                _sessions.erase(server);
                next_guess(p.group_id);
                refresh();  // a gateway the controller dropped stops answering
                pause();
                continue;
            }
            const auto status = r.header.status;
            if (status == S::ok) {
                if (const auto* d = std::get_if<proto::BlockData>(&r.payload)) {
                    return {d->data.begin(), d->data.end()};
                }
                return {};
            }
            last = "server " + std::to_string(server) + " status " +
                   std::to_string(static_cast<unsigned>(status));
            if (const auto* red = std::get_if<proto::HoldV2Redirect>(&r.payload);
                red != nullptr && red->leader_server != 0 && _where.contains(red->leader_server)) {
                ++_st->redirects;
                _leader[p.group_id] = red->leader_server;
                continue;
            }
            ++_st->retries;
            if (status == S::stale_epoch || status == S::unknown_group) {
                // The volume moved to another layout (task 15: between
                // co-located and split): the helm's copy is the newest.
                refresh();
                if (status == S::unknown_group) {
                    next_guess(p.group_id);  // or this server left the group
                }
            } else if (status == S::not_leader) {
                next_guess(p.group_id);
            } else if (status != S::repairing && status != S::throttled &&
                       status != S::io_suspended) {
                fail("group " + std::to_string(p.group_id) + " lba " + std::to_string(p.lba) +
                     ": " + last);
            }
            pause();
        }
        fail("group " + std::to_string(p.group_id) + " lba " + std::to_string(p.lba) +
             ": no answer within the deadline (" + last + ")");
    }

    auto request(proto::HoldV2Opcode op, std::uint64_t lba, std::uint32_t blocks,
                 std::span<const std::byte> data) -> std::vector<std::byte> {
        if (_o.wire == 1) {
            return request_v1(static_cast<proto::HoldOpcode>(static_cast<std::uint8_t>(op)), lba,
                              blocks, data);
        }
        const auto parts = kh::split_at_stripe_units(_l, lba, blocks);
        if (!parts) {
            fail("cannot split lba " + std::to_string(lba));
        }
        std::vector<std::byte> out(
            op == proto::HoldV2Opcode::read ? std::size_t{blocks} * _l.block_size : 0);
        for (const auto& p : *parts) {
            const auto off = std::size_t{p.first} * _l.block_size;
            const auto len = std::size_t{p.blocks} * _l.block_size;
            auto got = part(op, p,
                            op == proto::HoldV2Opcode::write ? data.subspan(off, len)
                                                             : std::span<const std::byte>{});
            if (op == proto::HoldV2Opcode::read) {
                if (got.size() != len) {
                    fail("a read of lba " + std::to_string(p.lba) + " returned " +
                         std::to_string(got.size()) + " bytes");
                }
                std::ranges::copy(got, out.begin() + static_cast<std::ptrdiff_t>(off));
            }
        }
        return out;
    }

    // A whole volume-relative request to a gateway, version 1: one
    // endpoint, no redirects; io_suspended and throttled mean "again
    // shortly", a failed connection moves to the next gateway. So does
    // stale_epoch while the newest layout names this attachment at our
    // generation: the gateway has not applied that layout yet. Against an
    // older generation it is final, as fencing should be.
    auto request_v1(proto::HoldOpcode op, std::uint64_t lba, std::uint32_t blocks,
                    std::span<const std::byte> data) -> std::vector<std::byte> {
        using S = proto::HoldStatus;
        if (_l.gateways.empty()) {
            fail("--wire 1 needs a layout that names a gateway");
        }
        const auto deadline = std::chrono::steady_clock::now() + _o.op_deadline;
        std::string last = "no answer";
        std::vector<std::byte> crcs;
        if (op == proto::HoldOpcode::write) {
            for (std::uint32_t b = 0; b < blocks; ++b) {
                const auto c =
                    ak::crc32c::of(data.subspan(std::size_t{b} * _l.block_size, _l.block_size));
                for (unsigned i = 0; i < 4; ++i) {
                    crcs.push_back(std::byte{static_cast<std::uint8_t>(c >> (8U * i))});
                }
            }
        }
        while (std::chrono::steady_clock::now() < deadline) {
            const auto server = leader_for(0);
            proto::HoldFrame f;
            f.header.opcode = op;
            f.header.request_id = ++_request;
            f.header.volume_id = _l.volume_id;
            f.header.epoch = v1_epoch;
            f.header.attachment_id = _o.attachment;
            f.header.generation = _o.generation;
            f.header.blocks = blocks;
            f.header.lba = lba;
            if (op == proto::HoldOpcode::write) {
                f.payload = proto::BlockData{_l.block_size, crcs, data};
            }
            proto::HoldFrame r;
            try {
                r = session(server).call1(f);
            } catch (const std::exception& e) {
                last = "gateway " + std::to_string(server) + ": " + e.what();
                _sessions.erase(server);
                next_guess(0);
                pause();
                continue;
            }
            if (r.header.status == S::ok) {
                if (const auto* d = std::get_if<proto::BlockData>(&r.payload)) {
                    return {d->data.begin(), d->data.end()};
                }
                return {};
            }
            last = "gateway " + std::to_string(server) + " status " +
                   std::to_string(static_cast<unsigned>(r.header.status));
            if (r.header.status == S::stale_epoch) {
                refresh();
                if (!current_generation()) {
                    fail("lba " + std::to_string(lba) + ": " + last);
                }
            } else if (r.header.status != S::io_suspended && r.header.status != S::throttled) {
                fail("lba " + std::to_string(lba) + ": " + last);
            }
            ++_st->retries;
            pause();
        }
        fail("lba " + std::to_string(lba) + ": no answer within the deadline (" + last + ")");
    }

private:
    // Whether the layout attaches us at the generation we send.
    [[nodiscard]] auto current_generation() const -> bool {
        return std::ranges::any_of(_l.attachments, [&](const proto::VolumeAttachment& a) {
            return a.attachment_id == _o.attachment && a.generation == _o.generation;
        });
    }

    // Where requests go: a split layout's gateways only, which answer "no
    // leader known" rather than redirect (Requirement 14.3), else the
    // data members.
    auto route() -> void {
        _where.clear();
        for (const auto& g : _l.gateways) {
            _where[g.server_id] = {address_of(g.endpoint), g.port};
        }
        for (const auto& g : _where.empty() ? _l.groups : std::vector<proto::StripeGroup>{}) {
            for (const auto& m : g.members) {
                if (m.kind == proto::MemberKind::data) {
                    _where[m.server_id] = {address_of(m.endpoint), m.port};
                }
            }
        }
    }

    // Plays the helm: re-reads the layout file, and on a newer epoch
    // moves every session there (the stripe geometry never changes).
    auto refresh() -> void {
        auto next = read_layout(_file);
        if (next.epoch <= _l.epoch) {
            return;
        }
        _l = std::move(next);
        _sessions.clear();
        _leader.clear();
        route();
        ++_st->layout_moves;
    }

    // A version 1 initiator's epoch is its own (hold-side); the gateway
    // echoes it and fences by attachment generation instead.
    static constexpr std::uint64_t v1_epoch = 1;

    // Where a group's parts may go: the gateways of a split layout, else
    // the group's own data members (groups placed by the controller do
    // not all have the same members).
    [[nodiscard]] auto candidates(std::uint64_t group) const -> std::vector<std::uint64_t> {
        std::vector<std::uint64_t> out;
        if (!_l.gateways.empty()) {
            for (const auto& g : _l.gateways) {
                out.push_back(g.server_id);
            }
        } else {
            for (const auto& g : _l.groups) {
                if (g.group_id != group) {
                    continue;
                }
                for (const auto& m : g.members) {
                    if (m.kind == proto::MemberKind::data) {
                        out.push_back(m.server_id);
                    }
                }
            }
        }
        std::ranges::sort(out);
        if (out.empty()) {
            out.push_back(_where.begin()->first);
        }
        return out;
    }
    auto leader_for(std::uint64_t group) -> std::uint64_t {
        auto& l = _leader[group];
        if (l == 0) {
            l = candidates(group).front();
        }
        return l;
    }
    auto next_guess(std::uint64_t group) -> void {
        const auto c = candidates(group);
        const auto it = std::ranges::upper_bound(c, leader_for(group));
        _leader[group] = it == c.end() ? c.front() : *it;
    }
    static auto pause() -> void { std::this_thread::sleep_for(200ms); }

    auto session(std::uint64_t server) -> Session& {
        auto& s = _sessions[server];
        if (!s) {
            const auto& [addr, port] = _where.at(server);
            auto fresh = std::make_unique<Session>(*_ctx, tcp::endpoint{addr, port});
            if (_o.wire == 1) {
                proto::HoldFrame hello;
                hello.header.opcode = proto::HoldOpcode::hello;
                hello.header.request_id = ++_request;
                hello.header.volume_id = _l.volume_id;
                hello.header.epoch = v1_epoch;
                hello.header.attachment_id = _o.attachment;
                hello.header.generation = _o.generation;
                hello.payload = proto::HoldHello{proto::HoldPeerRole::initiator, 0};
                const auto r = fresh->call1(hello);
                if (r.header.status != proto::HoldStatus::ok) {
                    fail("version 1 HELLO refused by gateway " + std::to_string(server) +
                         ": status " + std::to_string(static_cast<unsigned>(r.header.status)));
                }
                s = std::move(fresh);
                return *s;
            }
            proto::HoldV2Frame hello;
            hello.header.opcode = proto::HoldV2Opcode::hello;
            hello.header.request_id = ++_request;
            hello.header.volume_id = _l.volume_id;
            hello.header.epoch = _l.epoch;
            hello.header.attachment_id = _o.attachment;
            hello.header.generation = _o.generation;
            hello.payload = proto::HoldV2Hello{proto::HoldV2Role::initiator};
            const auto r = fresh->call(hello);
            if (r.header.status != proto::HoldV2Status::ok) {
                fail("HELLO refused by server " + std::to_string(server) + ": status " +
                     std::to_string(static_cast<unsigned>(r.header.status)));
            }
            s = std::move(fresh);
        }
        return *s;
    }

    std::filesystem::path _file;
    proto::VolumeLayout _l;
    ssl::context* _ctx;
    LoadOptions _o;
    Stats* _st;
    std::map<std::uint64_t, std::pair<net::ip::address, std::uint16_t>> _where;
    std::map<std::uint64_t, std::unique_ptr<Session>> _sessions;
    std::map<std::uint64_t, std::uint64_t> _leader;
    std::uint64_t _request{0};
};

// The content of block `lba` in pass `round`: recognisable in a dump.
auto fill(std::span<std::byte> block, std::uint64_t lba, std::uint32_t round) -> void {
    std::mt19937_64 rng{(lba * 0x9E3779B97F4A7C15ULL) ^ round};
    for (std::size_t i = 0; i + 8 <= block.size(); i += 8) {
        const auto v = rng();
        std::memcpy(block.data() + i, &v, 8);
    }
    std::memcpy(block.data(), &lba, sizeof lba);
    const std::uint64_t r = round;
    std::memcpy(block.data() + 8, &r, sizeof r);  // snapshot-check reads it back
}

auto cmd_load(const Args& a) -> int {
    const auto l = read_layout(a.get("layout"));
    ssl::context ctx{ssl::context::tls_client};
    SSL_CTX_set_min_proto_version(ctx.native_handle(), TLS1_3_VERSION);
    ctx.load_verify_file(a.get("ca"));
    ctx.use_certificate_chain_file(a.get("cert"));
    ctx.use_private_key_file(a.get("key"), ssl::context::pem);
    ctx.set_verify_mode(ssl::verify_peer);
    LoadOptions o;
    o.attachment = a.num<std::uint64_t>("attachment");
    o.generation = a.num<std::uint32_t>("generation");
    o.blocks = std::min(a.num<std::uint64_t>("blocks", 4096), l.capacity_blocks);
    o.io_blocks = a.num<std::uint32_t>("io-blocks", 8);
    o.rounds = a.num<std::uint32_t>("rounds", 1);
    o.threads = std::max<std::uint32_t>(1, a.num<std::uint32_t>("threads", 4));
    o.op_deadline = std::chrono::seconds{a.num<std::uint32_t>("op-deadline-s", 60)};
    o.wire = a.num<unsigned>("wire", 2);
    if (o.wire != 1 && o.wire != 2) {
        fail("--wire is 1 or 2");
    }
    const bool verify_only = a.get("mode", "write-read") == "read";

    Stats st;
    std::mutex err_mu;
    std::string error;
    const auto start = std::chrono::steady_clock::now();
    const std::uint64_t slice = (o.blocks + o.threads - 1) / o.threads;
    std::vector<std::thread> workers;
    for (std::uint32_t t = 0; t < o.threads; ++t) {
        workers.emplace_back([&, t] {
            try {
                Initiator ini{a.get("layout"), ctx, o, st};
                const auto from = std::uint64_t{t} * slice;
                const auto to = std::min(o.blocks, from + slice);
                for (std::uint32_t round = 1; round <= o.rounds; ++round) {
                    const auto pattern = verify_only ? o.rounds : round;
                    for (auto lba = from; lba < to && !verify_only; lba += o.io_blocks) {
                        const auto n = static_cast<std::uint32_t>(
                            std::min<std::uint64_t>(o.io_blocks, to - lba));
                        std::vector<std::byte> data(std::size_t{n} * l.block_size);
                        for (std::uint32_t b = 0; b < n; ++b) {
                            fill(std::span(data).subspan(std::size_t{b} * l.block_size,
                                                         l.block_size),
                                 lba + b, pattern);
                        }
                        ini.request(proto::HoldV2Opcode::write, lba, n, data);
                        st.writes += n;
                    }
                    for (auto lba = from; lba < to; lba += o.io_blocks) {
                        const auto n = static_cast<std::uint32_t>(
                            std::min<std::uint64_t>(o.io_blocks, to - lba));
                        const auto got = ini.request(proto::HoldV2Opcode::read, lba, n, {});
                        std::vector<std::byte> want(l.block_size);
                        for (std::uint32_t b = 0; b < n; ++b) {
                            fill(want, lba + b, pattern);
                            if (!std::equal(want.begin(), want.end(),
                                            got.begin() + static_cast<std::ptrdiff_t>(
                                                              std::size_t{b} * l.block_size))) {
                                if (++st.mismatches <= 5) {
                                    const std::lock_guard lock{err_mu};
                                    // A block's first 8 bytes are its LBA, so a
                                    // misplaced block names where it came from.
                                    std::uint64_t holds = 0;
                                    std::memcpy(&holds,
                                                got.data() + (std::size_t{b} * l.block_size),
                                                sizeof holds);
                                    const auto diff = std::ranges::mismatch(
                                        want, std::span(got).subspan(std::size_t{b} * l.block_size,
                                                                     l.block_size));
                                    std::cerr << "load: block " << (lba + b)
                                              << " does not hold pass " << pattern
                                              << " (starts with lba " << holds
                                              << ", first difference at byte "
                                              << (diff.in1 - want.begin()) << ")\n";
                                }
                            }
                        }
                        st.reads += n;
                    }
                    if (verify_only) {
                        break;
                    }
                }
            } catch (const std::exception& e) {
                const std::lock_guard lock{err_mu};
                if (error.empty()) {
                    error = e.what();
                }
            }
        });
    }
    for (auto& w : workers) {
        w.join();
    }
    const auto secs =
        std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    std::cout << "load: volume " << l.volume_id << " (wire " << o.wire << ") wrote " << st.writes
              << " read " << st.reads << " blocks in " << secs << " s, redirects " << st.redirects
              << ", retries " << st.retries << ", layout moves " << st.layout_moves
              << ", mismatches " << st.mismatches << "\n";
    if (!error.empty()) {
        std::cerr << "load: FAILED: " << error << "\n";
        return 1;
    }
    return st.mismatches == 0 ? 0 : 1;
}

// ---- bench ------------------------------------------------------------------

// Measurement rows (task 23, Requirement 20.6): `qd` workers, each one
// request outstanding, for `seconds` after a short warm-up; random
// patterns pick aligned offsets in the first `blocks`, sequential ones
// walk them. One markdown row on stdout:
//   | label | pattern | io KiB | qd | IOPS | MiB/s | p50 us | p99 us |
auto cmd_bench(const Args& a) -> int {
    const auto l = read_layout(a.get("layout"));
    ssl::context ctx{ssl::context::tls_client};
    SSL_CTX_set_min_proto_version(ctx.native_handle(), TLS1_3_VERSION);
    ctx.load_verify_file(a.get("ca"));
    ctx.use_certificate_chain_file(a.get("cert"));
    ctx.use_private_key_file(a.get("key"), ssl::context::pem);
    ctx.set_verify_mode(ssl::verify_peer);
    LoadOptions o;
    o.attachment = a.num<std::uint64_t>("attachment");
    o.generation = a.num<std::uint32_t>("generation");
    o.blocks = std::min(a.num<std::uint64_t>("blocks", 16384), l.capacity_blocks);
    o.io_blocks = std::max<std::uint32_t>(1, a.num<std::uint32_t>("io-blocks", 1));
    o.op_deadline = std::chrono::seconds{a.num<std::uint32_t>("op-deadline-s", 30)};
    const auto qd = std::max<std::uint32_t>(1, a.num<std::uint32_t>("qd", 1));
    const auto seconds = std::chrono::milliseconds{a.num<std::uint32_t>("seconds", 10) * 1000U};
    const auto warmup = std::chrono::milliseconds{a.num<std::uint32_t>("warmup-ms", 1000)};
    const auto pattern = a.get("pattern", "randread");
    const bool write = pattern == "randwrite" || pattern == "seqwrite";
    const bool random = pattern == "randread" || pattern == "randwrite";
    if (!write && !random && pattern != "seqread") {
        fail("--pattern is randread, randwrite, seqread or seqwrite");
    }
    const auto label = a.get("label", "khold");
    const std::uint64_t slots = std::max<std::uint64_t>(1, o.blocks / o.io_blocks);

    std::mutex mu;
    std::vector<std::uint32_t> latencies;  // microseconds, measured window only
    std::string error;
    std::atomic<std::uint64_t> next_slot{0};
    const auto start = std::chrono::steady_clock::now();
    const auto measure_from = start + warmup;
    const auto stop = measure_from + seconds;
    std::vector<std::thread> workers;
    for (std::uint32_t t = 0; t < qd; ++t) {
        workers.emplace_back([&, t] {
            try {
                Stats st;
                Initiator ini{a.get("layout"), ctx, o, st};
                std::mt19937_64 rng{0x6B686F6CULL + t};
                std::uniform_int_distribution<std::uint64_t> pick(0, slots - 1);
                std::vector<std::byte> data(std::size_t{o.io_blocks} * l.block_size);
                std::vector<std::uint32_t> mine;
                for (;;) {
                    const auto now = std::chrono::steady_clock::now();
                    if (now >= stop) {
                        break;
                    }
                    const auto slot = random ? pick(rng) : next_slot++ % slots;
                    const auto lba = slot * o.io_blocks;
                    if (write) {
                        for (std::uint32_t b = 0; b < o.io_blocks; ++b) {
                            fill(std::span(data).subspan(std::size_t{b} * l.block_size,
                                                         l.block_size),
                                 lba + b, 1);
                        }
                    }
                    const auto t0 = std::chrono::steady_clock::now();
                    (void)ini.request(
                        write ? proto::HoldV2Opcode::write : proto::HoldV2Opcode::read, lba,
                        o.io_blocks, data);
                    const auto t1 = std::chrono::steady_clock::now();
                    if (t0 >= measure_from && t1 <= stop) {
                        mine.push_back(static_cast<std::uint32_t>(
                            std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0)
                                .count()));
                    }
                }
                const std::lock_guard lock{mu};
                latencies.insert(latencies.end(), mine.begin(), mine.end());
            } catch (const std::exception& e) {
                const std::lock_guard lock{mu};
                if (error.empty()) {
                    error = e.what();
                }
            }
        });
    }
    for (auto& w : workers) {
        w.join();
    }
    if (!error.empty()) {
        std::cerr << "bench: FAILED: " << error << "\n";
        return 1;
    }
    if (latencies.empty()) {
        std::cerr << "bench: FAILED: no request completed in the window\n";
        return 1;
    }
    std::ranges::sort(latencies);
    const auto at = [&](double q) {
        return latencies[std::min(
            latencies.size() - 1,
            static_cast<std::size_t>(q * static_cast<double>(latencies.size())))];
    };
    const double secs = std::chrono::duration<double>(seconds).count();
    const double iops = static_cast<double>(latencies.size()) / secs;
    const double mibs = iops * o.io_blocks * l.block_size / (1024.0 * 1024.0);
    std::printf("| %s | %s | %u | %u | %.0f | %.1f | %u | %u |\n", label.c_str(), pattern.c_str(),
                o.io_blocks * l.block_size / 1024U, qd, iops, mibs, at(0.50), at(0.99));
    return 0;
}

// ---- s3, snapshot-check ---------------------------------------------------

auto cmd_s3(const Args& a) -> int {
    khold_testctl::s3::Server server;
    server.serve(a.get("bind", "0.0.0.0"), a.num<std::uint16_t>("port", 9000));
    return 0;
}

#if defined(KYTHIRA_KHOLD_HAS_OBJSTORE)
// Reads snapshot --manifest of --lineage back from --store and checks it
// against what `load` writes (task 27f). Each of the load's threads writes
// its slice of the first --blocks blocks in LBA order, one request of
// --io-blocks at a time, pass after pass, and every block carries its LBA
// and pass (fill()). A point in time of that is, per slice, a prefix at
// some pass r and the rest at r - 1 (pass 0: never written, zeros), the
// boundary on a request. A cut that let some group run ahead of another,
// lost an acknowledged write or kept half a request shows up as a slice
// that is not. --expect-pass R also requires every block at R (a
// snapshot of a quiet volume). --gone instead checks the manifest is
// absent (a deleted snapshot after its sweep).
auto cmd_snapshot_check(const Args& a) -> int {
    namespace os = ak::objstore;
    auto st = kn::load_snapshot_store(a.get("store"));
    if (!st) {
        fail(st.error());
    }
    const auto lineage = a.num<std::uint64_t>("lineage");
    const auto name = os::parse_image_name(a.get("manifest"));
    if (!name) {
        fail("--manifest is not 64 hex digits");
    }
    const auto deadline = os::ObjectStore::Clock::now() + 120s;
    const auto key = os::snapshot_manifest_key(st->prefix, lineage, os::image_name_hex(*name));
    const auto bytes = st->store->get(
        key, os::manifest_header_size_chunked + (std::size_t{os::max_snapshot_chunks} * 32U),
        deadline);
    if (a.get("gone", "0") == "1") {
        if (bytes || bytes.error() != os::FetchError::not_found) {
            std::cerr << "snapshot-check: " << a.get("manifest") << " is still in the store\n";
            return 1;
        }
        std::cout << "snapshot-check: " << a.get("manifest") << " gone, as expected\n";
        return 0;
    }
    if (!bytes) {
        fail(std::string("manifest: ") + os::to_string(bytes.error()));
    }
    const auto m = os::decode_named_manifest(*bytes, *name);
    if (!m || !m->chunked || m->lineage_id != lineage) {
        fail("the manifest does not decode as this lineage's snapshot");
    }
    const auto bs = m->logical_block_size;
    const auto blocks =
        std::min<std::uint64_t>(a.num<std::uint64_t>("blocks"), m->image_bytes / bs);
    const auto threads = std::max<std::uint32_t>(1, a.num<std::uint32_t>("threads", 4));
    const auto io_blocks = std::max<std::uint32_t>(1, a.num<std::uint32_t>("io-blocks", 8));
    const auto expect = a.all("expect-pass").empty()
                            ? std::optional<std::uint64_t>{}
                            : std::optional{a.num<std::uint64_t>("expect-pass")};
    const auto chunks_prefix = os::lineage_chunks_prefix(st->prefix, lineage);

    // The pass of every block, fetching each chunk once.
    std::vector<std::uint64_t> pass(blocks, 0);
    std::uint64_t bad = 0;
    std::vector<std::byte> chunk;
    std::int64_t have = -1;
    std::vector<std::byte> want(bs);
    for (std::uint64_t b = 0; b < blocks; ++b) {
        const auto offset = b * bs;
        const auto c = static_cast<std::uint32_t>(offset >> m->chunk_shift);
        if (m->is_hole(c)) {
            continue;  // pass 0
        }
        if (have != static_cast<std::int64_t>(c)) {
            auto got =
                st->store->get(os::chunk_key(chunks_prefix, os::image_name_hex(m->chunks[c])),
                               m->chunk_length(c), deadline);
            if (!got || !os::chunk_matches(*m, c, *got)) {
                fail("chunk " + std::to_string(c) + " is missing or does not match the manifest");
            }
            chunk = std::move(*got);
            have = c;
        }
        const auto block = std::span(chunk).subspan(offset - m->chunk_offset(c), bs);
        if (std::ranges::all_of(block, [](std::byte x) { return x == std::byte{0}; })) {
            continue;
        }
        std::uint64_t lba = 0;
        std::uint64_t r = 0;
        std::memcpy(&lba, block.data(), sizeof lba);
        std::memcpy(&r, block.data() + 8, sizeof r);
        fill(want, b, static_cast<std::uint32_t>(r));
        if (lba != b || r == 0 || !std::ranges::equal(want, block)) {
            if (++bad <= 5) {
                std::cerr << "snapshot-check: block " << b << " is no pass of itself (lba " << lba
                          << ", pass " << r << ")\n";
            }
            continue;
        }
        pass[b] = r;
    }

    // Each slice: a prefix at r, the rest at r - 1, split on a request.
    const std::uint64_t slice = (blocks + threads - 1) / threads;
    std::string summary;
    for (std::uint32_t t = 0; t < threads; ++t) {
        const auto from = std::uint64_t{t} * slice;
        const auto to = std::min(blocks, from + slice);
        if (from >= to) {
            continue;
        }
        const auto hi = pass[from];
        auto split = from;
        while (split < to && pass[split] == hi) {
            ++split;
        }
        const bool tail_ok = std::all_of(pass.begin() + static_cast<std::ptrdiff_t>(split),
                                         pass.begin() + static_cast<std::ptrdiff_t>(to),
                                         [&](std::uint64_t p) { return hi > 0 && p == hi - 1; });
        const bool aligned = split == to || (split - from) % io_blocks == 0;
        const bool expected = !expect || (split == to && hi == *expect);
        summary += " [" + std::to_string(from) + "," + std::to_string(to) + "): pass " +
                   std::to_string(hi) + " to " + std::to_string(split) +
                   (split < to ? ", then " + std::to_string(hi - 1) : std::string{});
        if (!tail_ok || !aligned || !expected) {
            std::cerr << "snapshot-check: slice [" << from << "," << to
                      << ") is no point in time: pass " << hi << " up to " << split << ", then";
            for (auto b = split; b < to && b < split + 8; ++b) {
                std::cerr << " " << pass[b];
            }
            std::cerr << (aligned ? "" : " (split inside a request)")
                      << (expected ? "" : " (expected every block at the given pass)") << "\n";
            ++bad;
        }
    }
    std::cout << "snapshot-check: " << a.get("manifest").substr(0, 16) << "..." << summary
              << (bad == 0 ? ": ok" : ": FAILED") << "\n";
    return bad == 0 ? 0 : 1;
}
#endif

auto usage() -> const char* {
    return "usage: khold_testctl COMMAND --option value ...\n"
           "  keygen    --out SEEDFILE [--id N]           prints ID:PUBLICHEX\n"
           "  pki-ca    --dir DIR\n"
           "  pki-issue --dir DIR --name NAME --server ID [--dns NAME]... [--ip ADDR|HOST]...\n"
           "  layout    --key SEEDFILE [--key-id N] --volume ID [--epoch N] --capacity-blocks N\n"
           "            [--width N] [--stripe-unit BYTES] [--port 7460]\n"
           "            --member ID=HOST[:data|witness|learner]... [--gateway ID=HOST]...\n"
           "            [--attach ID=SERVER:GEN]... [--notify ID]...\n"
           "            --out DIR       writes DIR/<server>/<volume>.vlay and DIR/initiator.vlay\n"
           "  load      --layout FILE --ca PEM --cert PEM --key PEM --attachment ID\n"
           "            --generation N [--blocks N] [--io-blocks 8] [--rounds 1] [--threads 4]\n"
           "            [--mode write-read|read] [--op-deadline-s 60] [--wire 2|1]\n"
           "  bench     --layout FILE --ca PEM --cert PEM --key PEM --attachment ID\n"
           "            --generation N [--pattern randread|randwrite|seqread|seqwrite]\n"
           "            [--qd 1] [--io-blocks 1] [--blocks 16384] [--seconds 10]\n"
           "            [--warmup-ms 1000] [--label TEXT]   prints one markdown row\n"
           "  controller --key SEEDFILE [--key-id N] --volume ID --capacity-blocks N\n"
           "            --server ID=HOST... --attach ATTACHMENT=SERVER --out DIR\n"
           "            --reports DIR --commands DIR [--link-mbps 25000] [--drive-gib 64]\n"
           "            [--seconds 1800] [--snapshot-store FILE] [--store-id 1]\n"
           "            [--cut-timeout-ms 2000]\n"
           "            [--metal-listen PORT (--metal-plaintext 1 | --metal-cert PEM\n"
           "             --metal-key PEM --metal-ca PEM)]   runs the controller library for\n"
           "            one volume; commands snapshot-ID and unsnapshot-ID, states in\n"
           "            DIR/snapshots; restore-VOLUME (\"SNAPSHOT [fast]\") and\n"
           "            clone-VOLUME (\"SOURCE\"), states in DIR/status-VOLUME; also\n"
           "            serves metal's host link\n"
           "  metal     --url http(s)://HOST:PORT [--cert PEM --key PEM --ca PEM] --host ID\n"
           "            --call join|refresh|drain|absence [--state in_service] [--force 0|1]\n"
           "            [--rack R --spine S --power-domain P] [--until done|refused|pending]\n"
           "            [--seconds 600]   metal's calls to khold; 3 on an unwanted refusal\n"
           "  s3        [--bind 0.0.0.0] [--port 9000]   a stand-in S3 endpoint in memory, path "
           "style, no auth\n"
           "  snapshot-check --store FILE --lineage ID --manifest HEX --blocks N\n"
           "            [--threads 4] [--io-blocks 8] [--expect-pass R] [--gone 1]\n";
}

}  // namespace

auto main(int argc, char** argv) -> int {
    if (argc < 2 || std::string_view(argv[1]) == "--help") {
        std::cout << usage();
        return argc < 2 ? 2 : 0;
    }
    const std::string cmd = argv[1];
    try {
        const Args a{argc, argv, 2};
        if (cmd == "keygen") {
            return cmd_keygen(a);
        }
        if (cmd == "pki-ca") {
            return cmd_pki_ca(a);
        }
        if (cmd == "pki-issue") {
            return cmd_pki_issue(a);
        }
        if (cmd == "layout") {
            return cmd_layout(a);
        }
        if (cmd == "load") {
            return cmd_load(a);
        }
        if (cmd == "bench") {
            return cmd_bench(a);
        }
        if (cmd == "controller") {
            return cmd_controller(a);
        }
#if defined(KYTHIRA_KHOLD_TESTCTL_METAL) && KYTHIRA_KHOLD_TESTCTL_METAL
        if (cmd == "metal") {
            return cmd_metal(a);
        }
#endif
        if (cmd == "s3") {
            return cmd_s3(a);
        }
#if defined(KYTHIRA_KHOLD_HAS_OBJSTORE)
        if (cmd == "snapshot-check") {
            return cmd_snapshot_check(a);
        }
#endif
        std::cerr << "khold_testctl: unknown command '" << cmd << "'\n" << usage();
        return 2;
    } catch (const std::exception& e) {
        std::cerr << "khold_testctl " << cmd << ": " << e.what() << "\n";
        return 1;
    }
}
