// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Node unseal from instance secrets (.kiro/specs/az-cold-start/
// Requirement 3.3, task 9): a share named by its key's check value, read
// when this node holds no share file, ignored when it is not a share of
// that key; every pinned replica restarted at once with empty disks
// unseals from its instance secret alone; and the metadata client asks
// for a token first and never puts an unchecked name into the path.

#define BOOST_TEST_MODULE hsm_instance_secret_shares_test
#include <boost/test/unit_test.hpp>

#include <kythira/hsm/catalog_state_machine.hpp>
#include <kythira/hsm/instance_secret_shares.hpp>
#include <kythira/hsm/key_vault.hpp>
#include <kythira/hsm/node_unseal.hpp>
#include <kythira/hsm/shamir.hpp>

#include <boost/asio/ip/tcp.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>

#include <atomic>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <string>
#include <thread>
#include <vector>

namespace {

namespace hsm = kythira::hsm;
namespace fs = std::filesystem;

struct temp_dir {
    fs::path path;
    temp_dir() {
        std::random_device rd;
        path = fs::temp_directory_path() / ("hsm-instance-secrets-" + std::to_string(rd()));
        fs::create_directories(path);
    }
    temp_dir(const temp_dir&) = delete;
    auto operator=(const temp_dir&) -> temp_dir& = delete;
    temp_dir(temp_dir&&) = delete;
    auto operator=(temp_dir&&) -> temp_dir& = delete;
    ~temp_dir() {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
};

struct split_key {
    hsm::secret_bytes mk{32};
    std::vector<hsm::shamir_share> shares;
    hsm::catalog_record catalog;

    split_key(std::uint8_t k, std::uint8_t n) {
        BOOST_REQUIRE(hsm::generate_random(mk.span()).has_value());
        auto s = hsm::shamir_split(mk.view(), k, n);
        BOOST_REQUIRE(s.has_value());
        shares = std::move(*s);
        catalog.mode = hsm::unseal_mode::node_shares;
        catalog.k = k;
        catalog.n = n;
        catalog.mk_check = hsm::key_check_value(mk.view());
    }
};

/// Instance secrets as helm would serve them: name to value.
struct secrets {
    std::map<std::string, std::string> values;
    std::atomic<int> reads{0};

    void put(const hsm::shamir_share& share) {
        const auto bin = hsm::shamir_encode_binary(share);
        values[hsm::instance_secret_share_name(share.check_value)] =
            std::string(reinterpret_cast<const char*>(bin.data()), bin.size());
    }

    auto fetch() -> hsm::instance_secret_fetch {
        return [this](std::string_view name) -> std::optional<hsm::secret_bytes> {
            ++reads;
            const auto it = values.find(std::string(name));
            if (it == values.end()) {
                return std::nullopt;
            }
            return hsm::secret_bytes(std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(it->second.data()), it->second.size()));
        };
    }
};

/// A pinned replica just restarted: an empty data directory, and maybe
/// its share as an instance secret.
struct member {
    temp_dir dir;
    hsm::key_file_sealer sealer{dir.path / "share.key"};
    hsm::share_store store{dir.path / "shares", sealer};
    hsm::key_vault vault;
    hsm::node_unseal unseal{vault, store};
    secrets instance;

    member() { store.set_instance_secrets(instance.fetch()); }

    auto as_peer() -> hsm::node_unseal::fetch_fn {
        return [this](std::span<const std::uint8_t, 8> check) -> std::optional<hsm::secret_bytes> {
            auto s = store.find(check);
            if (!s) {
                return std::nullopt;
            }
            return hsm::shamir_encode_binary(*s);
        };
    }
};

auto outcome(hsm::node_unseal_outcome o) -> int {
    return static_cast<int>(o);
}

/// A stand-in metadata service on an ephemeral port: tokens from PUT
/// /latest/api/token, secrets on GET /latest/instance-secrets/<name>
/// with the token. Records every target asked for.
class fake_imds {
public:
    fake_imds() : _acceptor(_io, {boost::asio::ip::make_address("127.0.0.1"), 0}) {
        _thread = std::thread([this] { serve(); });
    }
    fake_imds(const fake_imds&) = delete;
    auto operator=(const fake_imds&) -> fake_imds& = delete;
    fake_imds(fake_imds&&) = delete;
    auto operator=(fake_imds&&) -> fake_imds& = delete;
    ~fake_imds() {
        _stop = true;
        boost::system::error_code ec;
        // Wake the blocking accept with one connection of our own.
        boost::asio::ip::tcp::socket poke(_io);
        (void)poke.connect(_acceptor.local_endpoint(), ec);
        _thread.join();
    }

    [[nodiscard]] auto endpoint() const -> std::string {
        return "http://127.0.0.1:" + std::to_string(_acceptor.local_endpoint().port());
    }

    void put(std::string name, std::string value) {
        const std::scoped_lock lock(_mutex);
        _values[std::move(name)] = std::move(value);
    }
    void refuse_tokens() { _refuse_tokens = true; }
    [[nodiscard]] auto targets() -> std::vector<std::string> {
        const std::scoped_lock lock(_mutex);
        return _targets;
    }

private:
    void serve() {
        namespace http = boost::beast::http;
        while (!_stop) {
            boost::asio::ip::tcp::socket sock(_io);
            boost::system::error_code ec;
            (void)_acceptor.accept(sock, ec);
            if (ec || _stop) {
                continue;
            }
            boost::beast::flat_buffer buf;
            http::request<http::string_body> req;
            http::read(sock, buf, req, ec);
            if (ec) {
                continue;
            }
            http::response<http::string_body> res{http::status::not_found, req.version()};
            const std::string target(req.target());
            {
                const std::scoped_lock lock(_mutex);
                _targets.push_back(target);
                if (req.method() == http::verb::put && target == "/latest/api/token") {
                    if (!_refuse_tokens &&
                        req.find("X-aws-ec2-metadata-token-ttl-seconds") != req.end()) {
                        res.result(http::status::ok);
                        res.body() = token;
                    } else {
                        res.result(http::status::bad_request);
                    }
                } else if (req.method() == http::verb::get &&
                           target.starts_with("/latest/instance-secrets/")) {
                    const auto it = req.find("X-aws-ec2-metadata-token");
                    if (it == req.end() || it->value() != token) {
                        res.result(http::status::unauthorized);
                    } else if (auto v = _values.find(target.substr(25)); v != _values.end()) {
                        res.result(http::status::ok);
                        res.body() = v->second;
                    }
                }
            }
            res.prepare_payload();
            http::write(sock, res, ec);
            (void)sock.shutdown(boost::asio::ip::tcp::socket::shutdown_both, ec);
        }
    }

    static constexpr std::string_view token = "token-abc";

    boost::asio::io_context _io;
    boost::asio::ip::tcp::acceptor _acceptor;
    std::thread _thread;
    std::atomic<bool> _stop{false};
    std::atomic<bool> _refuse_tokens{false};
    std::mutex _mutex;
    std::map<std::string, std::string> _values;
    std::vector<std::string> _targets;
};

auto text(const hsm::secret_bytes& b) -> std::string {
    return {reinterpret_cast<const char*>(b.data()), b.size()};
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_share_is_named_by_its_key_s_check_value) {
    const std::array<std::uint8_t, 8> check{0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF};
    BOOST_TEST(hsm::instance_secret_share_name(check) == "hsm-share-0123456789abcdef");
}

BOOST_AUTO_TEST_CASE(only_a_share_of_the_key_asked_for_is_taken) {
    split_key key(2, 3);
    split_key other(2, 3);
    secrets s;
    BOOST_TEST(!hsm::find_instance_secret_share(s.fetch(), key.catalog.mk_check).has_value());
    BOOST_TEST(!hsm::find_instance_secret_share({}, key.catalog.mk_check).has_value());

    // Not a share at all.
    s.values[hsm::instance_secret_share_name(key.catalog.mk_check)] = "not a share";
    BOOST_TEST(!hsm::find_instance_secret_share(s.fetch(), key.catalog.mk_check).has_value());

    // Another key's share under this key's name.
    const auto bin = hsm::shamir_encode_binary(other.shares[0]);
    s.values[hsm::instance_secret_share_name(key.catalog.mk_check)] =
        std::string(reinterpret_cast<const char*>(bin.data()), bin.size());
    BOOST_TEST(!hsm::find_instance_secret_share(s.fetch(), key.catalog.mk_check).has_value());

    s.put(key.shares[1]);
    auto got = hsm::find_instance_secret_share(s.fetch(), key.catalog.mk_check);
    BOOST_REQUIRE(got.has_value());
    BOOST_TEST(got->index == 2U);
}

BOOST_AUTO_TEST_CASE(a_share_file_comes_first_and_a_bad_one_is_not_passed_over) {
    split_key key(2, 3);
    member m;
    m.instance.put(key.shares[2]);

    // No file: the instance secret.
    auto got = m.store.find(key.catalog.mk_check);
    BOOST_REQUIRE(got.has_value());
    BOOST_TEST(got->index == 3U);

    // A file: the file, and no metadata read.
    BOOST_REQUIRE(m.store.put(key.shares[0]));
    const int before = m.instance.reads;
    got = m.store.find(key.catalog.mk_check);
    BOOST_REQUIRE(got.has_value());
    BOOST_TEST(got->index == 1U);
    BOOST_TEST(m.instance.reads == before);

    // A file that does not unseal says something is wrong with this node's
    // share: nothing, rather than the instance secret.
    for (const auto& e : fs::directory_iterator(m.dir.path / "shares")) {
        std::ofstream(e.path(), std::ios::binary | std::ios::trunc) << "damaged";
    }
    BOOST_TEST(!m.store.find(key.catalog.mk_check).has_value());
}

BOOST_AUTO_TEST_CASE(every_pinned_replica_restarted_at_once_unseals_from_instance_secrets) {
    // Three pinned replicas, k = 2, all restarted at once with empty disks:
    // no share files anywhere, no operator, only each host's instance
    // secret.
    split_key key(2, 3);
    std::array<std::unique_ptr<member>, 3> m;
    for (std::size_t i = 0; i < m.size(); ++i) {
        m[i] = std::make_unique<member>();
        m[i]->instance.put(key.shares[i]);
    }
    const std::optional<hsm::catalog_record> c = key.catalog;
    for (std::size_t i = 0; i < m.size(); ++i) {
        std::vector<hsm::node_unseal::fetch_fn> peers;
        for (std::size_t j = 0; j < m.size(); ++j) {
            if (j != i) {
                peers.push_back(m[j]->as_peer());  // sealed peers answer too
            }
        }
        BOOST_TEST(outcome(m[i]->unseal.attempt(c, peers)) ==
                   outcome(hsm::node_unseal_outcome::unsealed));
        BOOST_TEST(!m[i]->vault.sealed());
    }
    // Nothing was written to the disks along the way.
    for (const auto& mem : m) {
        BOOST_TEST(fs::is_empty(mem->dir.path / "shares"));
    }
}

BOOST_AUTO_TEST_CASE(below_k_instance_secrets_the_replicas_stay_sealed) {
    split_key key(2, 3);
    std::array<std::unique_ptr<member>, 3> m;
    for (auto& mem : m) {
        mem = std::make_unique<member>();
    }
    m[0]->instance.put(key.shares[0]);  // only one host delivered a share
    const std::optional<hsm::catalog_record> c = key.catalog;
    BOOST_TEST(outcome(m[0]->unseal.attempt(c, {m[1]->as_peer(), m[2]->as_peer()})) ==
               outcome(hsm::node_unseal_outcome::too_few_shares));
    BOOST_TEST(outcome(m[1]->unseal.attempt(c, {m[0]->as_peer(), m[2]->as_peer()})) ==
               outcome(hsm::node_unseal_outcome::no_local_share));
    BOOST_TEST(m[0]->vault.sealed());
    BOOST_TEST(m[1]->vault.sealed());
}

BOOST_AUTO_TEST_CASE(the_metadata_client_takes_a_token_then_reads_the_secret) {
    fake_imds imds;
    imds.put("hsm-share-00112233aabbccdd", std::string("\x01\x00\x02share", 8));
    const hsm::imds_instance_secrets read({.endpoint = imds.endpoint()});

    auto got = read("hsm-share-00112233aabbccdd");
    BOOST_REQUIRE(got.has_value());
    BOOST_TEST(text(*got) == std::string("\x01\x00\x02share", 8));
    BOOST_TEST(!read("hsm-share-ffffffffffffffff").has_value());  // 404

    const auto targets = imds.targets();
    BOOST_REQUIRE(targets.size() == 4U);
    BOOST_TEST(targets[0] == "/latest/api/token");
    BOOST_TEST(targets[1] == "/latest/instance-secrets/hsm-share-00112233aabbccdd");
}

BOOST_AUTO_TEST_CASE(the_metadata_client_never_sends_an_unchecked_name) {
    fake_imds imds;
    const hsm::imds_instance_secrets read({.endpoint = imds.endpoint()});
    const std::vector<std::string> names{"",    ".",   "..",    "../meta-data",      "a/b",
                                         "a b", "a?b", "a%2Fb", std::string(65, 'a')};
    for (const auto& bad : names) {
        BOOST_TEST(!read(bad).has_value());
    }
    BOOST_TEST(imds.targets().empty());
    BOOST_TEST(hsm::imds_instance_secrets::valid_name(std::string(64, 'a')));
}

BOOST_AUTO_TEST_CASE(no_token_or_no_service_means_no_secret) {
    {
        fake_imds imds;
        imds.put("hsm-share-0", "value");
        imds.refuse_tokens();
        const hsm::imds_instance_secrets read({.endpoint = imds.endpoint()});
        BOOST_TEST(!read("hsm-share-0").has_value());
        BOOST_TEST(imds.targets().size() == 1U);  // no read without a token
    }
    std::string closed;
    {
        fake_imds gone;
        closed = gone.endpoint();
    }
    const hsm::imds_instance_secrets read(
        {.endpoint = closed, .timeout = std::chrono::milliseconds{500}});
    BOOST_TEST(!read("hsm-share-0").has_value());
}
