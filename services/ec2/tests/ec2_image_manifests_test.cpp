// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// ec2_node's RegisterImage ImageLocation reader (ec2-compatible-api task
// 12, cmd/ec2_node/ec2_image_manifests.hpp) over an object store in
// memory: an image manifest at its own key gives the image's store, name,
// chunk size and length; another bucket, a key that is not the manifest's
// own, a missing or undecodable object, a snapshot's manifest and an
// encrypted image are refused with a message; the store file loads, and
// one holding a secret key readable by others is refused.

#define BOOST_TEST_MODULE ec2_image_manifests_test
#include <boost/test/unit_test.hpp>

#include "ec2_image_manifests.hpp"

#include <sys/stat.h>

#include <cstddef>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace ec2 = kythira::ec2;
namespace os = ak::objstore;

namespace {

struct memory_store final : os::ObjectStore {
    std::map<std::string, std::vector<std::byte>, std::less<>>* objects;
    explicit memory_store(std::map<std::string, std::vector<std::byte>, std::less<>>& o)
        : objects(&o) {}
    auto get_range(std::string_view, std::uint64_t, std::span<std::byte>, Clock::time_point)
        -> std::expected<void, os::FetchError> override {
        return std::unexpected(os::FetchError::denied);
    }
    auto get(std::string_view key, std::size_t max_bytes, Clock::time_point)
        -> std::expected<std::vector<std::byte>, os::FetchError> override {
        const auto it = objects->find(key);
        if (it == objects->end()) {
            return std::unexpected(os::FetchError::not_found);
        }
        if (it->second.size() > max_bytes) {
            return std::unexpected(os::FetchError::too_large);
        }
        return it->second;
    }
};

auto image(std::uint64_t bytes, bool encrypted = false) -> std::vector<std::byte> {
    os::ImageManifest m;
    m.encrypted = encrypted;
    m.chunk_shift = 20;
    m.image_bytes = bytes;
    const auto chunks = (bytes + (std::uint64_t{1} << 20U) - 1) >> 20U;
    for (std::uint64_t i = 0; i < chunks; ++i) {
        os::ImageDigest d{};
        d[0] = static_cast<std::byte>(i + 1);
        m.chunks.push_back(d);
    }
    if (encrypted) {
        m.key_id[0] = std::byte{1};
    }
    auto out = os::encode_manifest(m);
    BOOST_REQUIRE(out.has_value());
    return *out;
}

auto key_of(const std::vector<std::byte>& manifest, std::string_view prefix = "base")
    -> std::string {
    const auto name = os::sha256_digest(manifest);
    BOOST_REQUIRE(name.has_value());
    return os::image_manifest_key(prefix, ec2::store_image_manifests::hex(*name));
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_manifest_at_its_own_key_names_the_image) {
    std::map<std::string, std::vector<std::byte>, std::less<>> objects;
    ec2::store_image_manifests m{std::make_unique<memory_store>(objects), 3, "images", "base"};
    const auto bytes = image(5U << 20U);
    const auto key = key_of(bytes);
    objects[key] = bytes;

    const auto found = m.read("images", key);
    BOOST_TEST_INFO(found._error);
    BOOST_REQUIRE(found._manifest.has_value());
    const auto& ref = *found._manifest;
    BOOST_TEST(ref._location == "images/" + key);
    BOOST_TEST(ref._store == 3U);
    BOOST_TEST(ref._chunk_shift == 20U);
    BOOST_TEST(ref._bytes == (5U << 20U));
    const auto name = os::sha256_digest(bytes);
    BOOST_TEST(std::memcmp(ref._name.data(), name->data(), ref._name.size()) == 0);
}

BOOST_AUTO_TEST_CASE(what_a_restorer_could_not_find_is_refused) {
    std::map<std::string, std::vector<std::byte>, std::less<>> objects;
    ec2::store_image_manifests m{std::make_unique<memory_store>(objects), 3, "images", "base"};
    const auto bytes = image(1U << 20U);
    const auto key = key_of(bytes);
    objects[key] = bytes;
    objects["base/elsewhere/manifest"] = bytes;
    objects["base/junk"] = {std::byte{1}, std::byte{2}};
    const auto secret = image(1U << 20U, true);
    objects[key_of(secret)] = secret;

    const auto error = [&](std::string_view bucket, std::string_view k) {
        const auto f = m.read(bucket, k);
        BOOST_TEST(!f._manifest.has_value());
        return f._error;
    };
    BOOST_TEST(error("other", key).find("bucket images") != std::string::npos);
    BOOST_TEST(error("images", "base/missing").find("could not be read") != std::string::npos);
    BOOST_TEST(error("images", "base/junk").find("not an image manifest") != std::string::npos);
    BOOST_TEST(error("images", "base/elsewhere/manifest").find(key) != std::string::npos);
    BOOST_TEST(error("images", key_of(secret)).find("Encrypted") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(the_store_file_loads) {
    const auto dir = std::filesystem::temp_directory_path() / "ec2_image_manifests_test";
    std::filesystem::create_directories(dir);
    const auto path = dir / "store.conf";
    {
        std::ofstream out{path};
        out << "endpoint = https://minio.example:9000\nbucket = images\nprefix = base\n";
    }
    auto loaded = ec2::load_image_manifests(2, path);
    const std::string why = loaded ? std::string{} : loaded.error();
    BOOST_TEST_INFO(why);
    BOOST_TEST(loaded.has_value());

    {
        std::ofstream out{path};
        out << "endpoint = https://minio.example:9000\nbucket = images\n"
               "access_key = a\nsecret_key = s\n";
    }
    ::chmod(path.c_str(), 0644);
    loaded = ec2::load_image_manifests(2, path);
    BOOST_REQUIRE(!loaded.has_value());
    BOOST_TEST(loaded.error().find("readable by group or others") != std::string::npos);
    ::chmod(path.c_str(), 0600);
    BOOST_TEST(ec2::load_image_manifests(2, path).has_value());

    BOOST_TEST(!ec2::load_image_manifests(2, dir / "none.conf").has_value());
    std::filesystem::remove_all(dir);
}
