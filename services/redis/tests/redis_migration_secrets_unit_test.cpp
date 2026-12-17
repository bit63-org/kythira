// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

/// Migration secrets sealed under a KMS provider
/// (.kiro/specs/redis-migration-tooling/ task 11e,
/// redis_migration_secrets.hpp), with the local provider.

#define BOOST_TEST_MODULE redis_migration_secrets_unit_test
#include <boost/test/unit_test.hpp>

#include <kythira/redis/redis_migration_secrets.hpp>

#include <string>
#include <variant>

using namespace kythira;
namespace sec = kythira::redis_migration_secrets;

namespace {

auto provider(const std::string& passphrase = "pass") -> kms_provider::key_provider {
    return kms_provider::key_provider(kms_provider::local_kms_provider(passphrase));
}

auto opened(const std::variant<std::string, std::string>& v) -> std::string {
    BOOST_REQUIRE_MESSAGE(v.index() == 0, (v.index() == 1 ? std::get<1>(v) : std::string()));
    return std::get<0>(v);
}

}  // namespace

BOOST_AUTO_TEST_CASE(a_sealed_secret_opens_and_hides_its_value) {
    const auto kms = provider();
    const auto s = sec::seal(kms, "migration", "app", "hunter2-long-password", 1234);
    BOOST_TEST(s._key_id == "migration");
    BOOST_TEST(s._sealed_ms == 1234U);
    const auto text = sec::encode(s);
    BOOST_TEST(text.find("hunter2") == std::string::npos);
    BOOST_TEST(text.rfind("1 1234 ", 0) == 0);
    const auto back = sec::decode(text);
    BOOST_REQUIRE(back.has_value());
    BOOST_TEST(opened(sec::open(kms, "app", *back)) == "hunter2-long-password");
    // Each seal is fresh: same value, different record.
    BOOST_TEST(sec::encode(sec::seal(kms, "migration", "app", "hunter2-long-password", 1234)) !=
               text);
}

BOOST_AUTO_TEST_CASE(a_record_opens_only_under_its_name_and_provider) {
    const auto kms = provider();
    const auto s = sec::seal(kms, "migration", "app", "v", 1);
    // Copied to another name: the context and the cipher's data differ.
    BOOST_TEST(sec::open(kms, "other", s).index() == 1);
    // Another cluster's passphrase.
    BOOST_TEST(std::get<1>(sec::open(provider("else"), "app", s))
                   .starts_with("the KMS provider would not unwrap secret 'app'"));
    // A changed byte.
    auto bent = s;
    bent._ciphertext[0] = static_cast<char>(bent._ciphertext[0] ^ 1);
    BOOST_TEST(std::get<1>(sec::open(kms, "app", bent)).find("does not open") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(re_sealing_under_a_new_key_keeps_the_value) {
    const auto kms = provider();
    const auto first = sec::seal(kms, "old-key", "app", "v1", 1);
    const auto plain = opened(sec::open(kms, "app", first));
    const auto again = sec::seal(kms, "new-key", "app", plain, 2);
    BOOST_TEST(again._key_id == "new-key");
    BOOST_TEST(opened(sec::open(kms, "app", again)) == "v1");
}

BOOST_AUTO_TEST_CASE(records_and_names_are_checked) {
    BOOST_TEST(!sec::decode("").has_value());
    BOOST_TEST(!sec::decode("2 1 aa bb cc dd").has_value());
    BOOST_TEST(
        !sec::decode("1 x aa bb 000000000000000000000000 " + std::string(32, '0')).has_value());
    BOOST_TEST(!sec::decode("1 1 aa bb 00 " + std::string(32, '0')).has_value());  // short nonce
    BOOST_TEST(
        !sec::decode("1 1 zz bb 000000000000000000000000 " + std::string(32, '0')).has_value());
    BOOST_TEST(
        sec::decode("1 1 aa bb 000000000000000000000000 " + std::string(32, '0')).has_value());
    BOOST_TEST(sec::valid_name("app-prod_1.x"));
    BOOST_TEST(!sec::valid_name(""));
    BOOST_TEST(!sec::valid_name(std::string(65, 'a')));
    BOOST_TEST(!sec::valid_name("a b"));
    BOOST_TEST(!sec::valid_name("a:b"));
    BOOST_TEST(sec::catalog_name("app") == "secret:app");
}
