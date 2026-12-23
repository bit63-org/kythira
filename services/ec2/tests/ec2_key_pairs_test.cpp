// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Key pairs (`.kiro/specs/ec2-compatible-api/` task 14, Requirement 13.3):
// CreateKeyPair returns a private key that matches the stored public key
// and fingerprint, once; ImportKeyPair fingerprints as EC2 does;
// DescribeKeyPairs and DeleteKeyPair by name and ID; the group's rules and
// snapshot.

#define BOOST_TEST_MODULE ec2_key_pairs_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_key_pairs.hpp>

#include <openssl/evp.h>
#include <openssl/pem.h>

#include <array>
#include <string>
#include <string_view>

namespace ec2 = kythira::ec2;
namespace az = kythira::aws_auth;
namespace sv4 = kythira::sigv4;

namespace {

auto element(const std::string& xml, std::string_view tag, std::size_t from = 0) -> std::string {
    const auto open = "<" + std::string(tag) + ">";
    const auto close = "</" + std::string(tag) + ">";
    const auto a = xml.find(open, from);
    if (a == std::string::npos) {
        return {};
    }
    const auto b = xml.find(close, a);
    return xml.substr(a + open.size(), b - a - open.size());
}

auto count(const std::string& xml, std::string_view needle) -> std::size_t {
    std::size_t n = 0;
    for (auto at = xml.find(needle); at != std::string::npos; at = xml.find(needle, at + 1)) {
        ++n;
    }
    return n;
}

/// XML text unescaped enough for PEM bodies.
auto unxml(std::string s) -> std::string {
    for (const auto& [from, to] : {std::pair<std::string, std::string>{"&#10;", "\n"},
                                   {"&#xA;", "\n"},
                                   {"&#13;", "\r"},
                                   {"&amp;", "&"}}) {
        for (auto at = s.find(from); at != std::string::npos; at = s.find(from, at)) {
            s.replace(at, from.size(), to);
        }
    }
    return s;
}

auto form_escape(std::string_view s) -> std::string {
    std::string out;
    static constexpr std::string_view hex = "0123456789ABCDEF";
    for (const char c : s) {
        const auto u = static_cast<unsigned char>(c);
        if (std::isalnum(u) != 0 || c == '-' || c == '_' || c == '.' || c == '~') {
            out.push_back(c);
        } else {
            out.push_back('%');
            out.push_back(hex[u >> 4U]);
            out.push_back(hex[u & 0xFU]);
        }
    }
    return out;
}

struct allow_all {
    az::principal_context who;
    allow_all() {
        who.account = "111122223333";
        who.arn = "arn:aws:iam::111122223333:user/alice";
    }
    auto authenticate(const sv4::request&, const sv4::service_rules&) -> az::authn_result {
        return who;
    }
    auto authorize(const az::principal_context&, const az::authz_request&) -> az::authz_decision {
        az::authz_decision d;
        d.allowed = true;
        return d;
    }
};

struct fixture {
    allow_all auth;
    ec2::front_end<allow_all> fe{ec2::front_end_config{}, auth};
    ec2::local_key_pair_store store;
    ec2::key_pair_service svc{store};

    fixture() { svc.register_with(fe); }

    auto call(std::string body) -> ec2::front_end_response {
        ec2::front_end_request r;
        r._method = "POST";
        r._path = "/";
        r._body = std::move(body) + "&Version=2016-11-15";
        r._headers = {{"Content-Type", "application/x-www-form-urlencoded"}};
        return fe.handle(r);
    }
    auto ok(std::string body) -> std::string {
        const auto r = call(std::move(body));
        BOOST_TEST_INFO(r._body);
        BOOST_TEST(r._status == 200U);
        return r._body;
    }
    auto code(std::string body) -> std::string {
        const auto r = call(std::move(body));
        BOOST_TEST_INFO(r._body);
        BOOST_TEST(r._status != 200U);
        return element(r._body, "Code");
    }
};

/// The OpenSSH public line of a PEM private key OpenSSL can read.
auto public_line_of_rsa(const std::string& pem) -> std::string {
    BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
    EVP_PKEY* k = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    BOOST_REQUIRE(k != nullptr);
    const auto blob = ec2::key_detail::rsa_blob(k);
    EVP_PKEY_free(k);
    BOOST_REQUIRE(blob.has_value());
    return "ssh-rsa " + ec2::key_detail::base64(*blob);
}

// An OpenSSH ed25519 public key line, as a client would import it. (The
// formats and fingerprints were also checked against Python's
// `cryptography` OpenSSH and PKCS#8 encoders when this was written.)
constexpr std::string_view k_ed25519_line =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl test";

}  // namespace

BOOST_FIXTURE_TEST_CASE(created_rsa_key_matches_what_is_stored, fixture) {
    const auto body = ok("Action=CreateKeyPair&KeyName=alpha");
    const auto pem = unxml(element(body, "keyMaterial"));
    BOOST_TEST(pem.starts_with("-----BEGIN RSA PRIVATE KEY-----"));
    const auto id = element(body, "keyPairId");
    BOOST_TEST(id.starts_with("key-"));
    BOOST_TEST(id.size() == 21U);
    BOOST_TEST(count(element(body, "keyFingerprint"), ":") == 19U);  // SHA-1

    const auto listed = ok("Action=DescribeKeyPairs&KeyName.1=alpha&IncludePublicKey=true");
    BOOST_TEST(element(listed, "keyType") == "rsa");
    BOOST_TEST(element(listed, "keyFingerprint") == element(body, "keyFingerprint"));
    BOOST_TEST(element(listed, "publicKey") == public_line_of_rsa(pem));
    // The private key is never shown again.
    BOOST_TEST(listed.find("keyMaterial") == std::string::npos);
    BOOST_TEST(code("Action=CreateKeyPair&KeyName=alpha") == "InvalidKeyPair.Duplicate");
}

BOOST_FIXTURE_TEST_CASE(created_ed25519_key_is_openssh, fixture) {
    const auto body =
        ok("Action=CreateKeyPair&KeyName=beta&KeyType=ed25519"
           "&TagSpecification.1.ResourceType=key-pair"
           "&TagSpecification.1.Tag.1.Key=team&TagSpecification.1.Tag.1.Value=a");
    const auto pem = unxml(element(body, "keyMaterial"));
    BOOST_TEST(pem.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
    const auto fp = element(body, "keyFingerprint");
    BOOST_TEST(fp.size() == 44U);  // base64 SHA-256
    // The private file names the same public key that was stored.
    const auto b64 = pem.substr(pem.find('\n') + 1, pem.find("-----END") - pem.find('\n') - 1);
    const auto file = ec2::key_detail::unbase64(b64);
    BOOST_REQUIRE(file.has_value());
    ec2::key_detail::ssh_reader r{std::span{*file}.subspan(15)};
    BOOST_TEST(r.string().has_value());  // cipher
    BOOST_TEST(r.string().has_value());  // kdf
    BOOST_TEST(r.string().has_value());  // kdf options
    r._in = r._in.subspan(4);            // key count
    const auto blob = r.string();
    BOOST_REQUIRE(blob.has_value());
    BOOST_TEST(ec2::key_detail::sha256_fingerprint(*blob) == fp);
    const auto listed = ok("Action=DescribeKeyPairs&Filter.1.Name=tag:team&Filter.1.Value.1=a");
    BOOST_TEST(element(listed, "keyName") == "beta");
    BOOST_TEST(element(listed, "keyType") == "ed25519");
    BOOST_TEST(code("Action=CreateKeyPair&KeyName=x&KeyFormat=ppk") == "UnsupportedOperation");
    BOOST_TEST(code("Action=CreateKeyPair&KeyName=x&KeyType=dsa") == "InvalidParameterValue");
}

BOOST_FIXTURE_TEST_CASE(imports_fingerprint_as_ec2_does, fixture) {
    const auto material = ec2::key_detail::base64(
        {reinterpret_cast<const std::uint8_t*>(k_ed25519_line.data()), k_ed25519_line.size()});
    const auto body =
        ok("Action=ImportKeyPair&KeyName=imp&PublicKeyMaterial=" + form_escape(material));
    const auto parsed = ec2::import_key(k_ed25519_line);
    BOOST_REQUIRE(parsed.has_value());
    BOOST_TEST(element(body, "keyFingerprint") == parsed->_fingerprint);
    BOOST_TEST(body.find("keyMaterial") == std::string::npos);
    BOOST_TEST(code("Action=ImportKeyPair&KeyName=bad&PublicKeyMaterial=" +
                    form_escape(ec2::key_detail::base64(std::array<std::uint8_t, 4>{
                        'j', 'u', 'n', 'k'}))) == "InvalidKeyPair.Format");

    // An RSA import: a fresh key's public line, MD5 of its SPKI DER.
    const auto gen = ec2::generate_key(ec2::key_type::rsa);
    BOOST_REQUIRE(gen.has_value());
    const auto rsa = ec2::import_key(gen->_public_key + " me@host\n");
    BOOST_REQUIRE(rsa.has_value());
    BOOST_TEST(rsa->_public_key == gen->_public_key);
    BOOST_TEST(count(rsa->_fingerprint, ":") == 15U);  // MD5
    BOOST_TEST(!ec2::import_key("ssh-dss AAAAB3NzaC1kc3M=").has_value());
}

BOOST_FIXTURE_TEST_CASE(delete_and_describe_by_name_and_id, fixture) {
    const auto a = element(ok("Action=CreateKeyPair&KeyName=a"), "keyPairId");
    ok("Action=CreateKeyPair&KeyName=b&KeyType=ed25519");
    BOOST_TEST(count(ok("Action=DescribeKeyPairs"), "<keyPairId>") == 2U);
    BOOST_TEST(count(ok("Action=DescribeKeyPairs&Filter.1.Name=key-type&Filter.1.Value.1=rsa"),
                     "<keyPairId>") == 1U);
    BOOST_TEST(count(ok("Action=DescribeKeyPairs&KeyPairId.1=" + a), "<keyPairId>") == 1U);
    BOOST_TEST(code("Action=DescribeKeyPairs&KeyName.1=nope") == "InvalidKeyPair.NotFound");
    const auto deleted = ok("Action=DeleteKeyPair&KeyPairId=" + a);
    BOOST_TEST(element(deleted, "keyPairId") == a);
    ok("Action=DeleteKeyPair&KeyName=b");
    ok("Action=DeleteKeyPair&KeyName=never-existed");  // as on EC2
    BOOST_TEST(code("Action=DeleteKeyPair&KeyPairId=key-zz") == "InvalidKeyPair.Malformed");
    BOOST_TEST(code("Action=DeleteKeyPair") == "MissingParameter");
    BOOST_TEST(count(ok("Action=DescribeKeyPairs"), "<keyPairId>") == 0U);
    // The name is free again.
    ok("Action=CreateKeyPair&KeyName=a");

    // Another account sees none of them.
    auth.who.account = "444455556666";
    BOOST_TEST(count(ok("Action=DescribeKeyPairs"), "<keyPairId>") == 0U);
    ok("Action=CreateKeyPair&KeyName=a");  // names are per account
}

BOOST_AUTO_TEST_CASE(group_snapshot_round_trips) {
    ec2::key_pair_state_machine sm;
    std::uint64_t index = 0;
    const auto run = [&](const ec2::key_pair_command& c) {
        return ec2::decode_key_pair_result(sm.apply(ec2::encode_command(c), ++index));
    };
    BOOST_TEST(run(ec2::create_key_pair_command{
                       "1", "a", ec2::key_type::rsa, "fp", "ssh-rsa A", 1, {{"k", "v"}}})
                   ._id == 1U);
    BOOST_TEST(run(ec2::create_key_pair_command{
                       "1", "b", ec2::key_type::ed25519, "fp2", "ssh-ed25519 B", 2, {}})
                   ._id == 2U);
    BOOST_TEST(run(ec2::delete_key_pair_command{"1", "a", 0})._id == 1U);
    ec2::key_pair_state_machine copy;
    copy.restore_from_snapshot(sm.get_state(), index);
    BOOST_TEST((copy.get_state() == sm.get_state()));
    BOOST_TEST(copy.find("1", "b") != nullptr);
    BOOST_TEST(copy.find("1", "a") == nullptr);
    // IDs are never reused after a restore.
    const auto r = ec2::decode_key_pair_result(
        copy.apply(ec2::encode_command(ec2::create_key_pair_command{
                       "1", "a", ec2::key_type::rsa, "fp", "ssh-rsa A", 3, {}}),
                   index + 1));
    BOOST_TEST(r._id == 3U);
    auto bad = sm.get_state();
    bad.front() = std::byte{9};
    BOOST_CHECK_THROW(copy.restore_from_snapshot(bad, 1), ec2::ec2_codec_error);
}
