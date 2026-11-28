// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// metal_tpm_tool: the data layer's half of an enrollment against a real
// TPM, for tests/tools/swtpm_enrollment_check.py (task 8).
//
//   metal_tpm_tool <dir> <host_id>
//
// Reads <dir>/ek.pub and <dir>/ak.pub (TPM2B_PUBLIC from tpm2_createek and
// tpm2_createak), <dir>/provisioning and <dir>/pcr11.expected, begins an
// enrollment with them, writes the challenge as <dir>/challenge.cred (the
// tpm2-tools credential file tpm2_activatecredential reads) and
// <dir>/nonce.bin, prints the PCR selection, and waits for a line on
// stdin. Then it reads the host's evidence from <dir> (credential.out,
// quote.msg, quote.sig, pcr<N>.bin, tls.pub, certify.attest, certify.sig,
// csr.pem), finishes the enrollment, and prints "accepted" or the reason.
// Exit status 0 only when accepted.

#include <kythira/metal/enrollment.hpp>

#include <fstream>
#include <iostream>
#include <iterator>
#include <string>

namespace m = kythira::metal;
namespace t2 = kythira::metal::tpm2;

namespace {

auto slurp(const std::string& path) -> t2::bytes {
    std::ifstream f(path, std::ios::binary);
    if (!f) {
        throw std::runtime_error("cannot read " + path);
    }
    return {std::istreambuf_iterator<char>(f), {}};
}

void spit(const std::string& path, const t2::bytes& data) {
    std::ofstream f(path, std::ios::binary);
    f.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
}

}  // namespace

auto main(int argc, char** argv) -> int {
    if (argc != 3) {
        std::cerr << "usage: metal_tpm_tool <dir> <host_id>\n";
        return 2;
    }
    try {
        const std::string dir = argv[1];
        const std::uint64_t host_id = std::stoull(argv[2]);
        const auto ek_public = slurp(dir + "/ek.pub");
        const auto ek = t2::parse_public(ek_public);
        if (!ek) {
            std::cerr << "ek.pub: " << ek.error() << "\n";
            return 1;
        }
        const m::registered_host host{host_id, m::host_kind::linux_host, m::ek_hash(*ek)};
        m::pcr_policy policy;
        policy.image[m::image_pcr] = slurp(dir + "/pcr11.expected");
        policy.provisioning = m::provisioning_pcr_value(slurp(dir + "/provisioning"));
        const auto now = m::clock_type::now();
        auto begun = m::begin_tpm_enrollment(host, ek_public, slurp(dir + "/ak.pub"), policy, now);
        if (!begun) {
            std::cerr << "begin: " << begun.error() << "\n";
            return 1;
        }
        const auto& [challenge, session] = *begun;
        t2::bytes file{0xba, 0xdc, 0xc0, 0xde, 0x00, 0x00, 0x00, 0x01};
        file.insert(file.end(), challenge.id_object.begin(), challenge.id_object.end());
        file.insert(file.end(), challenge.encrypted_secret.begin(),
                    challenge.encrypted_secret.end());
        spit(dir + "/challenge.cred", file);
        spit(dir + "/nonce.bin", challenge.nonce);
        for (const auto p : challenge.pcrs) {
            std::cout << p << (p == challenge.pcrs.back() ? "\n" : ",");
        }
        std::cout.flush();
        std::string line;
        std::getline(std::cin, line);

        m::tpm_evidence e;
        e.credential = slurp(dir + "/credential.out");
        e.quote_attest = slurp(dir + "/quote.msg");
        e.quote_signature = slurp(dir + "/quote.sig");
        for (const auto p : challenge.pcrs) {
            e.pcr_values[p] = slurp(dir + "/pcr" + std::to_string(p) + ".bin");
        }
        e.key_public = slurp(dir + "/tls.pub");
        e.certify_attest = slurp(dir + "/certify.attest");
        e.certify_signature = slurp(dir + "/certify.sig");
        const auto csr = slurp(dir + "/csr.pem");
        e.csr_pem.assign(csr.begin(), csr.end());
        const auto v = m::finish_tpm_enrollment(session, e, policy, m::clock_type::now());
        if (!v.accepted()) {
            std::cout << "refused: " << v.failure << "\n";
            return 1;
        }
        std::cout << "accepted (" << v.newly_pinned.size() << " firmware PCRs to pin)\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << "metal_tpm_tool: " << ex.what() << "\n";
        return 1;
    }
}
