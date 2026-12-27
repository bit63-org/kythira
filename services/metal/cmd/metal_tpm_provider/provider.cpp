// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// kythira-metal-tpm.so: the OpenSSL 3 provider a host image's node binary
// signs its TLS handshakes through (.kiro/specs/metal-host-lifecycle/ task
// 7b-2a; tpm_key_provider.hpp has the design). It offers three things,
// each only for the TPM key files `kythira-metal-image` writes:
//
// - a decoder from PEM: a `KYTHIRA METAL TPM KEY` block becomes an EC key
//   the TPM makes again from the block's 32 bytes; any other input is left
//   alone, so the default provider decodes certificates and every other
//   key as before;
// - a key manager for those keys: their public point, group and sizes,
//   export of the public half (so the certificate check compares the key
//   with the certificate's), and comparison;
// - ECDSA signatures with them: the digest computed here (with the
//   default provider's SHA-2, through a child library context) and signed
//   by `TPM2_Sign`.
//
// The `tpm` setting of the provider's configuration section names the TPM
// (`/dev/tpmrm0`, or `tcp:HOST:PORT` for swtpm in tests). Keys are made
// once per `unique` value and kept loaded while the provider lives: the
// kernel's resource manager keeps them for this process's open device.

#include <kythira/metal/tpm_key_provider.hpp>

#include <openssl/bio.h>
#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/core_object.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>

#include <cstring>
#include <map>
#include <memory>
#include <mutex>
#include <string>

namespace tk = kythira::metal::tpm_key;

namespace {

struct provider {
    const OSSL_CORE_HANDLE* handle = nullptr;
    OSSL_LIB_CTX* libctx = nullptr;
    std::unique_ptr<tk::channel> tpm;
    std::mutex mu;
    // Keys by unique value; a key is flushed only when the provider goes.
    std::map<tk::bytes, std::shared_ptr<const tk::loaded_key>> keys;

    auto key_for(const tk::bytes& unique) -> tk::decoded<std::shared_ptr<const tk::loaded_key>> {
        using result = tk::decoded<std::shared_ptr<const tk::loaded_key>>;
        const std::lock_guard lock(mu);
        if (auto it = keys.find(unique); it != keys.end()) {
            return it->second;
        }
        auto made = tk::load(tpm->as_transport(), unique);
        if (!made.ok()) {
            return result::fail(made.error());
        }
        auto k = std::make_shared<const tk::loaded_key>(std::move(made).value());
        keys.emplace(unique, k);
        return k;
    }

    ~provider() {
        if (tpm) {
            const auto t = tpm->as_transport();
            for (const auto& [_, k] : keys) {
                (void)t(kythira::metal::host_tpm::flush_context_command(k->handle));
            }
        }
        OSSL_LIB_CTX_free(libctx);
    }
};

// The key data OpenSSL holds for an EVP_PKEY.
struct key {
    provider* prov = nullptr;
    std::shared_ptr<const tk::loaded_key> tpm;
};

void say(const std::string& s) {
    std::fprintf(stderr, "kythira-metal-tpm: %s\n", s.c_str());
}

// ---- key manager ----------------------------------------------------------------

constexpr const char* group_name = "prime256v1";

auto km_free(void* keydata) -> void {
    delete static_cast<key*>(keydata);
}

// A decoded key travels from the decoder to the key manager as its
// address, wrapped (OpenSSL's "object reference").
struct key_reference {
    key* k = nullptr;
};

auto km_load(const void* reference, size_t size) -> void* {
    if (size != sizeof(key_reference)) {
        return nullptr;
    }
    // The decoder hands over the key and frees what is left: the
    // reference is cleared to say it was taken.
    key_reference r;
    std::memcpy(&r, reference, sizeof r);
    const key_reference taken;
    std::memcpy(const_cast<void*>(reference), &taken, sizeof taken);
    return r.k;
}

auto km_has(const void* keydata, int /*selection*/) -> int {
    // The private half is in the TPM; a key is only ever made whole.
    return keydata != nullptr ? 1 : 0;
}

auto km_match(const void* a, const void* b, int /*selection*/) -> int {
    const auto* x = static_cast<const key*>(a);
    const auto* y = static_cast<const key*>(b);
    return x->tpm->x == y->tpm->x && x->tpm->y == y->tpm->y ? 1 : 0;
}

auto km_get_params(void* keydata, OSSL_PARAM params[]) -> int {
    const auto* k = static_cast<const key*>(keydata);
    OSSL_PARAM* p = nullptr;
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_BITS);
    if (p != nullptr && OSSL_PARAM_set_int(p, 256) == 0) {
        return 0;
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_SECURITY_BITS);
    if (p != nullptr && OSSL_PARAM_set_int(p, 128) == 0) {
        return 0;
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_MAX_SIZE);
    if (p != nullptr && OSSL_PARAM_set_int(p, static_cast<int>(tk::max_signature)) == 0) {
        return 0;
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_DEFAULT_DIGEST);
    if (p != nullptr && OSSL_PARAM_set_utf8_string(p, "SHA256") == 0) {
        return 0;
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_GROUP_NAME);
    if (p != nullptr && OSSL_PARAM_set_utf8_string(p, group_name) == 0) {
        return 0;
    }
    p = OSSL_PARAM_locate(params, OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT);
    if (p != nullptr && OSSL_PARAM_set_utf8_string(p, "uncompressed") == 0) {
        return 0;
    }
    const auto point = k->tpm->encoded_point();
    for (const char* name : {OSSL_PKEY_PARAM_PUB_KEY, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY}) {
        p = OSSL_PARAM_locate(params, name);
        if (p != nullptr && OSSL_PARAM_set_octet_string(p, point.data(), point.size()) == 0) {
            return 0;
        }
    }
    for (const auto& [name, coord] : {std::pair{OSSL_PKEY_PARAM_EC_PUB_X, &k->tpm->x},
                                      std::pair{OSSL_PKEY_PARAM_EC_PUB_Y, &k->tpm->y}}) {
        p = OSSL_PARAM_locate(params, name);
        if (p != nullptr) {
            BIGNUM* bn = BN_bin2bn(coord->data(), static_cast<int>(coord->size()), nullptr);
            const int ok = bn != nullptr ? OSSL_PARAM_set_BN(p, bn) : 0;
            BN_free(bn);
            if (ok == 0) {
                return 0;
            }
        }
    }
    return 1;
}

auto km_gettable_params(void* /*provctx*/) -> const OSSL_PARAM* {
    static const OSSL_PARAM table[] = {
        OSSL_PARAM_int(OSSL_PKEY_PARAM_BITS, nullptr),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_SECURITY_BITS, nullptr),
        OSSL_PARAM_int(OSSL_PKEY_PARAM_MAX_SIZE, nullptr),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_DEFAULT_DIGEST, nullptr, 0),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, nullptr, 0),
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT, nullptr, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, nullptr, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, nullptr, 0),
        OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_PUB_X, nullptr, 0),
        OSSL_PARAM_BN(OSSL_PKEY_PARAM_EC_PUB_Y, nullptr, 0),
        OSSL_PARAM_END,
    };
    return table;
}

// Only the public half and the group leave, and only when nothing more
// is asked for: what the certificate check and an encoder of the public
// key need. A request that includes the private half is refused rather
// than answered in part, because OpenSSL exports a key to another
// provider's key manager before it signs there (the default provider's
// ECDSA comes first in a fetch), and a public-only copy would fail with
// "missing private key"; refused, it fetches this provider's ECDSA.
auto km_export(void* keydata, int selection, OSSL_CALLBACK* cb, void* cbarg) -> int {
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0) {
        return 0;
    }
    const auto* k = static_cast<const key*>(keydata);
    auto point = k->tpm->encoded_point();
    std::string group = group_name;
    OSSL_PARAM params[3];
    int n = 0;
    if ((selection & OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS) != 0 ||
        (selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0) {
        params[n++] = OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group.data(), 0);
    }
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) != 0) {
        params[n++] =
            OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, point.data(), point.size());
    }
    params[n] = OSSL_PARAM_construct_end();
    return cb(params, cbarg);
}

auto km_export_types(int selection) -> const OSSL_PARAM* {
    static const OSSL_PARAM table[] = {
        OSSL_PARAM_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, nullptr, 0),
        OSSL_PARAM_octet_string(OSSL_PKEY_PARAM_PUB_KEY, nullptr, 0),
        OSSL_PARAM_END,
    };
    static const OSSL_PARAM none[] = {OSSL_PARAM_END};
    return (selection & (OSSL_KEYMGMT_SELECT_PUBLIC_KEY | OSSL_KEYMGMT_SELECT_DOMAIN_PARAMETERS)) !=
                   0
               ? table
               : none;
}

auto km_query_operation_name(int operation_id) -> const char* {
    return operation_id == OSSL_OP_SIGNATURE ? "ECDSA" : nullptr;
}

const OSSL_DISPATCH keymgmt_functions[] = {
    {OSSL_FUNC_KEYMGMT_FREE, reinterpret_cast<void (*)()>(km_free)},
    {OSSL_FUNC_KEYMGMT_LOAD, reinterpret_cast<void (*)()>(km_load)},
    {OSSL_FUNC_KEYMGMT_HAS, reinterpret_cast<void (*)()>(km_has)},
    {OSSL_FUNC_KEYMGMT_MATCH, reinterpret_cast<void (*)()>(km_match)},
    {OSSL_FUNC_KEYMGMT_GET_PARAMS, reinterpret_cast<void (*)()>(km_get_params)},
    {OSSL_FUNC_KEYMGMT_GETTABLE_PARAMS, reinterpret_cast<void (*)()>(km_gettable_params)},
    {OSSL_FUNC_KEYMGMT_EXPORT, reinterpret_cast<void (*)()>(km_export)},
    {OSSL_FUNC_KEYMGMT_EXPORT_TYPES, reinterpret_cast<void (*)()>(km_export_types)},
    {OSSL_FUNC_KEYMGMT_QUERY_OPERATION_NAME, reinterpret_cast<void (*)()>(km_query_operation_name)},
    {0, nullptr},
};

// ---- signatures -----------------------------------------------------------------

struct signer {
    provider* prov = nullptr;
    const key* k = nullptr;
    EVP_MD_CTX* md = nullptr;
};

auto sig_newctx(void* provctx, const char* /*propq*/) -> void* {
    auto* s = new signer;
    s->prov = static_cast<provider*>(provctx);
    return s;
}

auto sig_freectx(void* ctx) -> void {
    auto* s = static_cast<signer*>(ctx);
    EVP_MD_CTX_free(s->md);
    delete s;
}

auto sig_dupctx(void* ctx) -> void* {
    const auto* s = static_cast<const signer*>(ctx);
    auto* d = new signer{s->prov, s->k, nullptr};
    if (s->md != nullptr) {
        d->md = EVP_MD_CTX_new();
        if (d->md == nullptr || EVP_MD_CTX_copy_ex(d->md, s->md) != 1) {
            sig_freectx(d);
            return nullptr;
        }
    }
    return d;
}

auto sig_sign_init(void* ctx, void* provkey, const OSSL_PARAM* /*params*/) -> int {
    auto* s = static_cast<signer*>(ctx);
    if (provkey != nullptr) {
        s->k = static_cast<const key*>(provkey);
    }
    return s->k != nullptr ? 1 : 0;
}

auto tpm_sign(const signer& s, const unsigned char* digest, size_t n, unsigned char* sig,
              size_t* siglen, size_t sigsize) -> int {
    auto signature = tk::sign(s.prov->tpm->as_transport(), *s.k->tpm, tk::byte_view(digest, n));
    if (!signature.ok()) {
        say("TPM2_Sign: " + signature.error());
        return 0;
    }
    if (signature->size() > sigsize) {
        return 0;
    }
    std::memcpy(sig, signature->data(), signature->size());
    *siglen = signature->size();
    return 1;
}

auto sig_sign(void* ctx, unsigned char* sig, size_t* siglen, size_t sigsize,
              const unsigned char* tbs, size_t tbslen) -> int {
    const auto* s = static_cast<const signer*>(ctx);
    if (sig == nullptr) {
        *siglen = tk::max_signature;
        return 1;
    }
    return tpm_sign(*s, tbs, tbslen, sig, siglen, sigsize);
}

auto sig_digest_sign_init(void* ctx, const char* mdname, void* provkey, const OSSL_PARAM* params)
    -> int {
    auto* s = static_cast<signer*>(ctx);
    if (sig_sign_init(ctx, provkey, params) == 0) {
        return 0;
    }
    EVP_MD* md = EVP_MD_fetch(s->prov->libctx,
                              mdname != nullptr && *mdname != '\0' ? mdname : "SHA256", nullptr);
    if (md == nullptr) {
        return 0;
    }
    EVP_MD_CTX_free(s->md);
    s->md = EVP_MD_CTX_new();
    const int ok = s->md != nullptr && EVP_DigestInit_ex2(s->md, md, nullptr) == 1 ? 1 : 0;
    EVP_MD_free(md);
    return ok;
}

auto sig_digest_sign_update(void* ctx, const unsigned char* data, size_t n) -> int {
    auto* s = static_cast<signer*>(ctx);
    return s->md != nullptr && EVP_DigestUpdate(s->md, data, n) == 1 ? 1 : 0;
}

auto sig_digest_sign_final(void* ctx, unsigned char* sig, size_t* siglen, size_t sigsize) -> int {
    auto* s = static_cast<signer*>(ctx);
    if (sig == nullptr) {
        *siglen = tk::max_signature;
        return 1;
    }
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int n = 0;
    if (s->md == nullptr || EVP_DigestFinal_ex(s->md, digest, &n) != 1) {
        return 0;
    }
    return tpm_sign(*s, digest, n, sig, siglen, sigsize);
}

auto sig_digest_sign(void* ctx, unsigned char* sig, size_t* siglen, size_t sigsize,
                     const unsigned char* tbs, size_t tbslen) -> int {
    if (sig == nullptr) {
        *siglen = tk::max_signature;
        return 1;
    }
    return sig_digest_sign_update(ctx, tbs, tbslen) != 0
               ? sig_digest_sign_final(ctx, sig, siglen, sigsize)
               : 0;
}

auto sig_get_ctx_params(void* /*ctx*/, OSSL_PARAM* /*params*/) -> int {
    return 1;
}

auto sig_set_ctx_params(void* /*ctx*/, const OSSL_PARAM* /*params*/) -> int {
    return 1;
}

auto sig_ctx_params(void* /*ctx*/, void* /*provctx*/) -> const OSSL_PARAM* {
    static const OSSL_PARAM none[] = {OSSL_PARAM_END};
    return none;
}

const OSSL_DISPATCH signature_functions[] = {
    {OSSL_FUNC_SIGNATURE_NEWCTX, reinterpret_cast<void (*)()>(sig_newctx)},
    {OSSL_FUNC_SIGNATURE_FREECTX, reinterpret_cast<void (*)()>(sig_freectx)},
    {OSSL_FUNC_SIGNATURE_DUPCTX, reinterpret_cast<void (*)()>(sig_dupctx)},
    {OSSL_FUNC_SIGNATURE_SIGN_INIT, reinterpret_cast<void (*)()>(sig_sign_init)},
    {OSSL_FUNC_SIGNATURE_SIGN, reinterpret_cast<void (*)()>(sig_sign)},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN_INIT, reinterpret_cast<void (*)()>(sig_digest_sign_init)},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN_UPDATE, reinterpret_cast<void (*)()>(sig_digest_sign_update)},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN_FINAL, reinterpret_cast<void (*)()>(sig_digest_sign_final)},
    {OSSL_FUNC_SIGNATURE_DIGEST_SIGN, reinterpret_cast<void (*)()>(sig_digest_sign)},
    {OSSL_FUNC_SIGNATURE_GET_CTX_PARAMS, reinterpret_cast<void (*)()>(sig_get_ctx_params)},
    {OSSL_FUNC_SIGNATURE_GETTABLE_CTX_PARAMS, reinterpret_cast<void (*)()>(sig_ctx_params)},
    {OSSL_FUNC_SIGNATURE_SET_CTX_PARAMS, reinterpret_cast<void (*)()>(sig_set_ctx_params)},
    {OSSL_FUNC_SIGNATURE_SETTABLE_CTX_PARAMS, reinterpret_cast<void (*)()>(sig_ctx_params)},
    {0, nullptr},
};

// ---- decoder --------------------------------------------------------------------

auto dec_newctx(void* provctx) -> void* {
    return provctx;
}

auto dec_freectx(void* /*ctx*/) -> void {}

auto dec_does_selection(void* /*provctx*/, int selection) -> int {
    return selection == 0 || (selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) != 0 ? 1 : 0;
}

auto dec_decode(void* ctx, OSSL_CORE_BIO* in, int /*selection*/, OSSL_CALLBACK* data_cb,
                void* data_cbarg, OSSL_PASSPHRASE_CALLBACK* /*pw_cb*/, void* /*pw_cbarg*/) -> int {
    auto* prov = static_cast<provider*>(ctx);
    // Line by line, as PEM is read: OpenSSL's store hands decoders a
    // buffering BIO whose reads stop short of the end, so a read loop
    // would see only the first line or so. A key file is a few short
    // lines; reading stops at its end line, or after 64 lines of
    // anything else.
    BIO* bio = BIO_new_from_core_bio(prov->libctx, in);
    if (bio == nullptr) {
        return 0;
    }
    std::string text;
    char line[256];
    for (int lines = 0; lines < 64; ++lines) {
        const int n = BIO_gets(bio, line, sizeof line);
        if (n <= 0) {
            break;
        }
        text.append(line, static_cast<std::size_t>(n));
        if (std::string_view(line, static_cast<std::size_t>(n)).starts_with("-----END ")) {
            break;
        }
    }
    BIO_free(bio);
    if (!tk::is_key_file(text)) {
        return 1;  // not ours: the next decoder tries
    }
    auto unique = tk::parse_key_file(text);
    if (!unique.ok()) {
        say(unique.error());
        return 0;
    }
    auto loaded = prov->key_for(*unique);
    if (!loaded.ok()) {
        say(loaded.error());
        return 0;
    }
    auto* k = new key{prov, std::move(loaded).value()};
    key_reference ref{k};
    int object_type = OSSL_OBJECT_PKEY;
    char data_type[] = "EC";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_int(OSSL_OBJECT_PARAM_TYPE, &object_type),
        OSSL_PARAM_construct_utf8_string(OSSL_OBJECT_PARAM_DATA_TYPE, data_type, 0),
        OSSL_PARAM_construct_octet_string(OSSL_OBJECT_PARAM_REFERENCE, &ref, sizeof ref),
        OSSL_PARAM_construct_end(),
    };
    const int ok = data_cb(params, data_cbarg);
    delete ref.k;  // null once the key manager took it
    return ok;
}

auto dec_export_object(void* /*ctx*/, const void* reference, size_t size, OSSL_CALLBACK* cb,
                       void* cbarg) -> int {
    if (size != sizeof(key_reference)) {
        return 0;
    }
    key_reference r;
    std::memcpy(&r, reference, sizeof r);
    return r.k != nullptr ? km_export(r.k, OSSL_KEYMGMT_SELECT_PUBLIC_KEY, cb, cbarg) : 0;
}

const OSSL_DISPATCH decoder_functions[] = {
    {OSSL_FUNC_DECODER_NEWCTX, reinterpret_cast<void (*)()>(dec_newctx)},
    {OSSL_FUNC_DECODER_FREECTX, reinterpret_cast<void (*)()>(dec_freectx)},
    {OSSL_FUNC_DECODER_DOES_SELECTION, reinterpret_cast<void (*)()>(dec_does_selection)},
    {OSSL_FUNC_DECODER_DECODE, reinterpret_cast<void (*)()>(dec_decode)},
    {OSSL_FUNC_DECODER_EXPORT_OBJECT, reinterpret_cast<void (*)()>(dec_export_object)},
    {0, nullptr},
};

// ---- the provider ---------------------------------------------------------------

constexpr const char* ec_names = "EC:id-ecPublicKey:1.2.840.10045.2.1";

const OSSL_ALGORITHM keymgmts[] = {
    {ec_names, "provider=kythira_metal_tpm", keymgmt_functions, "Kythira metal TPM EC key"},
    {nullptr, nullptr, nullptr, nullptr},
};
const OSSL_ALGORITHM signatures[] = {
    {"ECDSA", "provider=kythira_metal_tpm", signature_functions, "ECDSA by TPM2_Sign"},
    {nullptr, nullptr, nullptr, nullptr},
};
const OSSL_ALGORITHM decoders[] = {
    {ec_names, "provider=kythira_metal_tpm,input=pem", decoder_functions,
     "Kythira metal TPM key file"},
    {nullptr, nullptr, nullptr, nullptr},
};

auto query_operation(void* /*provctx*/, int operation_id, int* no_cache) -> const OSSL_ALGORITHM* {
    *no_cache = 0;
    switch (operation_id) {
        case OSSL_OP_KEYMGMT:
            return keymgmts;
        case OSSL_OP_SIGNATURE:
            return signatures;
        case OSSL_OP_DECODER:
            return decoders;
        default:
            return nullptr;
    }
}

auto get_params(void* /*provctx*/, OSSL_PARAM params[]) -> int {
    OSSL_PARAM* p = nullptr;
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_NAME);
    if (p != nullptr && OSSL_PARAM_set_utf8_ptr(p, "Kythira metal TPM key provider") == 0) {
        return 0;
    }
    p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_STATUS);
    if (p != nullptr && OSSL_PARAM_set_int(p, 1) == 0) {
        return 0;
    }
    return 1;
}

auto teardown(void* provctx) -> void {
    delete static_cast<provider*>(provctx);
}

const OSSL_DISPATCH provider_functions[] = {
    {OSSL_FUNC_PROVIDER_TEARDOWN, reinterpret_cast<void (*)()>(teardown)},
    {OSSL_FUNC_PROVIDER_QUERY_OPERATION, reinterpret_cast<void (*)()>(query_operation)},
    {OSSL_FUNC_PROVIDER_GET_PARAMS, reinterpret_cast<void (*)()>(get_params)},
    {0, nullptr},
};

}  // namespace

extern "C" __attribute__((visibility("default"))) auto OSSL_provider_init(
    const OSSL_CORE_HANDLE* handle, const OSSL_DISPATCH* in, const OSSL_DISPATCH** out,
    void** provctx) -> int {
    OSSL_FUNC_core_get_params_fn* core_get_params = nullptr;
    for (const auto* d = in; d->function_id != 0; ++d) {
        if (d->function_id == OSSL_FUNC_CORE_GET_PARAMS) {
            core_get_params = OSSL_FUNC_core_get_params(d);
        }
    }
    if (core_get_params == nullptr) {
        return 0;
    }
    char* tpm = nullptr;
    OSSL_PARAM settings[] = {
        OSSL_PARAM_construct_utf8_ptr("tpm", &tpm, 0),
        OSSL_PARAM_construct_end(),
    };
    if (core_get_params(handle, settings) == 0) {
        return 0;
    }
    auto p = std::make_unique<provider>();
    p->handle = handle;
    p->libctx = OSSL_LIB_CTX_new_child(handle, in);
    if (p->libctx == nullptr) {
        return 0;
    }
    p->tpm = std::make_unique<tk::channel>(
        tpm != nullptr && *tpm != '\0' ? std::string(tpm) : std::string(tk::default_tpm));
    *provctx = p.release();
    *out = provider_functions;
    return 1;
}
