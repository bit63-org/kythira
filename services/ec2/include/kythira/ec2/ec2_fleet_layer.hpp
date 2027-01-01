// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_fleet_layer.hpp
/// @brief The fleet layer over the data groups: the server group and the
///        signing key table as the daemon reaches them, the PKCS#11 Ed25519
///        signer, the operators' admin calls and the leader's fleet pass
///        (`.kiro/specs/ec2-compatible-api/` task 12a-2, Requirements
///        5.1-5.7, 6.1-6.4).
///
/// ### Where things live
///
/// The server group is the data layer's `server` kind (ec2_data_groups.hpp);
/// the signing key table is a part of the `catalog` kind (design
/// "Partitioning"). `server_group_proposer` and `server_group_reader` give
/// `server_group_backend` (ec2_fleet.hpp) and every worker the shape they
/// already take, over a `data_group`: so the link listener on any member
/// proposes through the group's leader and reads its own replica, which
/// the session polls again until it catches up.
///
/// ### The signer
///
/// `pkcs11_ed25519_signer` signs with keys of backend `hsm`: the key
/// table's `_ref` is the label of an Ed25519 private key on the token one
/// PKCS#11 URI names (Kythira's HSM, a YubiHSM 2 or SoftHSM2), signed with
/// `CKM_EDDSA`, so the key never enters the process (Requirement 6.1). KMS
/// has no Ed25519 keys, so a `kms` key never signs here. `checked_sign`
/// still checks every signature against the table's public key.
///
/// ### Admin calls
///
/// `POST /kythira-ec2/v1/admin`, a JSON object with `Op`, served on the
/// daemon's internal mutual-TLS listener to the client identities the
/// operator lists (metal registers the hosts it enrolled):
///
/// - `RegisterServer` `{Server, Cell, Spine, Rack, StorageAddresses,
///   NicSlot, NicFunctions, BlkSlot, BlkFunctions}`: registers (or
///   updates) a server; reports from a server nobody registered close its
///   link. `BlkSlot` and `BlkFunctions` name the storage functions
///   instances attach volumes through (EC2 task 13). A node with
///   `EC2_CELL_ID` refuses a server whose `Cell` is another (409
///   `WrongCell`), so a server is only ever managed by its own cell
///   (fleet-cells Requirement 1.5).
/// - `DeclareLost` / `Reinstate` `{Server}`: the operator's loss decision
///   (Requirement 5.6).
/// - `DescribeServers` `{}`: every server's registration, link and counts.
/// - `AddSigningKey` `{KeyId, PublicKey (hex), Backend: "hsm"|"kms", Ref}`:
///   a verify-only key (rotation step 1).
/// - `UseSigningKey` `{KeyId}`: makes it the signing key, only once this
///   member's signer produced a signature that verifies under it, so a key
///   that cannot sign never becomes the one the outbox waits on.
/// - `RetireSigningKey` `{KeyId}`: only once every server not lost has
///   accepted a command the signing key signed (`retire_ready`).
/// - `DescribeSigningKeys` `{}`.
/// - `SetStoragePolicy` `{AcceptDirectDrives?, AcceptHostStorageVm?,
///   Reason?}` (antikythera cardless-host-option Requirement 7): changes
///   the storage acceptance settings, a setting left out keeping its
///   value. Committed with the calling client's identity and the reason,
///   which `DescribeStoragePolicy` lists. A build without the matching
///   antikythera option refuses `true` (400 `NotBuilt`, naming it).
/// - `DescribeStoragePolicy` `{}`: the settings, what this build can
///   accept, and the audited changes.
///
/// `DescribeServers` shows each server's `Admission`: `admitted`,
/// `pending`, `refused: <modes>` or `cordoned: <modes>`.
///
/// The describes read this member's replica (eventually consistent, as
/// EC2's describes are). UseSigningKey and RetireSigningKey decide on
/// every committed command: each first commits a barrier through both
/// groups (`read_barrier`).
///
/// Errors are `{"Error":"...","Message":"..."}`: 400 `InvalidRequest`, 404
/// `UnknownServer` / `UnknownKey`, 409 `ServerLost`, `KeyExists`,
/// `KeyRetired`, `KeyInUse`, `KeyCannotSign`, `NotAcceptedEverywhere`, 503
/// `Unavailable` (nothing was committed in time; every call is idempotent,
/// so retry).
///
/// ### Storage policy
///
/// `settle_storage_policy` runs on the server group's leader with the
/// fleet pass: until a policy is committed it commits the profile's
/// `accept-*` switches (origin `profile`), and it turns off a setting this
/// build cannot accept (origin `build`), so the replicated policy never
/// accepts what the running build does not support.
///
/// ### The fleet pass
///
/// `run_fleet_pass` runs on the server group's leader: for each server it
/// answers pending role certificate requests with the storage CA
/// (`answer_cert_requests`) and signs every recorded, unsigned command with
/// the signing key (`sign_pending`). A new leader runs the same pass, and
/// both steps are idempotent (a second answer or envelope commits `stale`).
///
/// Built only under `KYTHIRA_EC2_FLEET`.

#include <kythira/ec2/ec2_cells.hpp>
#include <kythira/ec2/ec2_data_groups.hpp>
#include <kythira/ec2/ec2_ed25519.hpp>
#include <kythira/ec2/ec2_enrollment.hpp>
#include <kythira/ec2/ec2_fleet.hpp>
#include <kythira/ec2/ec2_profile.hpp>
#include <kythira/ec2/ec2_server_group.hpp>
#include <kythira/ec2/ec2_signer.hpp>
#include <kythira/ec2/ec2_volume_forward.hpp>

#include <raft/certificate_authority.hpp>
#include <raft/pkcs11_module.hpp>
#include <raft/pkcs11_signing_key.hpp>
#include <raft/pkcs11_uri.hpp>

#include <boost/json.hpp>

#include <arpa/inet.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <exception>
#include <functional>
#include <map>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace kythira::ec2 {

// ---- the server group and key table over the data groups -------------------

/// Proposes server-group commands through `servers` (the `server` kind).
/// The server ID is the routing key for when there are several groups.
[[nodiscard]] inline auto server_group_proposer(data_group& servers) -> server_group_propose {
    return [&servers](std::uint64_t /*server*/,
                      std::vector<std::byte> command) -> std::optional<std::vector<std::byte>> {
        auto r = servers.propose(part_command(data_part::server_group, command));
        if (!r || r->empty()) {
            return std::nullopt;
        }
        return r;
    };
}

/// Reads a server record from this member's replica of `servers`.
[[nodiscard]] inline auto server_group_reader(const data_group& servers) -> server_group_read {
    return [&servers](std::uint64_t id) -> std::optional<server_record> {
        std::optional<server_record> out;
        servers.read([&](const data_state_machine& sm) {
            if (const auto* rec = sm.servers().server(id)) {
                out = *rec;
            }
        });
        return out;
    };
}

/// Every server record on this member's replica.
[[nodiscard]] inline auto server_records(const data_group& servers) -> std::vector<server_record> {
    std::vector<server_record> out;
    servers.read([&](const data_state_machine& sm) {
        for (const auto& [id, rec] : sm.servers().servers()) {
            out.push_back(rec);
        }
    });
    return out;
}

/// Commits a key-table command through `catalog`.
[[nodiscard]] inline auto propose_key_table(data_group& catalog, const key_table_command& c)
    -> std::optional<key_table_status> {
    const auto r = catalog.propose(part_command(data_part::key_table, encode_command(c)));
    if (!r || r->empty()) {
        return std::nullopt;
    }
    try {
        return key_table_state_machine::decode_result(*r);
    } catch (const ec2_codec_error&) {
        return std::nullopt;
    }
}

/// Commits a command no part applies (a lone zero byte) and so waits until
/// this member's replica holds every command committed before it: a
/// decision read after it sees what another member committed. False when
/// it did not commit in time.
[[nodiscard]] inline auto read_barrier(data_group& g) -> bool {
    return g.propose(std::vector<std::byte>{std::byte{0}}).has_value();
}

/// The key table on this member's replica of `catalog`.
[[nodiscard]] inline auto key_table_keys(const data_group& catalog)
    -> std::map<std::uint16_t, signing_key> {
    std::map<std::uint16_t, signing_key> out;
    catalog.read([&](const data_state_machine& sm) { out = sm.key_table().keys(); });
    return out;
}

/// The signing key on this member's replica of `catalog`, if one is set.
[[nodiscard]] inline auto signing_key_of(const data_group& catalog) -> std::optional<signing_key> {
    std::optional<signing_key> out;
    catalog.read([&](const data_state_machine& sm) { out = sm.key_table().signing(); });
    return out;
}

// ---- the PKCS#11 signer ---------------------------------------------------------

/// Signs with Ed25519 keys on one PKCS#11 token: `token_uri` names the
/// library (`module-path`), the token and its PIN; a key's `_ref` is the
/// label of its private key there.
class pkcs11_ed25519_signer final : public signer {
public:
    /// Throws `pkcs11::uri_error` for a URI that does not parse, and
    /// `pkcs11::error` when it names no module path.
    explicit pkcs11_ed25519_signer(std::string_view token_uri)
        : _uri{pkcs11::uri::parse(token_uri)} {
        if (!_uri.module_path) {
            throw pkcs11::error("EC2 signer: the PKCS#11 URI has no module-path",
                                CKR_ARGUMENTS_BAD);
        }
    }

    [[nodiscard]] auto sign(const signing_key& key, std::span<const std::byte> message)
        -> std::optional<ed25519_signature> override {
        if (key._backend != key_backend::hsm || key._ref.empty()) {
            return std::nullopt;
        }
        const std::scoped_lock lock(_mutex);
        // A session lost under us (the module restarted, the HSM failed
        // over) is opened again once.
        for (int attempt = 0; attempt < 2; ++attempt) {
            try {
                if (!_session) {
                    _session.emplace(pkcs11::shared_module(*_uri.module_path).open(_uri));
                }
                auto object = _uri;
                object.object = key._ref;
                object.type = pkcs11::object_type::private_key;
                object.id.reset();
                const auto handle = _session->find(object);
                const auto raw = _session->sign_eddsa(
                    handle,
                    {reinterpret_cast<const std::uint8_t*>(message.data()), message.size()});
                if (raw.size() != k_ed25519_signature_size) {
                    return std::nullopt;
                }
                ed25519_signature sig{};
                for (std::size_t i = 0; i < sig.size(); ++i) {
                    sig[i] = static_cast<std::byte>(raw[i]);
                }
                return sig;
            } catch (const std::exception&) {
                _session.reset();
            }
        }
        return std::nullopt;
    }

private:
    pkcs11::uri _uri;
    std::mutex _mutex;
    std::optional<pkcs11::session> _session;
};

// ---- the storage policy -------------------------------------------------------------

/// The storage policy and its changes on this member's replica of `servers`.
[[nodiscard]] inline auto storage_policy_of(const data_group& servers)
    -> std::pair<storage_policy, std::deque<storage_policy_change>> {
    std::pair<storage_policy, std::deque<storage_policy_change>> out;
    servers.read([&](const data_state_machine& sm) {
        out = {sm.servers().storage_policy_now(), sm.servers().storage_policy_changes()};
    });
    return out;
}

/// On the server group's leader: commits the starting policy or the
/// build's limits when needed. True when nothing was left to commit.
inline auto settle_storage_policy(data_group& servers, const ec2_profile& profile,
                                  std::int64_t now_ms) -> bool {
    const auto c = storage_policy_to_settle(
        storage_policy_of(servers).first, profile._accept_direct_drives,
        profile._accept_host_storage_vm, k_built_direct_drives, k_built_host_storage_vm, now_ms);
    if (!c) {
        return true;
    }
    const auto r = server_group_proposer(servers)(0, encode_command(*c));
    return r.has_value();
}

// ---- the fleet pass ---------------------------------------------------------------

struct fleet_pass_counts {
    std::size_t _signed = 0;        ///< envelopes committed
    std::size_t _certificates = 0;  ///< certificate answers committed
};

/// One pass of the leader's fleet work over every server: certificate
/// requests (when there is a storage CA) and unsigned commands (when there
/// is a signer and a signing key).
inline auto run_fleet_pass(data_group& servers, const data_group& catalog, signer* s,
                           raft::testing::certificate_authority* storage_ca) -> fleet_pass_counts {
    fleet_pass_counts out;
    const auto propose = server_group_proposer(servers);
    const auto key = signing_key_of(catalog);
    for (const auto& rec : server_records(servers)) {
        if (rec._status == server_status::lost) {
            continue;
        }
        if (storage_ca != nullptr && !rec._pending_certs.empty()) {
            out._certificates += answer_cert_requests(*storage_ca, rec, propose);
        }
        if (s != nullptr && key) {
            const bool unsigned_left = std::ranges::any_of(
                rec._commands, [](const auto& kv) { return kv.second._envelope.empty(); });
            if (unsigned_left) {
                out._signed += sign_pending(*s, *key, rec, propose);
            }
        }
    }
    return out;
}

// ---- admin calls ---------------------------------------------------------------------

inline constexpr std::string_view k_admin_path = "/kythira-ec2/v1/admin";

struct admin_answer {
    unsigned _status = 200;
    std::string _body;
};

/// What the admin calls reach.
struct admin_context {
    data_group* _servers = nullptr;
    data_group* _catalog = nullptr;
    signer* _signer = nullptr;  ///< checks a key before UseSigningKey; may be null
    std::function<std::int64_t()> _now_ms;
    std::string _client{};  ///< the caller's identity (a URI SAN), for the audit
    /// Registers a storage server with its backend's controller (hold's
    /// volume master or khold's controller), wherever it runs (tasks
    /// 12a-3c, 12a-3d); unset: AddStorageServer answers Unavailable.
    storage_server_fn _add_storage_server;
    /// This node's cell (`EC2_CELL_ID`, fleet-cells task 1): RegisterServer
    /// refuses a server of another cell. Unset, the one-cell layout, every
    /// server is this node's.
    std::optional<cell_id> _cell{};
};

namespace admin_detail {

namespace json = boost::json;

[[nodiscard]] inline auto error(unsigned status, std::string_view code, std::string_view message)
    -> admin_answer {
    return {._status = status,
            ._body = json::serialize(json::object{{"Error", code}, {"Message", message}})};
}

[[nodiscard]] inline auto ok(const json::object& o) -> admin_answer {
    return {._status = 200, ._body = json::serialize(o)};
}

/// A non-negative integer member, or nullopt (absent, negative, not an
/// integer, above `max`).
[[nodiscard]] inline auto unsigned_of(const json::object& o, std::string_view name,
                                      std::uint64_t max) -> std::optional<std::uint64_t> {
    const auto* v = o.if_contains(name);
    if (v == nullptr) {
        return std::nullopt;
    }
    std::uint64_t n = 0;
    if (v->is_uint64()) {
        n = v->as_uint64();
    } else if (v->is_int64() && v->as_int64() >= 0) {
        n = static_cast<std::uint64_t>(v->as_int64());
    } else {
        return std::nullopt;
    }
    if (n > max) {
        return std::nullopt;
    }
    return n;
}

[[nodiscard]] inline auto string_of(const json::object& o, std::string_view name)
    -> std::optional<std::string> {
    const auto* v = o.if_contains(name);
    if (v == nullptr || !v->is_string()) {
        return std::nullopt;
    }
    return std::string(v->as_string());
}

[[nodiscard]] inline auto server_status_name(server_status s) -> std::string_view {
    switch (s) {
        case server_status::registered:
            return "registered";
        case server_status::up:
            return "up";
        case server_status::lost:
            return "lost";
    }
    return "unknown";
}

[[nodiscard]] inline auto key_state_name(key_state s) -> std::string_view {
    switch (s) {
        case key_state::verify_only:
            return "verify_only";
        case key_state::signing:
            return "signing";
        case key_state::retired:
            return "retired";
    }
    return "unknown";
}

[[nodiscard]] inline auto backend_name(key_backend b) -> std::string_view {
    switch (b) {
        case key_backend::kms:
            return "kms";
        case key_backend::hsm:
            return "hsm";
        case key_backend::local:
            return "local";
    }
    return "unknown";
}

[[nodiscard]] inline auto hex(std::span<const std::byte> in) -> std::string {
    static constexpr std::string_view digits = "0123456789abcdef";
    std::string out;
    out.reserve(in.size() * 2);
    for (const auto b : in) {
        out.push_back(digits[static_cast<unsigned>(b) >> 4U]);
        out.push_back(digits[static_cast<unsigned>(b) & 0xFU]);
    }
    return out;
}

/// The answer for a server-group command's result.
[[nodiscard]] inline auto server_answer(const std::optional<std::vector<std::byte>>& r,
                                        std::uint64_t server) -> admin_answer {
    if (!r) {
        return error(503, "Unavailable", "the server group did not commit in time; retry");
    }
    server_group_result res;
    try {
        res = decode_server_result(*r);
    } catch (const ec2_codec_error&) {
        return error(503, "Unavailable", "the server group answered nothing this build reads");
    }
    switch (res._status) {
        case server_group_status::ok:
            return ok({{"Server", server}});
        case server_group_status::unknown_server:
            return error(404, "UnknownServer", "no server " + std::to_string(server));
        case server_group_status::lost:
            return error(409, "ServerLost", "server " + std::to_string(server) + " is lost");
        default:
            return error(400, "InvalidRequest", "the server group refused the command");
    }
}

/// The answer for a key-table command's result.
[[nodiscard]] inline auto key_answer(std::optional<key_table_status> st, std::uint16_t key_id)
    -> admin_answer {
    if (!st) {
        return error(503, "Unavailable", "the catalog group did not commit in time; retry");
    }
    const auto id = std::to_string(key_id);
    switch (*st) {
        case key_table_status::ok:
            return ok({{"KeyId", key_id}});
        case key_table_status::exists:
            return error(409, "KeyExists", "key " + id + " is (or was) in the table");
        case key_table_status::unknown_key:
            return error(404, "UnknownKey", "no key " + id);
        case key_table_status::retired:
            return error(409, "KeyRetired", "key " + id + " is retired");
        case key_table_status::in_use:
            return error(409, "KeyInUse", "key " + id + " is the signing key");
        case key_table_status::invalid:
            break;
    }
    return error(400, "InvalidRequest", "the key table refused the command");
}

}  // namespace admin_detail

/// Serves one admin call.
[[nodiscard]] inline auto serve_admin(const admin_context& ctx, std::string_view body)
    -> admin_answer {
    namespace json = boost::json;
    using namespace admin_detail;
    if (ctx._servers == nullptr || ctx._catalog == nullptr) {
        return error(503, "Unavailable", "the data layer is starting");
    }
    boost::system::error_code ec;
    const auto parsed = json::parse(body, ec);
    if (ec || !parsed.is_object()) {
        return error(400, "InvalidRequest", "the body is not a JSON object");
    }
    const auto& o = parsed.as_object();
    const auto op = string_of(o, "Op");
    if (!op) {
        return error(400, "InvalidRequest", "Op is required");
    }
    const auto now = ctx._now_ms ? ctx._now_ms() : 0;
    const auto propose = server_group_proposer(*ctx._servers);

    if (*op == "RegisterServer" || *op == "DeclareLost" || *op == "Reinstate") {
        const auto server = unsigned_of(o, "Server", UINT64_MAX);
        if (!server || *server == 0) {
            return error(400, "InvalidRequest", "Server must be a positive integer");
        }
        if (*op == "DeclareLost") {
            return server_answer(propose(*server, encode_command(declare_lost_command{
                                                      ._server_id = *server, ._now_ms = now})),
                                 *server);
        }
        if (*op == "Reinstate") {
            return server_answer(
                propose(*server, encode_command(reinstate_command{._server_id = *server})),
                *server);
        }
        register_server_command c{._server_id = *server};
        const auto cell = unsigned_of(o, "Cell", UINT32_MAX);
        const auto spine = unsigned_of(o, "Spine", UINT32_MAX);
        const auto rack = unsigned_of(o, "Rack", UINT32_MAX);
        if (!cell || !spine || !rack) {
            return error(400, "InvalidRequest", "Cell, Spine and Rack are required");
        }
        c._domain = {._cell = static_cast<std::uint32_t>(*cell),
                     ._spine = static_cast<std::uint32_t>(*spine),
                     ._rack = static_cast<std::uint32_t>(*rack)};
        if (!manages_server(ctx._cell, c._domain._cell)) {
            return error(409, "WrongCell",
                         "server " + std::to_string(*server) + " is in cell " +
                             std::to_string(c._domain._cell) + "; this node manages cell " +
                             std::to_string(ctx._cell.value_or(k_default_cell)));
        }
        if (const auto* a = o.if_contains("StorageAddresses")) {
            if (!a->is_array()) {
                return error(400, "InvalidRequest", "StorageAddresses must be a list");
            }
            for (const auto& v : a->as_array()) {
                if (!v.is_string() || v.as_string().empty()) {
                    return error(400, "InvalidRequest", "StorageAddresses must be addresses");
                }
                c._storage_addresses.emplace_back(v.as_string());
            }
        }
        if (o.contains("NicSlot")) {
            const auto slot = unsigned_of(o, "NicSlot", UINT8_MAX);
            if (!slot) {
                return error(400, "InvalidRequest", "NicSlot must be 0-255");
            }
            c._nic_slot = static_cast<std::uint8_t>(*slot);
        }
        if (o.contains("NicFunctions")) {
            const auto n = unsigned_of(o, "NicFunctions", UINT16_MAX);
            if (!n) {
                return error(400, "InvalidRequest", "NicFunctions must be 0-65535");
            }
            c._nic_functions = static_cast<std::uint16_t>(*n);
        }
        if (o.contains("BlkSlot")) {
            const auto slot = unsigned_of(o, "BlkSlot", UINT8_MAX);
            if (!slot) {
                return error(400, "InvalidRequest", "BlkSlot must be 0-255");
            }
            c._blk_slot = static_cast<std::uint8_t>(*slot);
        }
        if (o.contains("BlkFunctions")) {
            const auto n = unsigned_of(o, "BlkFunctions", UINT16_MAX);
            if (!n) {
                return error(400, "InvalidRequest", "BlkFunctions must be 0-65535");
            }
            c._blk_functions = static_cast<std::uint16_t>(*n);
        }
        return server_answer(propose(*server, encode_command(c)), *server);
    }

    if (*op == "DescribeServers") {
        json::array list;
        for (const auto& rec : server_records(*ctx._servers)) {
            std::size_t unsigned_commands = 0;
            for (const auto& [seq, cmd] : rec._commands) {
                unsigned_commands += cmd._envelope.empty() ? 1U : 0U;
            }
            list.push_back(json::object{
                {"Server", rec._server_id},
                {"Status", server_status_name(rec._status)},
                {"Connected", rec._connected},
                {"BootId", rec._boot_id},
                {"LastSeenMs", rec._last_seen_ms},
                {"Cell", rec._domain._cell},
                {"Spine", rec._domain._spine},
                {"Rack", rec._domain._rack},
                {"PendingCommands", rec._commands.size()},
                {"UnsignedCommands", unsigned_commands},
                {"Findings", rec._findings.size()},
                {"PendingCertificates", rec._pending_certs.size()},
                {"Admission", admission_of(rec)},
            });
        }
        return ok({{"Servers", std::move(list)}});
    }

    if (*op == "DescribeStoragePolicy" || *op == "SetStoragePolicy") {
        const auto policy_json = [](const storage_policy& p) {
            return json::object{{"AcceptDirectDrives", p._accept_direct_drives},
                                {"AcceptHostStorageVm", p._accept_host_storage_vm},
                                {"Set", p._set}};
        };
        if (*op == "SetStoragePolicy") {
            // Decided on what every member committed, so a setting left
            // out keeps the value the group holds, not a stale replica's.
            if (!read_barrier(*ctx._servers)) {
                return error(503, "Unavailable", "the server group did not commit in time; retry");
            }
            const auto now_policy = storage_policy_of(*ctx._servers).first;
            set_storage_policy_command c{
                ._accept_direct_drives = now_policy._accept_direct_drives,
                ._accept_host_storage_vm = now_policy._accept_host_storage_vm,
                ._now_ms = now,
                ._origin = ctx._client.empty() ? std::string("admin") : ctx._client};
            for (const auto& [name, field, direct] :
                 {std::tuple{std::string_view("AcceptDirectDrives"), &c._accept_direct_drives,
                             true},
                  std::tuple{std::string_view("AcceptHostStorageVm"), &c._accept_host_storage_vm,
                             false}}) {
                const auto* v = o.if_contains(name);
                if (v == nullptr) {
                    continue;
                }
                if (!v->is_bool()) {
                    return error(400, "InvalidRequest",
                                 std::string(name) + " must be true or false");
                }
                if (v->as_bool()) {
                    if (const auto why = storage_build_refusal(direct)) {
                        return error(400, "NotBuilt", *why);
                    }
                }
                *field = v->as_bool();
            }
            if (o.contains("Reason")) {
                const auto reason = string_of(o, "Reason");
                if (!reason || reason->size() > 1024) {
                    return error(400, "InvalidRequest", "Reason must be text, at most 1024 bytes");
                }
                c._reason = *reason;
            }
            const auto r = propose(0, encode_command(c));
            if (!r) {
                return error(503, "Unavailable", "the server group did not commit in time; retry");
            }
            server_group_result res;
            try {
                res = decode_server_result(*r);
            } catch (const ec2_codec_error&) {
                return error(503, "Unavailable",
                             "the server group answered nothing this build reads");
            }
            if (res._status != server_group_status::ok) {
                return error(400, "InvalidRequest", "the server group refused the command");
            }
            auto out = policy_json({._accept_direct_drives = c._accept_direct_drives,
                                    ._accept_host_storage_vm = c._accept_host_storage_vm,
                                    ._set = true});
            out["ServersRefusedOrCordoned"] = res._findings;
            return ok(out);
        }
        const auto [policy, changes] = storage_policy_of(*ctx._servers);
        json::array list;
        for (const auto& ch : changes) {
            list.push_back(json::object{{"Index", ch._index},
                                        {"AtMs", ch._at_ms},
                                        {"Origin", ch._origin},
                                        {"Reason", ch._reason},
                                        {"From", policy_json(ch._from)},
                                        {"To", policy_json(ch._to)}});
        }
        auto out = policy_json(policy);
        out["Buildable"] = json::object{{"DirectDrives", k_built_direct_drives},
                                        {"HostStorageVm", k_built_host_storage_vm}};
        out["Changes"] = std::move(list);
        return ok(out);
    }

    if (*op == "DescribeSigningKeys") {
        json::array list;
        for (const auto& [id, k] : key_table_keys(*ctx._catalog)) {
            list.push_back(json::object{{"KeyId", id},
                                        {"PublicKey", hex(k._public)},
                                        {"Backend", backend_name(k._backend)},
                                        {"Ref", k._ref},
                                        {"State", key_state_name(k._state)}});
        }
        return ok({{"Keys", std::move(list)}});
    }

    if (*op == "AddSigningKey" || *op == "UseSigningKey" || *op == "RetireSigningKey") {
        const auto key_id = unsigned_of(o, "KeyId", UINT16_MAX);
        if (!key_id || *key_id == 0) {
            return error(400, "InvalidRequest", "KeyId must be 1-65535");
        }
        const auto id = static_cast<std::uint16_t>(*key_id);
        if (*op == "AddSigningKey") {
            const auto pub = string_of(o, "PublicKey");
            const auto backend = string_of(o, "Backend");
            const auto ref = string_of(o, "Ref");
            const auto key = pub ? fixed_from_hex<k_ed25519_public_size>(*pub) : std::nullopt;
            if (!key) {
                return error(400, "InvalidRequest", "PublicKey must be 64 hex digits");
            }
            if (!ref || ref->empty()) {
                return error(400, "InvalidRequest", "Ref is required");
            }
            add_signing_key_command c{._key_id = id, ._public = *key, ._ref = *ref};
            if (backend == "hsm") {
                c._backend = key_backend::hsm;
            } else if (backend == "kms") {
                c._backend = key_backend::kms;
            } else {
                return error(400, "InvalidRequest", "Backend must be hsm or kms");
            }
            return key_answer(propose_key_table(*ctx._catalog, c), id);
        }
        // Decided on what every member committed, not on this replica's
        // view, which may not hold a key another member just added.
        if (!read_barrier(*ctx._catalog) || !read_barrier(*ctx._servers)) {
            return error(503, "Unavailable", "the data groups did not commit in time; retry");
        }
        const auto keys = key_table_keys(*ctx._catalog);
        const auto it = keys.find(id);
        if (it == keys.end()) {
            return error(404, "UnknownKey", "no key " + std::to_string(id));
        }
        if (*op == "UseSigningKey") {
            if (it->second._state == key_state::signing) {
                return ok({{"KeyId", id}});
            }
            if (it->second._state == key_state::retired) {
                return error(409, "KeyRetired", "key " + std::to_string(id) + " is retired");
            }
            static constexpr std::array<std::byte, 24> probe{
                std::byte{'k'}, std::byte{'y'},  std::byte{'t'}, std::byte{'h'}, std::byte{'i'},
                std::byte{'r'}, std::byte{'a'},  std::byte{'-'}, std::byte{'e'}, std::byte{'c'},
                std::byte{'2'}, std::byte{' '},  std::byte{'k'}, std::byte{'e'}, std::byte{'y'},
                std::byte{' '}, std::byte{'p'},  std::byte{'r'}, std::byte{'o'}, std::byte{'b'},
                std::byte{'e'}, std::byte{'\n'}, std::byte{0},   std::byte{0}};
            if (ctx._signer == nullptr || !checked_sign(*ctx._signer, it->second, probe)) {
                return error(409, "KeyCannotSign",
                             "this member's signer gave no signature that verifies under key " +
                                 std::to_string(id));
            }
            return key_answer(
                propose_key_table(*ctx._catalog, use_signing_key_command{._key_id = id}), id);
        }
        // RetireSigningKey.
        if (it->second._state == key_state::signing) {
            return error(409, "KeyInUse", "key " + std::to_string(id) + " is the signing key");
        }
        const auto servers = server_records(*ctx._servers);
        std::uint16_t signing_id = 0;
        for (const auto& [kid, k] : keys) {
            if (k._state == key_state::signing) {
                signing_id = kid;
            }
        }
        if (signing_id == 0 || !retire_ready(signing_id, servers)) {
            return error(409, "NotAcceptedEverywhere",
                         "a server not lost has not yet accepted a command the signing key "
                         "signed");
        }
        return key_answer(
            propose_key_table(
                *ctx._catalog,
                retire_signing_key_command{
                    ._key_id = id, ._servers_checked = static_cast<std::uint32_t>(servers.size())}),
            id);
    }
    if (*op == "AddStorageServer") {
        // A registered server's storage role, for its backend's controller
        // to place replicas on: its first storage address, the port its
        // role listens on, the bytes it offers (hold only: a khold node's
        // drives come with its capacity reports). Its rack is its failure
        // domain. Backend: "hold" (the default) or "khold".
        auto backend = volume_backend_kind::hold;
        if (o.contains("Backend")) {
            const auto name = string_of(o, "Backend");
            if (name && *name == "khold") {
                backend = volume_backend_kind::khold;
            } else if (!name || *name != "hold") {
                return error(400, "InvalidRequest", "Backend must be \"hold\" or \"khold\"");
            }
        }
        const bool hold = backend == volume_backend_kind::hold;
        const auto server = unsigned_of(o, "Server", UINT64_MAX);
        const auto port = unsigned_of(o, "Port", UINT16_MAX);
        const auto capacity = o.contains("CapacityBytes") || hold
                                  ? unsigned_of(o, "CapacityBytes", UINT64_MAX)
                                  : std::optional<std::uint64_t>{0};
        const auto power = o.contains("Power") ? unsigned_of(o, "Power", UINT32_MAX)
                                               : std::optional<std::uint64_t>{0};
        if (!server || *server == 0 || !port || *port == 0 || !capacity ||
            (hold && *capacity == 0) || !power) {
            return error(400, "InvalidRequest",
                         "Server, Port and (for hold) CapacityBytes must be positive integers "
                         "(Power, if given, at most 2^32-1)");
        }
        std::optional<server_record> rec;
        ctx._servers->read([&](const data_state_machine& sm) {
            if (const auto* r = sm.servers().server(*server)) {
                rec = *r;
            }
        });
        if (!rec) {
            return error(404, "UnknownServer", "no server with that id is registered");
        }
        ak::hold::master::StorageServer s{.server_id = *server,
                                          .port = static_cast<std::uint16_t>(*port),
                                          .rack = rec->_domain._rack,
                                          .power = static_cast<std::uint32_t>(*power),
                                          .capacity_bytes = *capacity};
        if (rec->_storage_addresses.empty() ||
            inet_pton(AF_INET6, rec->_storage_addresses.front().c_str(), s.endpoint.data()) != 1) {
            return error(409, "NoStorageAddress",
                         "the server was registered without an IPv6 storage address");
        }
        if (!ctx._add_storage_server) {
            return error(503, "Unavailable", "no volume controller on this node");
        }
        const auto a = ctx._add_storage_server(s, backend);
        switch (a._outcome) {
            case storage_server_outcome::added:
                return {._status = 200,
                        ._body = json::serialize(json::object{{"Server", *server}})};
            case storage_server_outcome::refused:
                return error(409, "Refused", a._reason);
            case storage_server_outcome::unavailable:
                break;
        }
        return error(503, "Unavailable", "no volume controller answered; retry");
    }
    return error(400, "InvalidRequest", "unknown Op " + *op);
}

}  // namespace kythira::ec2
