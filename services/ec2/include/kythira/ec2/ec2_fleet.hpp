// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_fleet.hpp
/// @brief The fleet layer's link protocol: one `link_session` per helm
///        connection, over antikythera's record framing, and the data-layer
///        calls it makes (`.kiro/specs/ec2-compatible-api/` task 5, design
///        "Four layers, the fourth is the link", Requirements 5.1-5.3, 6.4).
///
/// A fleet node is stateless. For each connection it:
///
/// 1. waits for `hello` (the first record helm sends on every connection)
///    and closes the connection unless the hello names the server the
///    peer's certificate names (Requirement 5.2), or the data layer refuses
///    the server (unknown, or declared lost);
/// 2. decodes every `report` strictly, refuses one that names another
///    server, submits each batch to the data layer, and acknowledges
///    (`report_ack`) only up to what the data layer says is committed
///    (Requirement 5.3). A report helm replays after a reconnect is
///    deduplicated by the data layer, so the ack still moves on;
/// 3. sends what the data layer has for the server (`outbound`): signed
///    frames and envelopes from the outbox (task 6) and role certificates
///    (Requirement 5.7), each once per connection and again on the next,
///    where helm's and the roles' idempotence makes a resend harmless;
/// 4. closes on anything else: a record helm never sends, a record that
///    does not decode, or a framing error, since the stream is then out of
///    sync.
///
/// The session does no I/O: it takes the bytes the socket read and returns
/// the bytes to write. `ec2_link_listener.hpp` drives it over TLS; the
/// simulated backend (`ec2_sim_fleet.hpp`) drives it in-process with the
/// same codecs. It holds no signing key and no state beyond the connection
/// (Requirement 6.4): everything it sends was signed and committed by the
/// data layer.
///
/// `fleet_backend` is the data-layer surface a fleet node uses. Co-located,
/// `server_group_backend` proposes server-group commands in-process; split
/// (task 16), the same calls go over the data-layer API.
///
/// Built only under `KYTHIRA_EC2_FLEET`.

#include <kythira/ec2/ec2_server_group.hpp>

#include "proto/link.hpp"
#include "proto/report.hpp"

#include <algorithm>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace kythira::ec2 {

/// One record the data layer wants on a server's link, with the key that
/// says whether this connection has already carried it.
struct outbound_record {
    std::string _key;  ///< e.g. "cert/3/<report_seq>" or "outbox/<position>"
    ak::proto::RecordType _type = ak::proto::RecordType::envelope;
    std::vector<std::byte> _payload{};
};

/// What submitting a batch of reports came to.
struct submit_outcome {
    bool _ok = false;          ///< committed; false: refused or not committed in time
    std::uint64_t _acked = 0;  ///< every report up to here is committed
    bool _close = false;       ///< the server is refused (unknown, lost, wrong server)
};

/// The data-layer calls a fleet node makes. Implementations are
/// thread-safe; a call that cannot reach a committed answer returns
/// `_ok = false` and the session simply does not acknowledge.
class fleet_backend {
public:
    fleet_backend() = default;
    fleet_backend(const fleet_backend&) = delete;
    auto operator=(const fleet_backend&) -> fleet_backend& = delete;
    fleet_backend(fleet_backend&&) = delete;
    auto operator=(fleet_backend&&) -> fleet_backend& = delete;
    virtual ~fleet_backend() = default;

    /// A connection's hello. nullopt refuses the server; otherwise the
    /// committed report sequence of this boot (0 for a new boot).
    virtual auto link_up(std::uint64_t server, std::uint64_t boot, std::int64_t now_ms)
        -> std::optional<std::uint64_t> = 0;
    virtual auto link_down(std::uint64_t server, std::uint64_t boot, std::int64_t now_ms)
        -> void = 0;
    virtual auto submit(std::uint64_t server, std::uint64_t boot, std::int64_t now_ms,
                        std::vector<std::vector<std::byte>> reports) -> submit_outcome = 0;
    /// Everything that should be on this server's link now, in send order.
    virtual auto outbound(std::uint64_t server) -> std::vector<outbound_record> = 0;
};

/// The protocol state of one helm connection.
class link_session {
public:
    struct step {
        std::vector<std::byte> _out;  ///< bytes to write, in order
        bool _close = false;          ///< close after writing `_out`
        std::string _reason;          ///< why, when closing
    };

    /// `peer_server` is the server the peer's verified certificate names.
    link_session(std::uint64_t peer_server, fleet_backend& backend)
        : _peer{peer_server}, _backend{&backend} {}

    /// Bytes the socket read. Returns what to write, and whether to close.
    auto receive(std::span<const std::byte> bytes, std::int64_t now_ms) -> step {
        step out;
        if (_closed) {
            out._close = true;
            out._reason = _reason;
            return out;
        }
        _decoder.feed(bytes);
        std::vector<std::vector<std::byte>> batch;
        for (;;) {
            auto rec = _decoder.next();
            if (!rec) {
                return close(out, std::string("framing: ") + ak::proto::to_string(rec.error()));
            }
            if (!rec->has_value()) {
                break;
            }
            if (!handle(**rec, batch, now_ms, out)) {
                return out;
            }
        }
        if (!batch.empty()) {
            submit(std::move(batch), now_ms, out);
            if (out._close) {
                return out;
            }
        }
        if (_open) {
            append_outbound(out);
        }
        return out;
    }

    /// Called periodically: sends what the data layer added since.
    auto poll(std::int64_t /*now_ms*/) -> step {
        step out;
        if (_open && !_closed) {
            append_outbound(out);
        }
        return out;
    }

    /// The connection ended (either side). Tells the data layer once.
    auto closed(std::int64_t now_ms) -> void {
        if (_open && !_down_sent) {
            _down_sent = true;
            _backend->link_down(_peer, _boot, now_ms);
        }
        _closed = true;
    }

    [[nodiscard]] auto open() const noexcept -> bool { return _open && !_closed; }
    [[nodiscard]] auto server() const noexcept -> std::uint64_t { return _peer; }
    [[nodiscard]] auto boot() const noexcept -> std::uint64_t { return _boot; }
    [[nodiscard]] auto acked() const noexcept -> std::uint64_t { return _acked_sent; }

private:
    auto handle(const ak::proto::Record& rec, std::vector<std::vector<std::byte>>& batch,
                std::int64_t now_ms, step& out) -> bool {
        namespace p = ak::proto;
        if (!_open) {
            if (rec.type != p::RecordType::hello) {
                close(out, "a record before hello");
                return false;
            }
            const auto hello = p::decode_hello(rec.payload);
            if (!hello) {
                close(out, std::string("hello: ") + p::to_string(hello.error()));
                return false;
            }
            if (hello->server_id != _peer) {
                close(out, "hello names server " + std::to_string(hello->server_id) +
                               ", the certificate names " + std::to_string(_peer));
                return false;
            }
            const auto acked = _backend->link_up(_peer, hello->boot_id, now_ms);
            if (!acked) {
                close(out, "server " + std::to_string(_peer) + " is refused");
                return false;
            }
            _open = true;
            _boot = hello->boot_id;
            _acked_sent = 0;
            // Tell helm at once what is already committed in this boot, so
            // it can forget those reports even if it sends nothing new.
            if (*acked > 0) {
                append_ack(*acked, out);
            }
            return true;
        }
        if (rec.type != p::RecordType::report) {
            close(out, "record type " + std::to_string(static_cast<int>(rec.type)) +
                           " never comes from helm");
            return false;
        }
        const auto rep = p::decode_report(rec.payload);
        if (!rep) {
            close(out, std::string("report: ") + p::to_string(rep.error()));
            return false;
        }
        if (rep->server_id != _peer) {
            close(out, "a report names server " + std::to_string(rep->server_id));
            return false;
        }
        _batch_last = std::max(_batch_last, rep->report_seq);
        batch.push_back(rec.payload);
        return true;
    }

    auto submit(std::vector<std::vector<std::byte>> batch, std::int64_t now_ms, step& out) -> void {
        const auto last = std::exchange(_batch_last, 0);
        const auto r = _backend->submit(_peer, _boot, now_ms, std::move(batch));
        if (r._close) {
            close(out, "the data layer refused server " + std::to_string(_peer));
            return;
        }
        if (!r._ok) {
            // Not known to be committed: no ack, and the stream cannot go
            // on past the hole (the data layer accepts reports in sequence
            // only). Closing makes helm reconnect and replay everything it
            // holds; the data layer drops what it already has.
            close(out, "reports not committed");
            return;
        }
        append_ack(r._acked, out);
        if (r._acked < last) {
            close(out, "report gap after " + std::to_string(r._acked));
        }
    }

    auto append_ack(std::uint64_t seq, step& out) -> void {
        if (seq <= _acked_sent) {
            return;
        }
        _acked_sent = seq;
        const auto ack = ak::proto::encode_report_ack({.server_id = _peer, .report_seq = seq});
        if (ack) {
            append_record(ak::proto::RecordType::report_ack, *ack, out);
        }
    }

    auto append_outbound(step& out) -> void {
        for (auto& r : _backend->outbound(_peer)) {
            if (_sent.insert(r._key).second) {
                append_record(r._type, r._payload, out);
            }
        }
    }

    static auto append_record(ak::proto::RecordType type, std::span<const std::byte> payload,
                              step& out) -> void {
        auto framed = ak::proto::encode_record(type, payload);
        if (framed) {
            out._out.insert(out._out.end(), framed->begin(), framed->end());
        }
    }

    auto close(step& out, std::string reason) -> step& {
        out._close = true;
        out._reason = std::move(reason);
        _reason = out._reason;
        _closed = true;
        return out;
    }

    std::uint64_t _peer;
    fleet_backend* _backend;
    ak::proto::RecordDecoder _decoder;
    bool _open = false;
    bool _closed = false;
    bool _down_sent = false;
    std::uint64_t _boot = 0;
    std::uint64_t _acked_sent = 0;
    std::uint64_t _batch_last = 0;
    std::set<std::string> _sent{};
    std::string _reason{};
};

/// Proposes one server-group command and returns its applied result, or
/// nullopt when it was not committed (no leader, timeout). Co-located this
/// is the multi-raft host's propose on the server's group; tests use a
/// log over `server_group_state_machine`s.
using server_group_propose = std::function<std::optional<std::vector<std::byte>>(
    std::uint64_t server, std::vector<std::byte> command)>;

/// Reads the committed server record of `server` (the leader's state).
using server_group_read = std::function<std::optional<server_record>(std::uint64_t server)>;

/// Extra records for a server's link that other parts of the data layer
/// own (task 6's outbox). Appended after the server group's own.
using outbound_source = std::function<std::vector<outbound_record>(std::uint64_t server)>;

/// The co-located fleet backend over the server group.
class server_group_backend final : public fleet_backend {
public:
    server_group_backend(server_group_propose propose, server_group_read read,
                         outbound_source extra = {})
        : _propose{std::move(propose)}, _read{std::move(read)}, _extra{std::move(extra)} {}

    auto link_up(std::uint64_t server, std::uint64_t boot, std::int64_t now_ms)
        -> std::optional<std::uint64_t> override {
        const auto r =
            run(server, link_up_command{._server_id = server, ._boot_id = boot, ._now_ms = now_ms});
        if (!r || r->_status != server_group_status::ok) {
            return std::nullopt;
        }
        return r->_acked_seq;
    }

    auto link_down(std::uint64_t server, std::uint64_t boot, std::int64_t now_ms) -> void override {
        (void)run(server,
                  link_down_command{._server_id = server, ._boot_id = boot, ._now_ms = now_ms});
    }

    auto submit(std::uint64_t server, std::uint64_t boot, std::int64_t now_ms,
                std::vector<std::vector<std::byte>> reports) -> submit_outcome override {
        const auto r = run(server, submit_reports_command{._server_id = server,
                                                          ._boot_id = boot,
                                                          ._now_ms = now_ms,
                                                          ._reports = std::move(reports)});
        if (!r) {
            return {};
        }
        if (r->_status != server_group_status::ok) {
            return {._close = true};
        }
        return {._ok = true, ._acked = r->_acked_seq};
    }

    auto outbound(std::uint64_t server) -> std::vector<outbound_record> override {
        std::vector<outbound_record> out;
        if (const auto rec = _read(server)) {
            for (const auto& [slot, chain] : rec->_certificates) {
                ak::proto::RoleCertificate c{.server_id = server, .slot = slot, .chain = chain};
                auto payload = ak::proto::encode_role_certificate(c);
                if (payload) {
                    // Keyed by content: a renewed certificate is sent again.
                    out.push_back(
                        {._key = "cert/" + std::to_string(slot) + "/" +
                                 std::to_string(std::hash<std::string_view>{}(
                                     {reinterpret_cast<const char*>(chain.data()), chain.size()})),
                         ._type = ak::proto::RecordType::role_certificate,
                         ._payload = std::move(*payload)});
                }
            }
            // Frames are full snapshots: only the newest per key is kept,
            // and a new version is a new record key, so it is sent again.
            for (const auto& [key, f] : rec->_frames) {
                out.push_back({._key = "frame/" + key + "/" + std::to_string(f._version),
                               ._type = static_cast<ak::proto::RecordType>(f._type),
                               ._payload = f._payload});
            }
            // Envelopes in sequence order, stopping at the first command not
            // signed yet: hull runs a sequence number only above the last
            // one it ran, so sending seq n+1 before n would make n stale.
            // What hull already ran (the inventory says so) is not resent.
            for (const auto& [seq, c] : rec->_commands) {
                if (c._envelope.empty()) {
                    break;
                }
                if (seq <= rec->_reported_command_seq) {
                    continue;
                }
                // A host power order goes as its own link record (task 16b).
                out.push_back({._key = "env/" + std::to_string(seq),
                               ._type = c._type == k_host_power_command
                                            ? ak::proto::RecordType::host_power
                                            : ak::proto::RecordType::envelope,
                               ._payload = c._envelope});
            }
        }
        if (_extra) {
            auto more = _extra(server);
            out.insert(out.end(), std::make_move_iterator(more.begin()),
                       std::make_move_iterator(more.end()));
        }
        return out;
    }

private:
    auto run(std::uint64_t server, server_command c) -> std::optional<server_group_result> {
        auto bytes = _propose(server, encode_command(c));
        if (!bytes) {
            return std::nullopt;
        }
        return decode_server_result(*bytes);
    }

    server_group_propose _propose;
    server_group_read _read;
    outbound_source _extra;
};

}  // namespace kythira::ec2
