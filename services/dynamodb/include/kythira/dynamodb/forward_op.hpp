// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// How a node hands `raft_backend` and `remote_backend` the answer to an op
// it forwarded over a `forward_client`: the one place that decides whether
// a failed forward may be tried again.

#include <kythira/dynamodb/forward_link.hpp>
#include <kythira/dynamodb/op_wire.hpp>

#include <optional>
#include <string>

namespace kythira::dynamodb {

/// `op` sent to `peer` for `raft_backend` or `remote_backend`: the peer's
/// answer; none when it was not reached or refused the call, so the
/// backend tries again; and for an op that may change state whose request
/// went out but whose answer never came, `lost_answer`'s error, so the
/// backend does not run it a second time (the client gets a 500, as AWS
/// answers an outcome it cannot vouch for). The layer migration container
/// scenario (independent layers task 8) showed the retry: a counter's
/// compare-and-set whose forward lost its answer while voters were being
/// killed ran again, failed the condition its own first run had changed,
/// and the client was told its write had not happened.
[[nodiscard]] inline auto forward_op(const forward_client& client,
                                     const std::optional<forward_peer>& peer, const std::string& op)
    -> std::optional<std::string> {
    if (!peer) {
        return std::nullopt;
    }
    const auto reply = client.exchange_op(*peer, op);
    if (reply.answered && reply.status == 200) {
        return reply.body;
    }
    if (reply.written && !reply.answered) {
        return raft_backend_detail::lost_answer(op);
    }
    return std::nullopt;
}

}  // namespace kythira::dynamodb
