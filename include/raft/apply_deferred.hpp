// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file apply_deferred.hpp
/// @brief The failure a state machine's `apply()` throws for an entry it
///        cannot apply yet but will once something outside the log arrives.

#include <stdexcept>

namespace kythira {

/// Thrown (or a type derived from it is thrown) by a state machine's
/// `apply()` when the entry cannot be applied *yet*: what it needs, such
/// as a key the node is still fetching, comes from outside the log and is
/// on its way. Nothing of the entry may have reached the state machine.
///
/// Under `application_failure_policy::halt` the node treats it like any
/// other failure for the log: application stops at the entry and is
/// retried on every heartbeat. What differs is the client waiting on the
/// entry. Any other failure is handed to that client, but this entry is
/// committed and will apply on a later retry, so failing the client would
/// report a write as failed that then lands. The client keeps waiting for
/// the retry instead, bounded by its own timeout.
///
/// The `retry` and `skip` policies ignore the distinction.
class apply_deferred : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

}  // namespace kythira
