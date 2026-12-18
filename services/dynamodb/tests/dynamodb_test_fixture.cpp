// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// dynamodb_test_fixture.hpp's constructors, compiled once for every test
// that uses the fixture: registering each API with the front end
// instantiates all of its handlers over local_backend.

#include <boost/test/unit_test.hpp>

#include "dynamodb_test_fixture.hpp"

namespace dynamodb_test {

fixture::fixture() : fixture(ddb::prefix_range("t/")) {}

fixture::fixture(kythira::key_range items_of) : items_range(std::move(items_of)) {
    auth.register_service(ddb::dynamodb_static_roles());
    ddb::front_end_config cfg;
    cfg.advertised_endpoint = "localhost:8000";
    fe = std::make_unique<ddb::front_end<az::static_key_authorizer>>(cfg, auth);
    tables.register_with(*fe);
    items.register_with(*fe);
    queries.register_with(*fe);
    batches.register_with(*fe);
    transactions.register_with(*fe);
    ttl.register_with(*fe);
    partiql.register_with(*fe);
    streams.register_with(*fe);
}

}  // namespace dynamodb_test
