// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// The read-only calls of refused features (`.kiro/specs/ec2-compatible-api/`
// task 13, Requirement 14.2): each answers its model list elements, empty,
// through the front end; a missing required parameter is still refused;
// the table matches the pinned model's output shapes and required
// parameters; the calls that change those features stay refused.

#define BOOST_TEST_MODULE ec2_empty_describes_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_empty_describes.hpp>
#include <kythira/ec2/ec2_front_end.hpp>

#include <boost/json.hpp>

#include <fstream>
#include <iterator>
#include <set>
#include <string>
#include <string_view>

namespace ec2 = kythira::ec2;
namespace az = kythira::aws_auth;
namespace sv4 = kythira::sigv4;

namespace {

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
    ec2::empty_describe_service svc;
    fixture() { svc.register_with(fe); }

    auto call(const std::string& body) -> ec2::front_end_response {
        ec2::front_end_request r;
        r._method = "POST";
        r._path = "/";
        r._body = body + "&Version=2016-11-15";
        r._headers = {{"Content-Type", "application/x-www-form-urlencoded"}};
        return fe.handle(r);
    }
};

auto model() -> const boost::json::object& {
    static const boost::json::value v = [] {
        std::ifstream in(KYTHIRA_EC2_MODEL);
        const std::string text{std::istreambuf_iterator<char>(in), {}};
        return boost::json::parse(text);
    }();
    return v.as_object();
}

/// A value for a required parameter the front end's parser accepts.
auto with_required(const ec2::empty_describe& row) -> std::string {
    std::string out = "Action=" + std::string(row._operation);
    for (const auto name : row._required) {
        if (name == "HostIdSet") {
            out += "&HostIdSet.1=h-0123456789abcdef0";
        } else if (name == "TargetCapacity") {
            out += "&TargetCapacity=1";
        } else if (name == "StartTime") {
            out += "&StartTime=2027-01-01T00:00:00Z";
        } else {
            out += "&" + std::string(name) + "=x-0123456789abcdef0";
        }
    }
    return out;
}

}  // namespace

BOOST_AUTO_TEST_CASE(each_answers_its_lists_empty) {
    fixture f;
    for (const auto& row : ec2::empty_describes()) {
        const auto r = f.call(with_required(row));
        BOOST_TEST_INFO(row._operation << ": " << r._body);
        BOOST_TEST(r._status == 200U);
        BOOST_TEST(r._body.find("<" + std::string(row._operation) + "Response") !=
                   std::string::npos);
        for (const auto list : row._lists) {
            BOOST_TEST(r._body.find("<" + std::string(list) + "/>") != std::string::npos);
        }
    }
}

BOOST_AUTO_TEST_CASE(a_missing_required_parameter_is_refused) {
    fixture f;
    for (const auto& row : ec2::empty_describes()) {
        if (row._required.empty()) {
            continue;
        }
        const auto r = f.call("Action=" + std::string(row._operation));
        BOOST_TEST_INFO(row._operation << ": " << r._body);
        BOOST_TEST(r._status == 400U);
        BOOST_TEST(r._body.find("<Code>MissingParameter</Code>") != std::string::npos);
    }
}

BOOST_AUTO_TEST_CASE(no_datafeed_subscription_is_not_found) {
    fixture f;
    const auto r = f.call("Action=DescribeSpotDatafeedSubscription");
    BOOST_TEST(r._status == 400U);
    BOOST_TEST(r._body.find("InvalidSpotDatafeed.NotFound") != std::string::npos);
}

BOOST_AUTO_TEST_CASE(the_table_matches_the_model) {
    const auto& ops = model().at("operations").as_object();
    const auto& shapes = model().at("shapes").as_object();
    std::set<std::string_view> seen;
    for (const auto& row : ec2::empty_describes()) {
        BOOST_TEST_INFO(row._operation);
        BOOST_TEST(seen.insert(row._operation).second);
        BOOST_REQUIRE(ops.contains(row._operation));
        const auto& op = ops.at(row._operation).as_object();
        std::set<std::string> lists;
        const auto& out = shapes.at(op.at("output").at("shape").as_string()).as_object();
        for (const auto& [name, m] : out.at("members").as_object()) {
            const auto& shape = shapes.at(m.at("shape").as_string()).as_object();
            if (shape.at("type").as_string() == "list") {
                const auto* loc = m.as_object().if_contains("locationName");
                lists.insert(loc != nullptr ? std::string(loc->as_string()) : std::string(name));
            }
        }
        const std::set<std::string> ours(row._lists.begin(), row._lists.end());
        BOOST_TEST((ours == lists));
        std::set<std::string> required;
        const auto& in = shapes.at(op.at("input").at("shape").as_string()).as_object();
        if (const auto* r = in.if_contains("required")) {
            for (const auto& v : r->as_array()) {
                required.insert(std::string(v.as_string()));
            }
        }
        const std::set<std::string> ours_required(row._required.begin(), row._required.end());
        BOOST_TEST((ours_required == required));
    }
}

BOOST_AUTO_TEST_CASE(changes_to_those_features_stay_refused) {
    fixture f;
    for (const auto* op : {"CreateTransitGateway", "RequestSpotInstances", "AllocateHosts",
                           "CreatePlacementGroup", "RebootInstances"}) {
        const auto r = f.call("Action=" + std::string(op));
        BOOST_TEST_INFO(op << ": " << r._body);
        BOOST_TEST(r._status == 400U);
        BOOST_TEST(r._body.find("UnsupportedOperation") != std::string::npos);
    }
}
