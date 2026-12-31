// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// Routing cell-scoped calls (`.kiro/specs/fleet-cells/` task 2,
// Requirements 2.1-2.3): a regional front end in front of two cells' front
// ends, each running its part through the trusted path. Calls split by the
// cells their IDs belong to and merge; describes without IDs fan out and
// page across cells; tags go to cells and the regional layer; a mismatched
// attach, malformed IDs, bad page tokens and a cell that is down; regional
// calls stay local; and the carried principal and request facts reach the
// cell's authorization.

#define BOOST_TEST_MODULE ec2_cell_routing_test
#include <boost/test/unit_test.hpp>

#include <kythira/ec2/ec2_cell_routing.hpp>
#include <kythira/ec2/ec2_cells.hpp>
#include <kythira/ec2/ec2_front_end.hpp>
#include <kythira/ec2/ec2_ids.hpp>

#include <algorithm>
#include <array>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ec2 = kythira::ec2;
namespace e = kythira::aws_ec2;
namespace az = kythira::aws_auth;
namespace sv4 = kythira::sigv4;
using ec2::id_kind;

namespace {

constexpr std::string_view k_account = "111122223333";
constexpr std::array<unsigned char, 32> k_page_key{1, 2, 3, 4, 5, 6, 7, 8};

auto vol(std::uint64_t n) -> std::string {
    return ec2::render_id(id_kind::volume, n);
}
auto inst(std::uint64_t n) -> std::string {
    return ec2::render_id(id_kind::instance, n);
}

auto element(const std::string& xml, std::string_view tag) -> std::string {
    const auto open = "<" + std::string(tag) + ">";
    const auto close = "</" + std::string(tag) + ">";
    const auto a = xml.find(open);
    const auto b = xml.find(close, a);
    if (a == std::string::npos || b == std::string::npos) {
        return {};
    }
    return xml.substr(a + open.size(), b - a - open.size());
}

/// Every `<id>` in `xml`, in order.
auto ids_in(const std::string& xml) -> std::vector<std::string> {
    std::vector<std::string> out;
    std::size_t at = 0;
    while ((at = xml.find("<id>", at)) != std::string::npos) {
        const auto end = xml.find("</id>", at);
        out.push_back(xml.substr(at + 4, end - at - 4));
        at = end;
    }
    return out;
}

/// Authenticates everyone as alice and records each authorization request.
struct recording_authorizer {
    az::principal_context who;
    std::vector<az::authz_request> seen;
    std::mutex m;

    recording_authorizer() {
        who.account = std::string(k_account);
        who.arn = "arn:aws:iam::" + std::string(k_account) + ":user/alice";
    }
    auto authenticate(const sv4::request&, const sv4::service_rules&) -> az::authn_result {
        return who;
    }
    auto authorize(const az::principal_context&, const az::authz_request& r) -> az::authz_decision {
        const std::scoped_lock l(m);
        seen.push_back(r);
        az::authz_decision d;
        d.allowed = r.action != "ec2:DeleteVolume";
        return d;
    }
};

/// One cell: its volumes and instances, and a front end over them that
/// answers the routed operations the way a cell's handlers would.
struct cell {
    ec2::cell_id _id = 0;
    std::set<std::uint64_t> _volumes;
    std::set<std::uint64_t> _instances;
    std::vector<std::string> _tagged;
    std::vector<e::params> _calls;
    recording_authorizer _auth;
    std::unique_ptr<ec2::front_end<recording_authorizer>> _fe;
    std::mutex _m;

    cell(ec2::cell_id id, std::set<std::uint64_t> volumes, std::set<std::uint64_t> instances)
        : _id(id), _volumes(std::move(volumes)), _instances(std::move(instances)) {
        _fe =
            std::make_unique<ec2::front_end<recording_authorizer>>(ec2::front_end_config{}, _auth);
        _fe->on("DescribeVolumes",
                {[this](ec2::call_context&, const e::params& p) { return prepare_volumes(p); },
                 [this](ec2::call_context&, const e::params& p) { return describe_volumes(p); }});
        _fe->on("TerminateInstances",
                {[](ec2::call_context&, const e::params& p) -> e::result<ec2::authz_plan> {
                     ec2::authz_plan plan;
                     for (const auto& id : p.list("InstanceId").value()) {
                         plan.on("instance", id);
                     }
                     return plan;
                 },
                 [this](ec2::call_context&, const e::params& p) -> e::result<std::string> {
                     record(p);
                     std::string items;
                     for (const auto& id : p.list("InstanceId").value()) {
                         if (!_instances.contains(*ec2::parse_id(id_kind::instance, id))) {
                             return e::make_error("InvalidInstanceID.NotFound", id);
                         }
                         items += "<item><instanceId>" + id + "</instanceId></item>";
                     }
                     return "<instancesSet>" + items + "</instancesSet>";
                 }});
        _fe->on("AttachVolume",
                {[](ec2::call_context&, const e::params& p) -> e::result<ec2::authz_plan> {
                     ec2::authz_plan plan;
                     plan.on("instance", std::string(*p.get("InstanceId")));
                     plan.on("volume", std::string(*p.get("VolumeId")));
                     return plan;
                 },
                 [this](ec2::call_context&, const e::params& p) -> e::result<std::string> {
                     record(p);
                     return "<cell>" + std::to_string(_id) + "</cell>";
                 }});
        _fe->on("DeleteVolume",
                {[](ec2::call_context&, const e::params& p) -> e::result<ec2::authz_plan> {
                     ec2::authz_plan plan;
                     plan.on("volume", std::string(*p.get("VolumeId")));
                     return plan;
                 },
                 [](ec2::call_context&, const e::params&) -> e::result<std::string> {
                     return std::string("<return>true</return>");
                 }});
        for (const auto* op : {"CreateTags", "RunInstances"}) {
            _fe->on(op,
                    {[](ec2::call_context&, const e::params&) -> e::result<ec2::authz_plan> {
                         ec2::authz_plan plan;
                         plan.on("instance", "*");
                         return plan;
                     },
                     [this](ec2::call_context& ctx, const e::params& p) -> e::result<std::string> {
                         record(p);
                         if (ctx._operation == "RunInstances") {
                             return "<cell>" + std::to_string(_id) + "</cell>";
                         }
                         for (const auto& id : p.list("ResourceId").value()) {
                             const std::scoped_lock l(_m);
                             _tagged.push_back(id);
                         }
                         return std::string("<return>true</return>");
                     }});
        }
    }

    void record(const e::params& p) {
        const std::scoped_lock l(_m);
        _calls.push_back(p);
    }

    auto prepare_volumes(const e::params& p) -> e::result<ec2::authz_plan> {
        ec2::authz_plan plan;
        const auto ids = p.list("VolumeId").value();
        if (ids.empty()) {
            plan.on("volume", "*");
        }
        for (const auto& id : ids) {
            plan.on("volume", id);
        }
        return plan;
    }

    // Lists this cell's volumes; with MaxResults a page, its token the last
    // volume number.
    auto describe_volumes(const e::params& p) -> e::result<std::string> {
        record(p);
        const auto ids = p.list("VolumeId").value();
        std::vector<std::uint64_t> out;
        if (!ids.empty()) {
            for (const auto& id : ids) {
                const auto n = *ec2::parse_id(id_kind::volume, id);
                if (!_volumes.contains(n)) {
                    return e::make_error("InvalidVolume.NotFound", id);
                }
                out.push_back(n);
            }
        } else {
            std::uint64_t after = 0;
            if (const auto t = p.get("NextToken")) {
                after = std::stoull(std::string(*t));
            }
            std::size_t max = 1000;
            if (const auto m = p.get("MaxResults")) {
                max = std::stoul(std::string(*m));
            }
            for (const auto n : _volumes) {
                if (n > after && out.size() < max) {
                    out.push_back(n);
                }
            }
        }
        std::string items;
        for (const auto n : out) {
            items += "<item><id>" + vol(n) + "</id></item>";
        }
        std::string body = items.empty() ? "<volumeSet/>" : "<volumeSet>" + items + "</volumeSet>";
        if (ids.empty() && !out.empty() && out.back() != *_volumes.rbegin()) {
            body += "<nextToken>" + std::to_string(out.back()) + "</nextToken>";
        }
        return body;
    }
};

/// A regional front end routing to cells 0, 1 and 2 (cell 0 the
/// pre-cells deployment's), with cell 2's volumes and instances in ranges
/// the directory grants it.
struct fixture {
    ec2::cell_directory_state_machine directory;
    std::map<ec2::cell_id, std::unique_ptr<cell>> cells;
    std::set<ec2::cell_id> down;
    recording_authorizer auth;
    ec2::front_end<recording_authorizer> fe{ec2::front_end_config{}, auth};
    std::unique_ptr<ec2::cell_dispatcher> dispatcher;
    std::vector<std::string> regional_tagged;
    int regional_calls = 0;
    std::optional<ec2::cell_id> placed_in;

    fixture() {
        auto reg = [&](const ec2::cell_directory_command& c) {
            directory.apply(ec2::encode_command(c), 1);
        };
        reg(ec2::register_cell_command{1, "c1"});
        reg(ec2::register_cell_command{2, "c2"});
        reg(ec2::record_range_command{{id_kind::volume, 100, 200, 1}});
        reg(ec2::record_range_command{{id_kind::volume, 200, 300, 2}});
        reg(ec2::record_range_command{{id_kind::instance, 100, 200, 1}});
        reg(ec2::record_range_command{{id_kind::instance, 200, 300, 2}});
        cells.emplace(0, std::make_unique<cell>(0, std::set<std::uint64_t>{1, 2},
                                                std::set<std::uint64_t>{1}));
        cells.emplace(1, std::make_unique<cell>(1, std::set<std::uint64_t>{101, 102, 103},
                                                std::set<std::uint64_t>{101, 102}));
        cells.emplace(2, std::make_unique<cell>(2, std::set<std::uint64_t>{201, 202},
                                                std::set<std::uint64_t>{201}));
        auto [cell_of, list] = ec2::directory_lookups(directory);
        ec2::cell_dispatch_hooks hooks;
        hooks._cell_of = cell_of;
        hooks._cells = list;
        hooks._call_cell = [this](ec2::cell_id c,
                                  const ec2::routed_call& call) -> e::result<std::string> {
            if (down.contains(c)) {
                return e::make_error(e::codes::unavailable, "cell down");
            }
            return cells.at(c)->_fe->handle_routed(call);
        };
        hooks._call_regional = [this](const ec2::routed_call& call) -> e::result<std::string> {
            ++regional_calls;
            for (const auto& id : call._params.list("ResourceId").value()) {
                regional_tagged.push_back(id);
            }
            return std::string("<return>true</return>");
        };
        hooks._place = [this](const ec2::routed_call&) -> e::result<ec2::cell_id> {
            if (placed_in) {
                return *placed_in;
            }
            return e::make_error("InsufficientInstanceCapacity", "no room");
        };
        dispatcher = std::make_unique<ec2::cell_dispatcher>(std::move(hooks), k_page_key);
        fe.set_router([this](const ec2::routed_call& c) { return dispatcher->route(c); });
        fe.on("CreateVpc", {[](ec2::call_context&, const e::params&) -> e::result<ec2::authz_plan> {
                                ec2::authz_plan p;
                                p.on("vpc", "*");
                                return p;
                            },
                            [this](ec2::call_context&, const e::params&) -> e::result<std::string> {
                                ++regional_calls;
                                return std::string("<vpc/>");
                            }});
    }

    auto call(std::string body) -> ec2::front_end_response {
        ec2::front_end_request r;
        r._method = "POST";
        r._path = "/";
        r._body = std::move(body) + "&Version=2016-11-15";
        r._source_ip = "198.51.100.7";
        r._headers = {{"Host", "ec2.us-east-1.amazonaws.com"},
                      {"Content-Type", "application/x-www-form-urlencoded"},
                      {"User-Agent", "aws-cli/2"}};
        return fe.handle(r);
    }
};

}  // namespace

BOOST_AUTO_TEST_CASE(route_table_is_sorted_and_names_model_operations) {
    for (std::size_t i = 1; i < ec2::k_cell_routes.size(); ++i) {
        BOOST_TEST((ec2::k_cell_routes.at(i - 1)._operation < ec2::k_cell_routes.at(i)._operation));
    }
    for (const auto& r : ec2::k_cell_routes) {
        BOOST_TEST(ec2::front_end_detail::find_model_operation(r._operation) != nullptr,
                   r._operation);
        BOOST_TEST((r._merge != ec2::cell_merge::item_set || !r._set.empty()), r._operation);
        BOOST_TEST(ec2::find_cell_route(r._operation) == &r);
    }
    BOOST_TEST(ec2::find_cell_route("CreateVpc") == nullptr);
    BOOST_TEST(ec2::find_cell_route("DescribeImages") == nullptr);
}

// Requirement 2.1: VPC objects are regional, run by the front end itself.
BOOST_AUTO_TEST_CASE(regional_calls_stay_local) {
    fixture f;
    const auto r = f.call("Action=CreateVpc&CidrBlock=10.0.0.0/16");
    BOOST_TEST(r._status == 200U);
    BOOST_TEST(f.regional_calls == 1);
    for (const auto& [_, c] : f.cells) {
        BOOST_TEST(c->_calls.empty());
    }
    // A cell-scoped operation the front end has no handler for is routed,
    // and a regional one it has none for is still UnsupportedOperation.
    BOOST_TEST(element(f.call("Action=DescribeImages")._body, "Code") == "UnsupportedOperation");
}

// Calls by ID go to the cells holding the IDs, each with only its own,
// renumbered; the answers merge in cell order.
BOOST_AUTO_TEST_CASE(describe_by_ids_splits_and_merges) {
    fixture f;
    const auto r =
        f.call("Action=DescribeVolumes&VolumeId.1=" + vol(201) + "&VolumeId.2=" + vol(101) +
               "&VolumeId.3=" + vol(2) + "&VolumeId.4=" + vol(103));
    BOOST_TEST(r._status == 200U, r._body);
    BOOST_TEST((ids_in(r._body) == std::vector<std::string>{vol(2), vol(101), vol(103), vol(201)}));
    BOOST_TEST(f.cells.at(1)->_calls.size() == 1U);
    const auto& p1 = f.cells.at(1)->_calls.front();
    BOOST_TEST((p1.list("VolumeId").value() == std::vector<std::string>{vol(101), vol(103)}));
    BOOST_TEST(!p1.contains("VolumeId.3"));
    BOOST_TEST((f.cells.at(2)->_calls.front().list("VolumeId").value() ==
                std::vector<std::string>{vol(201)}));
    BOOST_TEST(f.cells.at(0)->_calls.size() == 1U);
    // One cell: its answer unchanged.
    const auto one = f.call("Action=DescribeVolumes&VolumeId.1=" + vol(102));
    BOOST_TEST((ids_in(one._body) == std::vector<std::string>{vol(102)}));
    // A NotFound from any cell is the call's answer.
    const auto missing =
        f.call("Action=DescribeVolumes&VolumeId.1=" + vol(101) + "&VolumeId.2=" + vol(250));
    BOOST_TEST(element(missing._body, "Code") == "InvalidVolume.NotFound");
}

BOOST_AUTO_TEST_CASE(mutations_split_by_cell) {
    fixture f;
    const auto r = f.call("Action=TerminateInstances&InstanceId.1=" + inst(201) +
                          "&InstanceId.2=" + inst(101) + "&InstanceId.3=" + inst(1));
    BOOST_TEST(r._status == 200U, r._body);
    BOOST_TEST(element(r._body, "instancesSet").find(inst(201)) != std::string::npos);
    BOOST_TEST(f.cells.at(0)->_calls.size() == 1U);
    BOOST_TEST(f.cells.at(1)->_calls.size() == 1U);
    BOOST_TEST(f.cells.at(2)->_calls.size() == 1U);
}

// Requirement 1.3: an instance's volumes are in its cell, so attaching
// another cell's volume is refused like a zone mismatch, before any cell
// is asked.
BOOST_AUTO_TEST_CASE(attach_across_cells_is_a_zone_mismatch) {
    fixture f;
    const auto bad = f.call("Action=AttachVolume&Device=/dev/sdf&InstanceId=" + inst(101) +
                            "&VolumeId=" + vol(201));
    BOOST_TEST(element(bad._body, "Code") == "InvalidVolume.ZoneMismatch");
    BOOST_TEST(f.cells.at(1)->_calls.empty());
    const auto ok = f.call("Action=AttachVolume&Device=/dev/sdf&InstanceId=" + inst(201) +
                           "&VolumeId=" + vol(202));
    BOOST_TEST(element(ok._body, "cell") == "2");
}

BOOST_AUTO_TEST_CASE(malformed_ids_are_refused_by_kind) {
    fixture f;
    const auto r = f.call("Action=DescribeVolumes&VolumeId.1=vol-nope");
    BOOST_TEST(element(r._body, "Code") == "InvalidVolumeID.Malformed");
    const auto t = f.call("Action=TerminateInstances&InstanceId.1=" + vol(101));
    BOOST_TEST(element(t._body, "Code") == "InvalidInstanceID.Malformed");
}

// A describe without IDs asks every cell at once and returns everything.
BOOST_AUTO_TEST_CASE(describe_without_ids_fans_out) {
    fixture f;
    const auto r = f.call("Action=DescribeVolumes");
    BOOST_TEST(r._status == 200U, r._body);
    BOOST_TEST((ids_in(r._body) == std::vector<std::string>{vol(1), vol(2), vol(101), vol(102),
                                                            vol(103), vol(201), vol(202)}));
    BOOST_TEST(element(r._body, "nextToken").empty());
}

// With MaxResults, page by page across the cells; a page token is sealed
// for the operation and the account.
BOOST_AUTO_TEST_CASE(fan_out_pages_across_cells) {
    fixture f;
    f.cells.at(0)->_volumes.clear();  // an empty cell is skipped
    std::vector<std::string> all;
    std::string token;
    int pages = 0;
    do {
        std::string body = "Action=DescribeVolumes&MaxResults=2";
        if (!token.empty()) {
            body += "&NextToken=" + token;
        }
        const auto r = f.call(body);
        BOOST_REQUIRE_MESSAGE(r._status == 200U, r._body);
        const auto ids = ids_in(r._body);
        BOOST_TEST(ids.size() <= 2U);
        all.insert(all.end(), ids.begin(), ids.end());
        token = element(r._body, "nextToken");
        ++pages;
    } while (!token.empty() && pages < 10);
    BOOST_TEST((all == std::vector<std::string>{vol(101), vol(102), vol(103), vol(201), vol(202)}));
    // 101-102 | 103 (cell 1 ends) | 201-202.
    BOOST_TEST(pages == 3);
}

BOOST_AUTO_TEST_CASE(bad_page_tokens_are_refused) {
    fixture f;
    const auto first = f.call("Action=DescribeVolumes&MaxResults=1");
    const auto token = element(first._body, "nextToken");
    BOOST_REQUIRE(!token.empty());
    BOOST_TEST(element(f.call("Action=DescribeVolumes&NextToken=garbage")._body, "Code") ==
               "InvalidPaginationToken");
    // A token for another operation.
    BOOST_TEST(element(f.call("Action=DescribeVolumeStatus&NextToken=" + token)._body, "Code") ==
               "InvalidPaginationToken");
    // Paging cannot be combined with IDs that span cells.
    BOOST_TEST(element(f.call("Action=DescribeVolumes&MaxResults=5&VolumeId.1=" + vol(101) +
                              "&VolumeId.2=" + vol(201))
                           ._body,
                       "Code") == "InvalidParameterCombination");
}

// Requirement 2.3: a cell that is down is a retryable Unavailable for the
// calls that need it, and other cells' calls go on.
BOOST_AUTO_TEST_CASE(a_down_cell_fails_only_its_calls) {
    fixture f;
    f.down.insert(2);
    const auto r2 = f.call("Action=DescribeVolumes&VolumeId.1=" + vol(201));
    BOOST_TEST(r2._status == 503U);
    BOOST_TEST(e::retryable(element(r2._body, "Code")));
    const auto r1 = f.call("Action=DescribeVolumes&VolumeId.1=" + vol(101));
    BOOST_TEST(r1._status == 200U);
    // A fan-out needs every cell.
    BOOST_TEST(f.call("Action=DescribeVolumes")._status == 503U);
}

// Tags on cell resources go to their cells, the rest to the regional layer.
BOOST_AUTO_TEST_CASE(tags_go_where_their_resources_are) {
    fixture f;
    const auto r =
        f.call("Action=CreateTags&ResourceId.1=vpc-0000000000000000a&ResourceId.2=" + inst(101) +
               "&ResourceId.3=" + vol(201) + "&Tag.1.Key=team&Tag.1.Value=a");
    BOOST_TEST(r._status == 200U, r._body);
    BOOST_TEST(element(r._body, "return") == "true");
    BOOST_TEST((f.regional_tagged == std::vector<std::string>{"vpc-0000000000000000a"}));
    BOOST_TEST((f.cells.at(1)->_tagged == std::vector<std::string>{inst(101)}));
    BOOST_TEST((f.cells.at(2)->_tagged == std::vector<std::string>{vol(201)}));
    BOOST_TEST(f.cells.at(2)->_calls.front().get("Tag.1.Key").value_or("") == "team");
}

BOOST_AUTO_TEST_CASE(launches_go_where_placement_says) {
    fixture f;
    BOOST_TEST(element(f.call("Action=RunInstances&MinCount=1&MaxCount=1&ImageId=ami-1")._body,
                       "Code") == "InsufficientInstanceCapacity");
    f.placed_in = 2;
    const auto r = f.call("Action=RunInstances&MinCount=1&MaxCount=1&ImageId=ami-1");
    BOOST_TEST(element(r._body, "cell") == "2");
}

// The cell authorizes with the caller's principal and the request's
// facts, carried from the front end; DryRun stops in the cell.
BOOST_AUTO_TEST_CASE(cells_authorize_with_the_carried_request) {
    fixture f;
    const auto dry = f.call("Action=DescribeVolumes&DryRun=true&VolumeId.1=" + vol(101));
    BOOST_TEST(element(dry._body, "Code") == "DryRunOperation");
    BOOST_TEST(f.cells.at(1)->_calls.empty());
    const auto& seen = f.cells.at(1)->_auth.seen;
    BOOST_REQUIRE(!seen.empty());
    BOOST_TEST(seen.back().action == "ec2:DescribeVolumes");
    BOOST_TEST(seen.back().source_ip == "198.51.100.7");
    BOOST_TEST(seen.back().user_agent == "aws-cli/2");
    BOOST_TEST(seen.back().resource.find(vol(101)) != std::string::npos);
    // The regional front end authorized nothing itself.
    BOOST_TEST(f.auth.seen.empty());
    // A denial in the cell is the call's answer.
    BOOST_TEST(element(f.call("Action=DeleteVolume&VolumeId=" + vol(201))._body, "Code") ==
               "UnauthorizedOperation");
}

// Requirement 1.5: without a router, and with a router over a deployment
// that has only cell 0, the front end answers as it does today.
BOOST_AUTO_TEST_CASE(one_cell_answers_as_before) {
    recording_authorizer auth;
    cell only(0, {1, 2}, {1});
    ec2::cell_directory_state_machine directory;
    auto [cell_of, list] = ec2::directory_lookups(directory);
    ec2::cell_dispatcher d({._cell_of = cell_of,
                            ._cells = list,
                            ._call_cell =
                                [&](ec2::cell_id c, const ec2::routed_call& call) {
                                    BOOST_TEST(c == 0U);
                                    return only._fe->handle_routed(call);
                                },
                            ._call_regional = {},
                            ._place = {},
                            ._launch = {}},
                           k_page_key);
    ec2::front_end<recording_authorizer> fe{ec2::front_end_config{}, auth};
    fe.set_router([&](const ec2::routed_call& c) { return d.route(c); });
    ec2::front_end_request r;
    r._method = "POST";
    r._path = "/";
    r._headers = {{"Content-Type", "application/x-www-form-urlencoded"}};
    r._body = "Action=DescribeVolumes&MaxResults=1&Version=2016-11-15";
    const auto routed = fe.handle(r);
    const auto direct = only._fe->handle(r);
    BOOST_TEST(ids_in(routed._body) == ids_in(direct._body));
    // One cell pages with the cell's own token, passed through unchanged.
    BOOST_TEST(element(routed._body, "nextToken") == "1");
}
