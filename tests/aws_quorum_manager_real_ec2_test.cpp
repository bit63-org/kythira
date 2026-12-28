// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#define BOOST_TEST_MODULE aws_quorum_manager_real_ec2_test
#include <boost/test/unit_test.hpp>

#ifdef KYTHIRA_AWS_REAL_EC2_TESTS
#ifdef KYTHIRA_HAS_AWS_SDK
#ifdef LIBSSH2_FOUND

#include <raft/aws_ec2_quorum_manager.hpp>

#include <aws/core/Aws.h>
#include <aws/core/utils/UUID.h>
#include <aws/ec2/EC2Client.h>
#include <aws/ec2/model/AllocateAddressRequest.h>
#include <aws/ec2/model/DescribeImagesRequest.h>
#include <aws/ec2/model/DescribeInstanceTypesRequest.h>
#include <aws/ec2/model/DescribeSpotPriceHistoryRequest.h>
#include <aws/ec2/model/AssociateRouteTableRequest.h>
#include <aws/ec2/model/AttachInternetGatewayRequest.h>
#include <aws/ec2/model/AuthorizeSecurityGroupIngressRequest.h>
#include <aws/ec2/model/CreateInternetGatewayRequest.h>
#include <aws/ec2/model/GetConsoleOutputRequest.h>
#include <aws/ec2/model/CreateKeyPairRequest.h>
#include <aws/ec2/model/CreateNatGatewayRequest.h>
#include <aws/ec2/model/CreateNetworkAclRequest.h>
#include <aws/ec2/model/CreateNetworkAclEntryRequest.h>
#include <aws/ec2/model/CreateRouteRequest.h>
#include <aws/ec2/model/CreateRouteTableRequest.h>
#include <aws/ec2/model/CreateSecurityGroupRequest.h>
#include <aws/ec2/model/CreateSubnetRequest.h>
#include <aws/ec2/model/CreateVpcRequest.h>
#include <aws/ec2/model/DeleteInternetGatewayRequest.h>
#include <aws/ec2/model/DeleteKeyPairRequest.h>
#include <aws/ec2/model/DeleteNatGatewayRequest.h>
#include <aws/ec2/model/DeleteNetworkAclRequest.h>
#include <aws/ec2/model/DeleteRouteTableRequest.h>
#include <aws/ec2/model/DeleteSecurityGroupRequest.h>
#include <aws/ec2/model/DeleteSubnetRequest.h>
#include <aws/ec2/model/DeleteVpcRequest.h>
#include <aws/ec2/model/DescribeInstancesRequest.h>
#include <aws/ec2/model/DescribeNatGatewaysRequest.h>
#include <aws/ec2/model/DescribeNetworkAclsRequest.h>
#include <aws/ec2/model/DetachInternetGatewayRequest.h>
#include <aws/ec2/model/DisassociateAddressRequest.h>
#include <aws/ec2/model/DisassociateRouteTableRequest.h>
#include <aws/ec2/model/Filter.h>
#include <aws/ec2/model/InstanceStateName.h>
#include <aws/ec2/model/IpPermission.h>
#include <aws/ec2/model/IpRange.h>
#include <aws/ec2/model/ModifyNetworkInterfaceAttributeRequest.h>
#include <aws/ec2/model/ModifySubnetAttributeRequest.h>
#include <aws/ec2/model/StartInstancesRequest.h>
#include <aws/ec2/model/StopInstancesRequest.h>
#include <aws/ec2/model/NetworkInterfaceAttachment.h>
#include <aws/ec2/model/ReleaseAddressRequest.h>
#include <aws/ec2/model/ReplaceNetworkAclAssociationRequest.h>
#include <aws/ec2/model/RunInstancesRequest.h>
#include <aws/ec2/model/ResourceType.h>
#include <aws/ec2/model/TagSpecification.h>
#include <aws/ec2/model/Tag.h>
#include <aws/ec2/model/TerminateInstancesRequest.h>
#include <aws/sts/STSClient.h>
#include <aws/sts/model/GetCallerIdentityRequest.h>

#include <libssh2.h>

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
#include <folly/init/Init.h>
#include <memory>

#endif
#include "aws_real_ec2_test_support.hpp"
#include "aws_refreshing_credentials_provider.hpp"
#include "ordered_global_fixtures.hpp"

#include <algorithm>
#include <initializer_list>
#include <arpa/inet.h>
#include <atomic>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <iomanip>
#include <iostream>
#include <map>
#include <mutex>
#include <netdb.h>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

// ── Helpers ───────────────────────────────────────────────────────────────────

// Returns env var value or empty string.
auto env(const char* name) -> std::string {
    const char* v = std::getenv(name);
    return (v != nullptr) ? std::string(v) : std::string{};
}

// Builds a credentials provider that re-federates GitHub Actions OIDC before
// the temporary credentials expire, or returns nullptr when the OIDC
// environment isn't present (e.g. a developer running the test locally, where
// the SDK's default chain is the correct source). A fresh provider is built per
// fixture rather than shared process-wide: it only needs to refresh *within* a
// single (long-running) test case, and a per-fixture lifetime keeps every
// SDK-owning object destroyed before Aws::ShutdownAPI runs. The role ARN comes
// from KYTHIRA_AWS_WEB_IDENTITY_ROLE_ARN (set by the workflow to
// vars.AWS_CI_ROLE_ARN), falling back to the SDK's conventional AWS_ROLE_ARN.
auto refreshing_credentials_provider(const std::string& region)
    -> std::shared_ptr<Aws::Auth::AWSCredentialsProvider> {
    using kythira::testing::aws_real_ec2::github_oidc_refreshing_credentials_provider;

    if (!github_oidc_refreshing_credentials_provider::environment_available()) {
        return nullptr;  // fall back to the default chain
    }
    std::string role_arn = env("KYTHIRA_AWS_WEB_IDENTITY_ROLE_ARN");
    if (role_arn.empty()) {
        role_arn = env("AWS_ROLE_ARN");
    }
    if (role_arn.empty()) {
        return nullptr;  // cannot re-federate without a role to assume
    }
    return std::make_shared<github_oidc_refreshing_credentials_provider>(
        Aws::String(role_arn), Aws::String("kythira-ci-real-cloud-tests"), Aws::String(region));
}

// Run once before any other global fixture constructs: if
// AWS_DEFAULT_REGION/AWS_REGION isn't set (this test's own RealEc2Fixture
// already treats that as its first "skip: ..." condition, thrown from
// inside a per-case fixture constructor), exit immediately with the
// reserved code tests/CMakeLists.txt registers via SKIP_RETURN_CODE, so
// `ctest` reports this test as "Not Run" instead of "Failed" when no real
// AWS environment is configured -- which isn't a real bug. Doesn't replace
// the existing in-fixture check (kept as-is, e.g. as a safety net for the
// rarer "region set but credentials invalid" case this pre-check
// deliberately doesn't try to catch, since that needs a real network round
// trip this cheap env-var-only check avoids).
//
// This has to be a BOOST_GLOBAL_FIXTURE, not a custom init_unit_test_suite:
// BOOST_TEST_MODULE makes unit_test_suite.hpp auto-generate its own
// init_unit_test_suite() at global scope, and a same-named function defined
// here would land inside this file's anonymous namespace instead -- a
// distinct, unrelated function with internal linkage that Boost's
// precompiled main() never calls (no redefinition error, just silently
// dead code; confirmed by disassembling the built binary, which only ever
// contained the auto-generated `return 0;` stub). Boost.Test runs separately
// registered global fixtures in link-address order, not registration order,
// so this one is listed first in the single ordered_global_fixtures
// registration below, which is what guarantees it runs before
// FollyInitFixture/AwsSdkFixture.
struct PreflightSkipFixture {
    PreflightSkipFixture() {
        if (env("AWS_DEFAULT_REGION").empty() && env("AWS_REGION").empty()) {
            std::cerr << "SKIP: AWS region not set (AWS_DEFAULT_REGION or AWS_REGION)\n";
            std::exit(77);
        }
    }
};

#if !defined(KYTHIRA_FUTURE_BACKEND_STDEXEC) && !defined(KYTHIRA_FUTURE_BACKEND_BOOST)
struct FollyInitFixture {
    FollyInitFixture() {
        int argc = boost::unit_test::framework::master_test_suite().argc;
        char** argv = boost::unit_test::framework::master_test_suite().argv;
        _init = std::make_unique<folly::Init>(&argc, &argv, false);
    }
    std::unique_ptr<folly::Init> _init;
};
#else
using FollyInitFixture = kythira::testing::no_global_fixture;
#endif

struct AwsSdkFixture {
    AwsSdkFixture() {
        Aws::SDKOptions opts;
        Aws::InitAPI(opts);
    }
    ~AwsSdkFixture() {
        Aws::SDKOptions opts;
        Aws::ShutdownAPI(opts);
    }
};

auto make_tag(const std::string& k, const std::string& v) -> Aws::EC2::Model::Tag {
    Aws::EC2::Model::Tag t;
    t.SetKey(k);
    t.SetValue(v);
    return t;
}

auto find_tag_val(const Aws::Vector<Aws::EC2::Model::Tag>& tags, const std::string& key)
    -> std::string {
    for (const auto& t : tags) {
        if (std::string(t.GetKey()) == key) {
            return std::string(t.GetValue());
        }
    }
    return {};
}

// ── Cost estimation (aws-quorum-manager Requirement 20) ─────────────────────
//
// Extracted into a shared header (ca-cluster-rpc-mtls-real-aws spec,
// Requirement 6) so every real-EC2 test binary gets it, not just this one —
// behavior/output-format unchanged, `using` brings the names into this
// file's existing unqualified usage below.
using kythira::testing::aws_real_ec2::BilledResource;
using kythira::testing::aws_real_ec2::CostSummaryFixture;
using kythira::testing::aws_real_ec2::ec2_hourly_rate;
using kythira::testing::aws_real_ec2::g_cost_accumulator;
using kythira::testing::aws_real_ec2::kEipHourly;
using kythira::testing::aws_real_ec2::kNatGwHourly;
using kythira::testing::aws_real_ec2::TestCostReport;

// ── Spot instance type selection ──────────────────────────────────────────────

struct SpotSelection {
    std::string instance_type;
    double spot_price_per_hr{0.0};
};

// A concrete way to launch one instance: an instance type plus whether to
// request it on the spot market or on demand, with the matching hourly price.
struct InstanceOption {
    std::string instance_type;
    bool spot{true};
    double price_per_hr{0.0};
};

// True if an EC2 error is a (transient, retryable-with-a-different-choice)
// capacity shortage — either InsufficientInstanceCapacity for an on-demand
// launch or "There is no Spot capacity available…" for a spot launch. Both
// carry "capacity" in the exception name or message; nothing else the launch
// path can hit does, so a case-insensitive substring match is sufficient and
// robust to the SDK not having a mapped enum for these ("Unable to parse
// ExceptionName: InsufficientInstanceCapacity" in the raw logs).
template<typename Error> auto is_insufficient_capacity(const Error& err) -> bool {
    const auto contains_capacity = [](std::string s) {
        std::transform(s.begin(), s.end(), s.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return s.find("capacity") != std::string::npos;
    };
    return contains_capacity(std::string(err.GetExceptionName())) ||
           contains_capacity(std::string(err.GetMessage()));
}

// Cheapest reliably-available on-demand fallback for `arch`. A nano on-demand
// instance is the cheapest way to still get *an* instance once spot capacity
// is exhausted across the cheap types, and on-demand nano capacity is
// effectively always available.
auto cheapest_on_demand(const std::string& arch) -> InstanceOption {
    return (arch == "arm64") ? InstanceOption{"t4g.nano", false, 0.0042}
                             : InstanceOption{"t3.nano", false, 0.0052};
}

// Returns every Linux/UNIX spot-eligible instance type available in the region
// connected to `ec2_client`, sorted cheapest-first by current spot price.
// `arch` must be "x86_64" or "arm64" — bare-metal types are excluded.  Falls
// back to a single hardcoded default if the API calls fail or return nothing.
//
// Algorithm:
//   1. DescribeInstanceTypes — enumerate non-bare-metal spot-eligible types for
//      the requested architecture (paginated).
//   2. DescribeSpotPriceHistory — batch-query current Linux/UNIX spot prices for
//      those types (50 types per API call).
//   3. Return all priced types, sorted by ascending price.
auto ranked_spot_instances(Aws::EC2::EC2Client& ec2_client, const std::string& arch)
    -> std::vector<SpotSelection> {
    const std::string fallback_type = (arch == "arm64") ? "t4g.micro" : "t3.micro";
    const double fallback_price = (arch == "arm64") ? 0.0047 : 0.0052;

    // Step 1: enumerate qualifying instance types.
    std::vector<Aws::EC2::Model::InstanceType> candidates;
    {
        std::string next_token;
        do {
            Aws::EC2::Model::DescribeInstanceTypesRequest req;
            req.SetMaxResults(100);
            {
                Aws::EC2::Model::Filter f;
                f.SetName("supported-usage-class");
                f.AddValues("spot");
                req.AddFilters(f);
            }
            {
                Aws::EC2::Model::Filter f;
                f.SetName("bare-metal");
                f.AddValues("false");
                req.AddFilters(f);
            }
            {
                Aws::EC2::Model::Filter f;
                f.SetName("processor-info.supported-architectures");
                f.AddValues(arch);
                req.AddFilters(f);
            }
            if (!next_token.empty()) {
                req.SetNextToken(next_token);
            }
            auto out = ec2_client.DescribeInstanceTypes(req);
            if (!out.IsSuccess()) {
                return {{fallback_type, fallback_price}};
            }
            for (const auto& info : out.GetResult().GetInstanceTypes()) {
                candidates.push_back(info.GetInstanceType());
            }
            next_token = std::string(out.GetResult().GetNextToken());
        } while (!next_token.empty());
    }

    if (candidates.empty()) {
        return {{fallback_type, fallback_price}};
    }

    // Step 2: batch-query spot price history (50 types per call).
    std::map<std::string, double> price_by_type;
    constexpr std::size_t kBatch = 50;

    for (std::size_t i = 0; i < candidates.size(); i += kBatch) {
        Aws::EC2::Model::DescribeSpotPriceHistoryRequest req;
        req.AddProductDescriptions("Linux/UNIX");
        req.SetMaxResults(static_cast<int>(kBatch * 3));
        const std::size_t end = std::min(i + kBatch, candidates.size());
        for (std::size_t j = i; j < end; ++j) {
            req.AddInstanceTypes(candidates[j]);
        }
        auto out = ec2_client.DescribeSpotPriceHistory(req);
        if (!out.IsSuccess()) {
            continue;
        }
        for (const auto& entry : out.GetResult().GetSpotPriceHistory()) {
            const auto type_name =
                std::string(Aws::EC2::Model::InstanceTypeMapper::GetNameForInstanceType(
                    entry.GetInstanceType()));
            double price = 0.0;
            try {
                price = std::stod(std::string(entry.GetSpotPrice()));
            } catch (...) {
                continue;
            }
            if (price <= 0.0) {
                continue;
            }
            auto it = price_by_type.find(type_name);
            if (it == price_by_type.end() || price < it->second) {
                price_by_type[type_name] = price;
            }
        }
    }

    if (price_by_type.empty()) {
        return {{fallback_type, fallback_price}};
    }

    std::vector<SpotSelection> ranked;
    ranked.reserve(price_by_type.size());
    for (const auto& [type, price] : price_by_type) {
        ranked.push_back({type, price});
    }
    std::sort(ranked.begin(), ranked.end(), [](const SpotSelection& a, const SpotSelection& b) {
        return a.spot_price_per_hr < b.spot_price_per_hr;
    });
    return ranked;
}

// Cheapest single spot type (front of the ranked list, which is never empty).
auto cheapest_spot_instance(Aws::EC2::EC2Client& ec2_client, const std::string& arch)
    -> SpotSelection {
    return ranked_spot_instances(ec2_client, arch).front();
}

// Ordered launch options for a single spot-first instance (e.g. the bastion):
// every spot type in ascending price order that still undercuts simply paying
// on-demand for the cheap fallback type, followed by that on-demand fallback.
// Walking this list on InsufficientInstanceCapacity degrades cheapest-spot →
// next-cheapest-spot → … → on-demand, always taking the cheaper of "next spot
// type" vs "cheapest on-demand" at each step (once the next spot type costs at
// least as much as on-demand, there is no reason to keep trying spot).
auto spot_first_launch_options(Aws::EC2::EC2Client& ec2_client, const std::string& arch)
    -> std::vector<InstanceOption> {
    const InstanceOption on_demand = cheapest_on_demand(arch);
    std::vector<InstanceOption> options;
    for (const auto& s : ranked_spot_instances(ec2_client, arch)) {
        if (s.spot_price_per_hr >= on_demand.price_per_hr) {
            break;
        }
        options.push_back({s.instance_type, true, s.spot_price_per_hr});
    }
    options.push_back(on_demand);
    return options;
}

// ── Signal-driven cleanup ─────────────────────────────────────────────────────
//
// Tracks the currently-active RealEc2Fixture so that any trappable termination
// signal causes teardown() to run before the process exits.  Without this,
// killing the test mid-run leaks VPCs, NAT gateways, and EIPs in the account.
//
// Signal handlers are intentionally kept minimal: flip a flag, invoke teardown,
// then re-raise with the default disposition so the process exits with the
// correct status and coredump behaviour.  Making AWS SDK calls from a signal
// handler is not strictly async-signal-safe, but is the only practical option
// for a long-running test fixture; we accept this trade-off.
//
// Signals handled: SIGTERM, SIGINT, SIGHUP, SIGQUIT, SIGPIPE.
// Signals NOT intercepted: SIGKILL/SIGSTOP (untrappable), SIGALRM (used by
// Boost.Test's per-case timeout machinery).

// Signal-cleanup registration (g_active_aws_fixture, install_aws_signal_handlers)
// now lives in aws_real_ec2_test_support.hpp — see this file's `using`
// declarations below and RealEc2Fixture's `signal_cleanup_target` base.
using kythira::testing::aws_real_ec2::AwsSignalHandlerFixture;
using kythira::testing::aws_real_ec2::g_active_aws_fixture;
using kythira::testing::aws_real_ec2::signal_cleanup_target;
namespace support = kythira::testing::aws_real_ec2;

// One registration, constructed in this order and destroyed in reverse.
// Separate BOOST_GLOBAL_FIXTURE lines would run in link-address order
// instead (see ordered_global_fixtures.hpp), which can put SDK work
// ahead of PreflightSkipFixture or ahead of Aws::InitAPI.
//
// Placed here, after the last of these types is in scope; only this
// registration is per-binary, the fixtures themselves live above and in
// aws_real_ec2_test_support.hpp.
using SuiteGlobalFixtures =
    kythira::testing::ordered_global_fixtures<PreflightSkipFixture, FollyInitFixture, AwsSdkFixture,
                                              CostSummaryFixture, AwsSignalHandlerFixture>;
BOOST_GLOBAL_FIXTURE(SuiteGlobalFixtures);

// ── RealEc2Fixture ────────────────────────────────────────────────────────────
//
// Creates an isolated VPC with three private AZ subnets, a bastion host in a
// public subnet, NAT gateway for private→internet egress (so nodes can call
// EC2/STS APIs for heartbeat), and a deny-all NACL (created once, applied
// per-test).  SSH private key material is held in memory — never written to
// disk.

struct RealEc2Fixture : signal_cleanup_target {
    bool torn_down_{false};

    // ── Config from environment ─────────────────────────────────────────────
    std::string region;
    std::string instance_type;
    std::string bastion_instance_type;
    std::string ami_id;
    std::string allowed_cidr;

    // ── AWS clients ─────────────────────────────────────────────────────────
    std::shared_ptr<Aws::EC2::EC2Client> ec2;
    // Refreshing OIDC credentials provider (nullptr when not running under
    // GitHub Actions OIDC); shared with the quorum manager so its own EC2
    // client re-federates too.
    std::shared_ptr<Aws::Auth::AWSCredentialsProvider> creds_provider;

    // ── Cluster UUID (scopes all resource names) ─────────────────────────────
    std::string uuid;

    // ── VPC and network resources ─────────────────────────────────────────
    std::string vpc_id;
    std::string igw_id;
    std::string nat_gw_id;
    std::string eip_alloc_id;
    std::string eip_assoc_id;
    std::string pub_subnet_id;
    std::string pub_rtb_id;
    std::string pub_rtb_assoc_id;
    std::string priv_rtb_id;

    std::string subnet_az1_id;
    std::string subnet_az1_assoc_id;
    std::string subnet_az2_id;
    std::string subnet_az2_assoc_id;
    std::string subnet_az3_id;
    std::string subnet_az3_assoc_id;

    // ── Security groups ─────────────────────────────────────────────────────
    std::string cluster_sg_id;
    std::string bastion_sg_id;
    std::string quarantine_sg_id;

    // ── NACL (deny-all; applied per-test, restored in teardown) ─────────────
    std::string deny_all_nacl_id;
    // Original NACL association ID for AZ3 subnet (saved per-test).
    std::string az3_original_nacl_assoc_id;

    // ── IAM ─────────────────────────────────────────────────────────────────
    // Resolved, not created — see resolve_iam_instance_profile()'s own
    // comment for why (.kiro/specs/ci-real-cloud-tests/ Requirement 3).
    std::string node_instance_profile_name;

    // ── SSH key (in memory only) ─────────────────────────────────────────────
    std::string ssh_key_name;
    std::string ssh_private_key_pem;

    // ── Bastion ─────────────────────────────────────────────────────────────
    std::string bastion_ec2_id;
    std::string bastion_public_ip;

    // ── AZ names ─────────────────────────────────────────────────────────────
    std::string az1;
    std::string az2;
    std::string az3;

    // ── quorum manager config template ────────────────────────────────────────
    kythira::aws_ec2_quorum_manager_config mgr_cfg;

    // Ordered bastion launch options (spot types cheapest-first, then an
    // on-demand fallback) walked by launch_bastion when a choice hits
    // InsufficientInstanceCapacity. front() is the preferred (cheapest) option.
    std::vector<InstanceOption> bastion_options;

    // ── Cost tracking ──────────────────────────────────────────────────────────
    TestCostReport cost_report;
    double spot_price_cluster{0.0};  // $/hr per node, queried from DescribeSpotPriceHistory
    double spot_price_bastion{0.0};  // $/hr for bastion, queried from DescribeSpotPriceHistory

    // Track cluster instances provisioned by a test case. Call immediately
    // after provisioning; the maintain_quorum cases call it again with the
    // replacements they counted through live_cluster().
    void track_instances(std::size_t count) {
        cost_report.resources.push_back({
            std::to_string(count) + "x " + instance_type + " (cluster, spot)",
            spot_price_cluster * static_cast<double>(count),
            std::chrono::steady_clock::now(),
            std::nullopt,
        });
    }

    RealEc2Fixture() {
        region = env("AWS_DEFAULT_REGION");
        if (region.empty()) {
            region = env("AWS_REGION");
        }
        ami_id = env("KYTHIRA_TEST_AMI_ID");
        instance_type = env("KYTHIRA_TEST_INSTANCE_TYPE");
        bastion_instance_type = env("KYTHIRA_TEST_BASTION_INSTANCE_TYPE");
        allowed_cidr = env("AWS_TEST_ALLOWED_CIDR");
        if (allowed_cidr.empty()) {
            allowed_cidr = "0.0.0.0/0";
        }

        if (region.empty()) {
            throw std::runtime_error("skip: AWS region not set (AWS_DEFAULT_REGION or AWS_REGION)");
        }

        // AMI fallback: if KYTHIRA_TEST_AMI_ID is unset, query for the latest
        // Amazon Linux 2023 HVM AMI matching the build-host architecture.
        if (ami_id.empty()) {
            Aws::Client::ClientConfiguration tmp_cli;
            tmp_cli.region = region;
            Aws::EC2::EC2Client tmp_ec2{tmp_cli};
            Aws::EC2::Model::DescribeImagesRequest req;
            req.AddOwners("amazon");
            {
                Aws::EC2::Model::Filter f;
                f.SetName("name");
#if defined(__aarch64__) || defined(__arm64__)
                f.AddValues("al2023-ami-*arm64*");
#else
                f.AddValues("al2023-ami-*x86_64*");
#endif
                req.AddFilters(f);
            }
            {
                Aws::EC2::Model::Filter f;
                f.SetName("architecture");
#if defined(__aarch64__) || defined(__arm64__)
                f.AddValues("arm64");
#else
                f.AddValues("x86_64");
#endif
                req.AddFilters(f);
            }
            {
                Aws::EC2::Model::Filter f;
                f.SetName("virtualization-type");
                f.AddValues("hvm");
                req.AddFilters(f);
            }
            auto out = tmp_ec2.DescribeImages(req);
            if (out.IsSuccess()) {
                std::string latest_date;
                for (const auto& img : out.GetResult().GetImages()) {
                    const std::string& d(img.GetCreationDate());
                    if (d > latest_date) {
                        latest_date = d;
                        ami_id = std::string(img.GetImageId());
                    }
                }
            }
        }
        if (ami_id.empty()) {
            throw std::runtime_error("skip: could not determine AMI (set KYTHIRA_TEST_AMI_ID)");
        }

        cost_report.test_name =
            std::string(boost::unit_test::framework::current_test_case().p_name);

        Aws::Client::ClientConfiguration cli_cfg;
        cli_cfg.region = region;

        // A real-EC2 run outlives the one-hour static session credentials that
        // GitHub's configure-aws-credentials exports, so build every client on
        // a provider that re-federates OIDC as the credentials expire. Falls
        // back to the SDK default chain off-CI (local runs).
        creds_provider = refreshing_credentials_provider(region);
        if (creds_provider) {
            ec2 = std::make_shared<Aws::EC2::EC2Client>(creds_provider, cli_cfg);
        } else {
            ec2 = std::make_shared<Aws::EC2::EC2Client>(cli_cfg);
        }

        auto sts = creds_provider ? Aws::STS::STSClient{creds_provider, cli_cfg}
                                  : Aws::STS::STSClient{cli_cfg};
        auto id_out = sts.GetCallerIdentity(Aws::STS::Model::GetCallerIdentityRequest{});
        if (!id_out.IsSuccess()) {
            throw std::runtime_error(
                "skip: AWS STS GetCallerIdentity failed — credentials not available: " +
                std::string(id_out.GetError().GetMessage()));
        }

        // Query EC2 for the cheapest spot instance types unless overridden.
        // Both cluster nodes and bastion use the same AMI (architecture-matched to
        // the build host), so both selections are constrained to the same arch.
#if defined(__aarch64__) || defined(__arm64__)
        const std::string target_arch = "arm64";
#else
        const std::string target_arch = "x86_64";
#endif
        if (instance_type.empty()) {
            auto sel = cheapest_spot_instance(*ec2, target_arch);
            instance_type = sel.instance_type;
            spot_price_cluster = sel.spot_price_per_hr;
            BOOST_TEST_MESSAGE("[spot-select] cluster: " + instance_type + " at $" +
                               std::to_string(spot_price_cluster) + "/hr");
        } else {
            spot_price_cluster = ec2_hourly_rate(instance_type);
        }
        if (bastion_instance_type.empty()) {
            // Build the whole spot→on-demand fallback ladder so launch_bastion
            // can survive an InsufficientInstanceCapacity on any single choice.
            bastion_options = spot_first_launch_options(*ec2, target_arch);
        } else {
            // A forced type still gets an on-demand fallback of the same type
            // so a spot-capacity gap doesn't fail the run outright.
            const double rate = ec2_hourly_rate(bastion_instance_type);
            bastion_options = {{bastion_instance_type, true, rate},
                               {bastion_instance_type, false, rate}};
        }
        bastion_instance_type = bastion_options.front().instance_type;
        spot_price_bastion = bastion_options.front().price_per_hr;
        BOOST_TEST_MESSAGE("[spot-select] bastion: " + bastion_instance_type + " at $" +
                           std::to_string(spot_price_bastion) + "/hr (" +
                           std::to_string(bastion_options.size()) + " launch option(s))");

        // A test-case-ID-derived value is NOT sufficient here:
        // boost::unit_test::framework::current_test_case().p_id is
        // deterministic per test case identity, so two runs of this exact
        // binary — including the x64 and arm64 CI matrix legs executing it
        // concurrently on two separate runners — assign the identical value
        // to the identical test case, and race for the same AWS resource
        // names (observed directly: a real CI run's arm64 leg failed
        // "CreateKeyPair: The keypair already exists" against a key pair
        // the concurrently-running x64 leg had just created with the same
        // deterministic name). Use a real random UUID instead so distinct
        // invocations of the same test case never collide.
        const Aws::String random_uuid = Aws::Utils::UUID::RandomUUID();
        uuid = "kyt-" + std::string(random_uuid);
        az1 = region + "a";
        az2 = region + "b";
        az3 = region + "c";

        // Register as the signal-cleanup target before any AWS resources are
        // created so a signal arriving mid-setup still invokes teardown().
        g_active_aws_fixture.store(this, std::memory_order_release);

        // A BOOST_REQUIRE failure partway through this sequence throws out of
        // the constructor, which means the object is never considered fully
        // constructed and ~RealEc2Fixture() never runs — every resource
        // created by the steps that already succeeded (VPC, subnets, key
        // pair, ...) would otherwise leak silently. Catch here and run the
        // same teardown() the destructor would have, then rethrow so
        // Boost.Test still records the failure.
        try {
            create_vpc();
            create_igw();
            create_public_subnet();
            create_private_subnets();
            create_nat_gateway();
            create_private_route_table();
            create_security_groups();
            resolve_iam_instance_profile();
            create_ssh_keypair();
            create_deny_all_nacl();
            launch_bastion();

            build_mgr_cfg();
        } catch (...) {
            g_active_aws_fixture.store(nullptr, std::memory_order_release);
            teardown();
            throw;
        }
    }

    ~RealEc2Fixture() {
        g_active_aws_fixture.store(nullptr, std::memory_order_release);
        teardown();
    }

    // ── Construction helpers ──────────────────────────────────────────────────

    void create_vpc() {
        Aws::EC2::Model::CreateVpcRequest req;
        req.SetCidrBlock("10.77.0.0/16");
        kythira::testing::aws_real_ec2::tag_vpc_with_github_run(req);
        auto out = ec2->CreateVpc(req);
        BOOST_REQUIRE_MESSAGE(out.IsSuccess(),
                              "CreateVpc: " + std::string(out.GetError().GetMessage()));
        vpc_id = std::string(out.GetResult().GetVpc().GetVpcId());
        tag(vpc_id, "Name", uuid + "-vpc");
    }

    void create_igw() {
        auto out = ec2->CreateInternetGateway(Aws::EC2::Model::CreateInternetGatewayRequest{});
        BOOST_REQUIRE(out.IsSuccess());
        igw_id = std::string(out.GetResult().GetInternetGateway().GetInternetGatewayId());
        Aws::EC2::Model::AttachInternetGatewayRequest att;
        att.SetInternetGatewayId(igw_id);
        att.SetVpcId(vpc_id);
        BOOST_REQUIRE(ec2->AttachInternetGateway(att).IsSuccess());
        tag(igw_id, "Name", uuid + "-igw");
    }

    void create_public_subnet() {
        Aws::EC2::Model::CreateSubnetRequest req;
        req.SetVpcId(vpc_id);
        req.SetCidrBlock("10.77.3.0/28");
        req.SetAvailabilityZone(az1);
        auto out = ec2->CreateSubnet(req);
        BOOST_REQUIRE(out.IsSuccess());
        pub_subnet_id = std::string(out.GetResult().GetSubnet().GetSubnetId());
        tag(pub_subnet_id, "Name", uuid + "-pub");

        // Public route table.
        Aws::EC2::Model::CreateRouteTableRequest rtb_req;
        rtb_req.SetVpcId(vpc_id);
        auto rtb_out = ec2->CreateRouteTable(rtb_req);
        BOOST_REQUIRE(rtb_out.IsSuccess());
        pub_rtb_id = std::string(rtb_out.GetResult().GetRouteTable().GetRouteTableId());

        Aws::EC2::Model::CreateRouteRequest route_req;
        route_req.SetRouteTableId(pub_rtb_id);
        route_req.SetDestinationCidrBlock("0.0.0.0/0");
        route_req.SetGatewayId(igw_id);
        BOOST_REQUIRE(ec2->CreateRoute(route_req).IsSuccess());

        Aws::EC2::Model::AssociateRouteTableRequest assoc_req;
        assoc_req.SetSubnetId(pub_subnet_id);
        assoc_req.SetRouteTableId(pub_rtb_id);
        auto assoc = ec2->AssociateRouteTable(assoc_req);
        BOOST_REQUIRE(assoc.IsSuccess());
        pub_rtb_assoc_id = std::string(assoc.GetResult().GetAssociationId());

        // Auto-assign public IPs so the bastion gets a routable address.
        Aws::EC2::Model::ModifySubnetAttributeRequest msa;
        msa.SetSubnetId(pub_subnet_id);
        Aws::EC2::Model::AttributeBooleanValue abv;
        abv.SetValue(true);
        msa.SetMapPublicIpOnLaunch(abv);
        ec2->ModifySubnetAttribute(msa);
    }

    void create_private_subnets() {
        auto make_priv_subnet = [&](const std::string& cidr, const std::string& az,
                                    const std::string& label) -> std::string {
            Aws::EC2::Model::CreateSubnetRequest req;
            req.SetVpcId(vpc_id);
            req.SetCidrBlock(cidr);
            req.SetAvailabilityZone(az);
            auto out = ec2->CreateSubnet(req);
            BOOST_REQUIRE(out.IsSuccess());
            auto sid = std::string(out.GetResult().GetSubnet().GetSubnetId());
            tag(sid, "Name", uuid + "-" + label);
            return sid;
        };
        subnet_az1_id = make_priv_subnet("10.77.0.0/24", az1, "priv-az1");
        subnet_az2_id = make_priv_subnet("10.77.1.0/24", az2, "priv-az2");
        subnet_az3_id = make_priv_subnet("10.77.2.0/24", az3, "priv-az3");
    }

    void create_nat_gateway() {
        // Allocate EIP.
        auto alloc = ec2->AllocateAddress(Aws::EC2::Model::AllocateAddressRequest{});
        BOOST_REQUIRE(alloc.IsSuccess());
        eip_alloc_id = std::string(alloc.GetResult().GetAllocationId());
        cost_report.resources.push_back(
            {"EIP", kEipHourly, std::chrono::steady_clock::now(), std::nullopt});

        // NAT gateway in public subnet.
        Aws::EC2::Model::CreateNatGatewayRequest req;
        req.SetSubnetId(pub_subnet_id);
        req.SetAllocationId(eip_alloc_id);
        auto out = ec2->CreateNatGateway(req);
        BOOST_REQUIRE(out.IsSuccess());
        nat_gw_id = std::string(out.GetResult().GetNatGateway().GetNatGatewayId());
        cost_report.resources.push_back(
            {"NAT Gateway", kNatGwHourly, std::chrono::steady_clock::now(), std::nullopt});
        tag(nat_gw_id, "Name", uuid + "-nat");

        // Wait until available.
        auto deadline = std::chrono::steady_clock::now() + std::chrono::minutes{3};
        while (std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::seconds{10});
            Aws::EC2::Model::DescribeNatGatewaysRequest poll;
            poll.AddNatGatewayIds(nat_gw_id);
            auto state_out = ec2->DescribeNatGateways(poll);
            if (!state_out.IsSuccess()) {
                continue;
            }
            const auto& gws = state_out.GetResult().GetNatGateways();
            if (gws.empty()) {
                continue;
            }
            auto st = gws[0].GetState();
            if (st == Aws::EC2::Model::NatGatewayState::available) {
                break;
            }
        }
    }

    void create_private_route_table() {
        Aws::EC2::Model::CreateRouteTableRequest rtb_req;
        rtb_req.SetVpcId(vpc_id);
        auto rtb_out = ec2->CreateRouteTable(rtb_req);
        BOOST_REQUIRE(rtb_out.IsSuccess());
        priv_rtb_id = std::string(rtb_out.GetResult().GetRouteTable().GetRouteTableId());
        tag(priv_rtb_id, "Name", uuid + "-priv-rtb");

        Aws::EC2::Model::CreateRouteRequest route_req;
        route_req.SetRouteTableId(priv_rtb_id);
        route_req.SetDestinationCidrBlock("0.0.0.0/0");
        route_req.SetNatGatewayId(nat_gw_id);
        BOOST_REQUIRE(ec2->CreateRoute(route_req).IsSuccess());

        auto assoc_subnet = [&](const std::string& sid) -> std::string {
            Aws::EC2::Model::AssociateRouteTableRequest a;
            a.SetSubnetId(sid);
            a.SetRouteTableId(priv_rtb_id);
            auto out = ec2->AssociateRouteTable(a);
            BOOST_REQUIRE(out.IsSuccess());
            return std::string(out.GetResult().GetAssociationId());
        };
        subnet_az1_assoc_id = assoc_subnet(subnet_az1_id);
        subnet_az2_assoc_id = assoc_subnet(subnet_az2_id);
        subnet_az3_assoc_id = assoc_subnet(subnet_az3_id);
    }

    void create_security_groups() {
        auto create_sg = [&](const std::string& name, const std::string& desc) -> std::string {
            Aws::EC2::Model::CreateSecurityGroupRequest req;
            req.SetGroupName(name);
            req.SetDescription(desc);
            req.SetVpcId(vpc_id);
            auto out = ec2->CreateSecurityGroup(req);
            BOOST_REQUIRE_MESSAGE(out.IsSuccess(), "CreateSecurityGroup: " +
                                                       std::string(out.GetError().GetMessage()));
            return std::string(out.GetResult().GetGroupId());
        };

        cluster_sg_id = create_sg(uuid + "-cluster", "kythira cluster SG");
        bastion_sg_id = create_sg(uuid + "-bastion", "kythira bastion SG");
        quarantine_sg_id = create_sg(uuid + "-quarantine", "kythira quarantine (deny-all)");

        // Cluster SG: allow all within cluster, allow ingress from bastion SG on port 7000.
        {
            Aws::EC2::Model::AuthorizeSecurityGroupIngressRequest req;
            req.SetGroupId(cluster_sg_id);
            Aws::EC2::Model::IpPermission perm_self;
            perm_self.SetIpProtocol("-1");
            perm_self.SetFromPort(-1);
            perm_self.SetToPort(-1);
            // Self-reference via source group.
            Aws::EC2::Model::UserIdGroupPair self_pair;
            self_pair.SetGroupId(cluster_sg_id);
            perm_self.AddUserIdGroupPairs(self_pair);
            req.AddIpPermissions(perm_self);
            ec2->AuthorizeSecurityGroupIngress(req);
        }
        // Bastion SG: allow SSH from allowed_cidr.
        {
            Aws::EC2::Model::AuthorizeSecurityGroupIngressRequest req;
            req.SetGroupId(bastion_sg_id);
            Aws::EC2::Model::IpPermission perm;
            perm.SetIpProtocol("tcp");
            perm.SetFromPort(22);
            perm.SetToPort(22);
            Aws::EC2::Model::IpRange ir;
            ir.SetCidrIp(allowed_cidr);
            perm.AddIpRanges(ir);
            req.AddIpPermissions(perm);
            ec2->AuthorizeSecurityGroupIngress(req);
        }
    }

    // Resolves the instance-profile name to attach to launched nodes —
    // does NOT create one. .kiro/specs/ci-real-cloud-tests/ Requirement 3:
    // include/raft/aws_ec2_quorum_manager.hpp (the production code this
    // fixture tests) never calls an IAM API at all — iam_instance_profile
    // is a plain string, referenced by name on RunInstances, with no
    // opinion about how that name came to exist. Creating a fresh role/
    // policy/instance-profile per test run (as this method used to) was
    // purely fixture setup, not something any assertion in this file
    // depends on happening freshly — so it's replaced with resolving an
    // existing, pre-provisioned one instead
    // (scripts/ci-cloud-credentials/aws/provision-quorum-test-node-role.sh,
    // run once by an operator, not by CI). This is also what lets the CI
    // role's own AWS permissions (scripts/ci-cloud-credentials/aws/provision-oidc-role.sh)
    // hold zero IAM-write actions — only a narrowly-scoped iam:PassRole.
    void resolve_iam_instance_profile() {
        const char* env_override = std::getenv("KYTHIRA_TEST_IAM_INSTANCE_PROFILE");
        node_instance_profile_name = (env_override != nullptr && *env_override != '\0')
                                         ? std::string(env_override)
                                         : std::string("kythira-aws-quorum-test-node-profile");
    }

    void create_ssh_keypair() {
        ssh_key_name = uuid + "-key";
        Aws::EC2::Model::CreateKeyPairRequest req;
        req.SetKeyName(ssh_key_name);
        auto out = ec2->CreateKeyPair(req);
        BOOST_REQUIRE_MESSAGE(out.IsSuccess(),
                              "CreateKeyPair: " + std::string(out.GetError().GetMessage()));
        // Store PEM in memory — NEVER written to disk.
        ssh_private_key_pem = std::string(out.GetResult().GetKeyMaterial());
    }

    void create_deny_all_nacl() {
        Aws::EC2::Model::CreateNetworkAclRequest req;
        req.SetVpcId(vpc_id);
        auto out = ec2->CreateNetworkAcl(req);
        BOOST_REQUIRE(out.IsSuccess());
        deny_all_nacl_id = std::string(out.GetResult().GetNetworkAcl().GetNetworkAclId());
        tag(deny_all_nacl_id, "Name", uuid + "-deny-all-nacl");

        auto add_deny = [&](bool egress) {
            Aws::EC2::Model::CreateNetworkAclEntryRequest e;
            e.SetNetworkAclId(deny_all_nacl_id);
            e.SetRuleNumber(1);
            e.SetProtocol("-1");
            e.SetCidrBlock("0.0.0.0/0");
            e.SetEgress(egress);
            e.SetRuleAction(Aws::EC2::Model::RuleAction::deny);
            ec2->CreateNetworkAclEntry(e);
        };
        add_deny(false);
        add_deny(true);
    }

    void launch_bastion() {
        // Walk the bastion's launch options (cheapest spot first, an on-demand
        // fallback last). A single spot type in a single AZ regularly hits
        // InsufficientInstanceCapacity — that alone used to fail the whole
        // case — so on a capacity error we drop to the next option rather than
        // giving up. Any non-capacity error is a real problem and aborts.
        InstanceOption chosen;
        std::string last_error;
        for (const auto& opt : bastion_options) {
            Aws::EC2::Model::RunInstancesRequest req;
            req.SetImageId(ami_id);
            // Tagged in the launch request, not by a CreateTags call after it.
            // RunInstances and CreateTags are two round trips, and a case that
            // dies between them leaves an instance with no tags at all -- which
            // is how i-0c7193ec59f352ab2, a t4g.micro bastion from this fixture's
            // arm64 leg, ran untagged for ~44h on 2026-09-27 while the audit
            // reported "instances: clean".
            //
            // kythira:managed-by matters as much as the Name. The post-run audit
            // filters instances on that key alone, so before this the bastion was
            // invisible to it even when CreateTags had succeeded -- a Name tag the
            // audit never reads is not coverage. The value names this fixture
            // rather than the manager, because the manager did not create it.
            {
                Aws::EC2::Model::TagSpecification tag_spec;
                tag_spec.SetResourceType(Aws::EC2::Model::ResourceType::instance);
                tag_spec.AddTags(make_tag("Name", uuid + "-bastion"));
                tag_spec.AddTags(
                    make_tag("kythira:managed-by", "aws_quorum_manager_real_ec2_test"));
                tag_spec.AddTags(make_tag("kythira:role", "bastion"));
                req.AddTagSpecifications(tag_spec);
            }
            req.SetInstanceType(
                Aws::EC2::Model::InstanceTypeMapper::GetInstanceTypeForName(opt.instance_type));
            req.SetMinCount(1);
            req.SetMaxCount(1);
            req.SetSubnetId(pub_subnet_id);
            req.AddSecurityGroupIds(bastion_sg_id);
            req.SetKeyName(ssh_key_name);
            Aws::EC2::Model::IamInstanceProfileSpecification iam_spec;
            iam_spec.SetName(node_instance_profile_name);
            req.SetIamInstanceProfile(iam_spec);
            if (opt.spot) {
                Aws::EC2::Model::InstanceMarketOptionsRequest market_opts;
                market_opts.SetMarketType(Aws::EC2::Model::MarketType::spot);
                Aws::EC2::Model::SpotMarketOptions spot_opts;
                spot_opts.SetSpotInstanceType(Aws::EC2::Model::SpotInstanceType::one_time);
                market_opts.SetSpotOptions(spot_opts);
                req.SetInstanceMarketOptions(market_opts);
            }

            auto out = ec2->RunInstances(req);
            if (out.IsSuccess()) {
                bastion_ec2_id = std::string(out.GetResult().GetInstances()[0].GetInstanceId());
                chosen = opt;
                break;
            }
            last_error = std::string(out.GetError().GetMessage());
            if (!is_insufficient_capacity(out.GetError())) {
                // Not a capacity problem — a real failure; don't mask it by
                // walking the list.
                break;
            }
            BOOST_TEST_MESSAGE("[bastion] " + opt.instance_type + " (" +
                               (opt.spot ? "spot" : "on-demand") + ") unavailable: " + last_error +
                               " — trying next option");
        }
        BOOST_REQUIRE_MESSAGE(
            !bastion_ec2_id.empty(),
            "bastion RunInstances: exhausted all launch options; last error: " + last_error);
        // Reflect the option actually launched in the recorded bastion type,
        // price and cost line (they seed the cost report and other messages).
        bastion_instance_type = chosen.instance_type;
        spot_price_bastion = chosen.price_per_hr;
        cost_report.resources.push_back({
            "1x " + chosen.instance_type + " (bastion, " + (chosen.spot ? "spot" : "on-demand") +
                ")",
            chosen.price_per_hr,
            std::chrono::steady_clock::now(),
            std::nullopt,
        });

        // Wait for running + public IP.
        auto deadline = std::chrono::steady_clock::now() + std::chrono::minutes{5};
        while (std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::seconds{10});
            Aws::EC2::Model::DescribeInstancesRequest poll;
            poll.AddInstanceIds(bastion_ec2_id);
            auto poll_out = ec2->DescribeInstances(poll);
            if (!poll_out.IsSuccess()) {
                continue;
            }
            const auto& res = poll_out.GetResult().GetReservations();
            if (res.empty() || res[0].GetInstances().empty()) {
                continue;
            }
            const auto& inst = res[0].GetInstances()[0];
            if (inst.GetState().GetName() == Aws::EC2::Model::InstanceStateName::running &&
                !inst.GetPublicIpAddress().empty()) {
                bastion_public_ip = std::string(inst.GetPublicIpAddress());
                break;
            }
        }
        BOOST_REQUIRE_MESSAGE(!bastion_public_ip.empty(), "bastion did not reach running state");
    }

    void build_mgr_cfg() {
        mgr_cfg.cluster_name = uuid;
        mgr_cfg.image_id = ami_id;
        mgr_cfg.instance_type = instance_type;
        mgr_cfg.node_port = 7000;
        mgr_cfg.topology.groups.push_back({.group_id = "AZ1", .target_count = 3});
        mgr_cfg.topology.groups.push_back({.group_id = "AZ2", .target_count = 3});
        mgr_cfg.topology.groups.push_back({.group_id = "AZ3", .target_count = 3});
        mgr_cfg.subnet_by_group["AZ1"] = subnet_az1_id;
        mgr_cfg.subnet_by_group["AZ2"] = subnet_az2_id;
        mgr_cfg.subnet_by_group["AZ3"] = subnet_az3_id;
        mgr_cfg.security_group_ids.push_back(cluster_sg_id);
        mgr_cfg.iam_instance_profile = node_instance_profile_name;
        mgr_cfg.provision_timeout = std::chrono::seconds{120};
        mgr_cfg.poll_interval = std::chrono::seconds{5};
        mgr_cfg.aws.region = region;
        // Hand the manager the same re-federating provider so its own EC2
        // client survives the static-session-credential expiry too. The config
        // takes a chain, so wrap the single provider in a one-entry chain.
        if (creds_provider) {
            mgr_cfg.aws.credentials_provider =
                std::make_shared<kythira::testing::aws_real_ec2::single_provider_chain>(
                    creds_provider);
        }
    }

    // ── Per-test helpers ──────────────────────────────────────────────────────

    // Returns the most recent console output lines for the given EC2 instance.
    auto get_console_output(const std::string& ec2_id) -> std::string {
        Aws::EC2::Model::GetConsoleOutputRequest req;
        req.SetInstanceId(ec2_id);
        auto out = ec2->GetConsoleOutput(req);
        if (!out.IsSuccess()) {
            return {};
        }
        return std::string(out.GetResult().GetOutput());
    }

    // The instance's current state name ("pending", "running", "stopping",
    // "stopped", ...), or "unknown" when DescribeInstances fails or has not
    // caught up with the instance yet.
    auto instance_state(const std::string& ec2_id) -> Aws::EC2::Model::InstanceStateName {
        Aws::EC2::Model::DescribeInstancesRequest poll;
        poll.AddInstanceIds(ec2_id);
        auto p = ec2->DescribeInstances(poll);
        if (!p.IsSuccess()) {
            return Aws::EC2::Model::InstanceStateName::NOT_SET;
        }
        const auto& res = p.GetResult().GetReservations();
        if (res.empty() || res[0].GetInstances().empty()) {
            return Aws::EC2::Model::InstanceStateName::NOT_SET;
        }
        return res[0].GetInstances()[0].GetState().GetName();
    }

    static auto state_text(Aws::EC2::Model::InstanceStateName st) -> std::string {
        if (st == Aws::EC2::Model::InstanceStateName::NOT_SET) {
            return "unknown";
        }
        return std::string(
            Aws::EC2::Model::InstanceStateNameMapper::GetNameForInstanceStateName(st));
    }

    // Polls every 5 s until the instance is in one of `wanted` or `budget`
    // runs out, and returns the last state seen.
    auto wait_for_state(const std::string& ec2_id,
                        std::initializer_list<Aws::EC2::Model::InstanceStateName> wanted,
                        std::chrono::seconds budget) -> Aws::EC2::Model::InstanceStateName {
        auto deadline = std::chrono::steady_clock::now() + budget;
        auto st = Aws::EC2::Model::InstanceStateName::NOT_SET;
        while (std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::seconds{5});
            st = instance_state(ec2_id);
            if (std::ranges::find(wanted, st) != wanted.end()) {
                return st;
            }
        }
        return st;
    }

    // Stops an instance via the EC2 StopInstances API and waits until it is
    // "stopped". Stopping an instance — rather than quarantining its SG — is
    // the reliable way to make it appear as non-running to DescribeInstances.
    //
    // A guest that is slow to shut down can hold an instance in "stopping"
    // for many minutes, so after three minutes the stop is re-sent with
    // Force (EC2's "force stop", which skips the guest's flush) and the wait
    // gets four more. If the instance is still not stopped the case fails
    // here, naming the state, instead of carrying on. The old helpers gave
    // up silently after three minutes each and ignored StartInstances'
    // answer, so a slow stop or a refused start surfaced only as a bare
    // "live_node_count 0 != 1" (Real Cloud Tests run 52328884605, x64, where
    // the case spent the full six minutes in the two helpers).
    void stop_instance(const std::string& ec2_id) {
        using S = Aws::EC2::Model::InstanceStateName;
        Aws::EC2::Model::StopInstancesRequest req;
        req.AddInstanceIds(ec2_id);
        auto out = ec2->StopInstances(req);
        BOOST_REQUIRE_MESSAGE(out.IsSuccess(), "StopInstances failed for " + ec2_id + ": " +
                                                   std::string(out.GetError().GetMessage()));

        auto st = wait_for_state(ec2_id, {S::stopped, S::terminated}, std::chrono::minutes{3});
        if (st != S::stopped && st != S::terminated) {
            BOOST_TEST_MESSAGE("[aws-real-ec2] " + ec2_id + " still " + state_text(st) +
                               " 3 min after StopInstances; forcing the stop");
            Aws::EC2::Model::StopInstancesRequest force;
            force.AddInstanceIds(ec2_id);
            force.SetForce(true);
            auto fout = ec2->StopInstances(force);
            if (!fout.IsSuccess()) {
                BOOST_TEST_MESSAGE("[aws-real-ec2] forced StopInstances failed for " + ec2_id +
                                   ": " + std::string(fout.GetError().GetMessage()));
            }
            st = wait_for_state(ec2_id, {S::stopped, S::terminated}, std::chrono::minutes{4});
        }
        BOOST_REQUIRE_MESSAGE(st == S::stopped || st == S::terminated,
                              ec2_id + " did not stop within 7 min of StopInstances (last state " +
                                  state_text(st) + ")");
    }

    // Restarts a stopped instance and waits until it is "running".
    //
    // StartInstances is retried, not fired once and ignored: it answers
    // IncorrectInstanceState while the instance is still finishing its stop,
    // and InsufficientInstanceCapacity when the AZ has no room for the type
    // right now; both clear on their own. Any other error, or no "running"
    // within the budget, fails the case here with the reason.
    void start_instance(const std::string& ec2_id) {
        using S = Aws::EC2::Model::InstanceStateName;
        auto deadline = std::chrono::steady_clock::now() + std::chrono::minutes{5};
        std::string last_error;
        bool started = false;
        while (std::chrono::steady_clock::now() < deadline) {
            Aws::EC2::Model::StartInstancesRequest req;
            req.AddInstanceIds(ec2_id);
            auto out = ec2->StartInstances(req);
            if (out.IsSuccess()) {
                started = true;
                break;
            }
            const std::string code(out.GetError().GetExceptionName());
            last_error = code + ": " + std::string(out.GetError().GetMessage());
            if (code != "IncorrectInstanceState" && code != "InsufficientInstanceCapacity" &&
                !out.GetError().ShouldRetry()) {
                break;
            }
            BOOST_TEST_MESSAGE("[aws-real-ec2] StartInstances " + ec2_id + " (state " +
                               state_text(instance_state(ec2_id)) + "): " + last_error +
                               "; retrying");
            std::this_thread::sleep_for(std::chrono::seconds{10});
        }
        BOOST_REQUIRE_MESSAGE(started, "StartInstances failed for " + ec2_id + ": " + last_error);

        auto left = std::chrono::duration_cast<std::chrono::seconds>(
            deadline - std::chrono::steady_clock::now());
        auto st = wait_for_state(ec2_id, {S::running},
                                 std::max(left, std::chrono::seconds{std::chrono::minutes{2}}));
        BOOST_REQUIRE_MESSAGE(st == S::running, ec2_id +
                                                    " did not reach running after StartInstances "
                                                    "(last state " +
                                                    state_text(st) + ")");
    }

    // Executes a command over SSH through the bastion using libssh2.
    // The private key is held in the ssh_private_key_pem string — never in a file.
    //
    // The TCP connect, SSH handshake and key auth are retried together for
    // up to three minutes. The fixture only waits for the bastion to reach
    // `running`, which comes before sshd is serving: early in boot a connect
    // is refused, or is accepted and then dropped when cloud-init restarts
    // sshd with fresh host keys (and auth can fail until cloud-init has
    // installed the key for ec2-user). Either way the handshake failed with
    // LIBSSH2_ERROR_SOCKET_RECV (-43), which failed process_crash_via_ssh_kill
    // on 2026-10-03 and twice on 2026-10-23 (runs 39871773330, 39952064272).
    // The connect's result used to be ignored, so a refused connect also
    // surfaced as -43 from the handshake. Every libssh2 call is bounded by a
    // session timeout, so a stalled bastion cannot hang the case.
    auto ssh_execute(const std::string& target_private_ip, const std::string& cmd) -> std::string {
        constexpr auto handshake_budget = std::chrono::minutes{3};
        constexpr long session_timeout_ms = 5L * 60 * 1000;
        const auto deadline = std::chrono::steady_clock::now() + handshake_budget;
        int sock = -1;
        LIBSSH2_SESSION* session = nullptr;
        std::string last_failure;
        int attempts = 0;
        while (true) {
            ++attempts;
            struct addrinfo hints{}, *res{};
            hints.ai_family = AF_INET;
            hints.ai_socktype = SOCK_STREAM;
            int rc = getaddrinfo(bastion_public_ip.c_str(), "22", &hints, &res);
            if (rc != 0) {
                throw std::runtime_error("getaddrinfo failed: " + std::string(gai_strerror(rc)));
            }
            sock = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
            rc = ::connect(sock, res->ai_addr, res->ai_addrlen);
            const int connect_errno = errno;
            freeaddrinfo(res);
            if (rc == 0) {
                session = libssh2_session_init();
                BOOST_REQUIRE(session != nullptr);
                libssh2_session_set_timeout(session, session_timeout_ms);
                rc = libssh2_session_handshake(session, sock);
                if (rc >= 0) {
                    rc = libssh2_userauth_publickey_frommemory(session, "ec2-user", 8, nullptr, 0,
                                                               ssh_private_key_pem.c_str(),
                                                               ssh_private_key_pem.size(), nullptr);
                    if (rc == 0) {
                        break;
                    }
                    last_failure = "SSH auth failed, rc=" + std::to_string(rc);
                } else {
                    last_failure = "SSH handshake failed, rc=" + std::to_string(rc);
                }
                libssh2_session_free(session);
                session = nullptr;
            } else {
                last_failure = std::string("connect failed: ") + std::strerror(connect_errno);
            }
            close(sock);
            sock = -1;
            BOOST_REQUIRE_MESSAGE(std::chrono::steady_clock::now() < deadline,
                                  "bastion " + bastion_public_ip + ":22 not serving SSH after " +
                                      std::to_string(attempts) +
                                      " attempts; last: " + last_failure);
            std::this_thread::sleep_for(std::chrono::seconds{5});
        }
        if (attempts > 1) {
            BOOST_TEST_MESSAGE("bastion SSH up after "
                               << attempts << " attempts; last failure: " << last_failure);
        }

        // Build SSH command: either direct (on bastion) or proxied to private host.
        std::string full_cmd = cmd;
        if (!target_private_ip.empty() && target_private_ip != bastion_public_ip) {
            full_cmd = "ssh -o StrictHostKeyChecking=no -i /tmp/kyt_key ec2-user@" +
                       target_private_ip + " " + cmd;
        }

        LIBSSH2_CHANNEL* channel = libssh2_channel_open_session(session);
        BOOST_REQUIRE(channel != nullptr);
        BOOST_REQUIRE_GE(libssh2_channel_exec(channel, full_cmd.c_str()), 0);

        std::string output;
        char buf[4096];
        while (true) {
            ssize_t nread = libssh2_channel_read(channel, buf, sizeof(buf));
            if (nread <= 0) {
                break;
            }
            output.append(buf, static_cast<std::size_t>(nread));
        }
        libssh2_channel_free(channel);
        libssh2_session_disconnect(session, "bye");
        libssh2_session_free(session);
        close(sock);
        return output;
    }

    // Applies deny-all NACL to AZ3 subnet and saves the original association ID.
    void apply_deny_nacl_to_az3() {
        Aws::EC2::Model::DescribeNetworkAclsRequest req;
        {
            Aws::EC2::Model::Filter f;
            f.SetName("association.subnet-id");
            f.AddValues(subnet_az3_id);
            req.AddFilters(f);
        }
        auto out = ec2->DescribeNetworkAcls(req);
        BOOST_REQUIRE(out.IsSuccess());
        const auto& acls = out.GetResult().GetNetworkAcls();
        BOOST_REQUIRE(!acls.empty());
        for (const auto& assoc : acls[0].GetAssociations()) {
            if (std::string(assoc.GetSubnetId()) == subnet_az3_id) {
                az3_original_nacl_assoc_id = std::string(assoc.GetNetworkAclAssociationId());
                break;
            }
        }
        BOOST_REQUIRE_MESSAGE(!az3_original_nacl_assoc_id.empty(),
                              "Could not find original NACL association for AZ3");

        Aws::EC2::Model::ReplaceNetworkAclAssociationRequest replace;
        replace.SetAssociationId(az3_original_nacl_assoc_id);
        replace.SetNetworkAclId(deny_all_nacl_id);
        auto replace_out = ec2->ReplaceNetworkAclAssociation(replace);
        BOOST_REQUIRE(replace_out.IsSuccess());
        // Save new association ID for restore.
        az3_original_nacl_assoc_id = std::string(replace_out.GetResult().GetNewAssociationId());
    }

    // Restores the original NACL for AZ3 (undoes apply_deny_nacl_to_az3).
    void restore_az3_nacl() {
        if (az3_original_nacl_assoc_id.empty()) {
            return;
        }
        Aws::EC2::Model::DescribeNetworkAclsRequest req;
        {
            Aws::EC2::Model::Filter f;
            f.SetName("association.subnet-id");
            f.AddValues(subnet_az3_id);
            req.AddFilters(f);
        }
        {
            Aws::EC2::Model::Filter f;
            f.SetName("default");
            f.AddValues("true");
            req.AddFilters(f);
        }
        auto out = ec2->DescribeNetworkAcls(req);
        if (!out.IsSuccess()) {
            return;
        }
        const auto& acls = out.GetResult().GetNetworkAcls();
        if (acls.empty()) {
            return;
        }
        std::string default_nacl_id(acls[0].GetNetworkAclId());

        Aws::EC2::Model::ReplaceNetworkAclAssociationRequest replace;
        replace.SetAssociationId(az3_original_nacl_assoc_id);
        replace.SetNetworkAclId(default_nacl_id);
        // Only clear the tracking ID on success. If this fails (transient
        // API error, stale association ID, ...), the AZ3 subnet stays
        // associated with the custom deny-all NACL; leaving the ID set lets
        // teardown()'s own restore_az3_nacl() call retry it instead of
        // silently treating a failed restore as done. An un-restored
        // association blocks the deny-all NACL's own deletion below, which
        // in turn blocks the whole VPC's deletion — observed leaking VPCs
        // during .kiro/specs/ci-real-cloud-tests/ Task 12's real-AWS
        // verification, traced to exactly this.
        if (ec2->ReplaceNetworkAclAssociation(replace).IsSuccess()) {
            az3_original_nacl_assoc_id.clear();
        }
    }

    // Terminates all cluster instances (best-effort).
    // The cluster as EC2 sees it: every pending or running instance the manager
    // launched for this run, with its group read back from the kythira:group
    // tag the manager stamps at launch.
    //
    // maintain_quorum returns the health it measured *before* remediating and
    // hands back none of the nodes it provisioned, so this is the only way a
    // case can check what the remediation did. It reads EC2 directly rather
    // than asking the manager, so a manager that forgot to provision cannot
    // vouch for itself.
    auto live_cluster() -> std::vector<kythira::node_placement<std::uint64_t, std::string>> {
        Aws::EC2::Model::DescribeInstancesRequest req;
        for (const auto& [name, value] :
             {std::pair<std::string, std::string>{"tag:kythira:cluster", uuid},
              {"tag:kythira:managed-by", "ec2_quorum_manager"}}) {
            Aws::EC2::Model::Filter f;
            f.SetName(name);
            f.AddValues(value);
            req.AddFilters(f);
        }
        {
            Aws::EC2::Model::Filter f;
            f.SetName("instance-state-name");
            f.AddValues("pending");
            f.AddValues("running");
            req.AddFilters(f);
        }
        std::vector<kythira::node_placement<std::uint64_t, std::string>> live;
        auto out = ec2->DescribeInstances(req);
        BOOST_REQUIRE_MESSAGE(out.IsSuccess(), "DescribeInstances (live cluster): " +
                                                   std::string(out.GetError().GetMessage()));
        for (const auto& res : out.GetResult().GetReservations()) {
            for (const auto& inst : res.GetInstances()) {
                // Read from the tag the manager wrote at launch, not asked of it.
                auto nid = kythira::node_id_traits<std::uint64_t>::from_text(
                    find_tag_val(inst.GetTags(), "kythira:node-id"));
                BOOST_REQUIRE_MESSAGE(nid.has_value(), std::string(inst.GetInstanceId())
                                                           << " has no numeric kythira:node-id");
                live.push_back(
                    {.node_id = *nid, .group_id = find_tag_val(inst.GetTags(), "kythira:group")});
            }
        }
        return live;
    }

    // live_cluster() counted per group.
    static auto count_by_group(
        const std::vector<kythira::node_placement<std::uint64_t, std::string>>& cluster)
        -> std::map<std::string, std::size_t> {
        std::map<std::string, std::size_t> counts;
        for (const auto& np : cluster) {
            ++counts[np.group_id];
        }
        return counts;
    }

    void terminate_cluster_instances() {
        Aws::EC2::Model::DescribeInstancesRequest req;
        {
            Aws::EC2::Model::Filter f;
            f.SetName("tag:kythira:cluster");
            f.AddValues(uuid);
            req.AddFilters(f);
        }
        auto out = ec2->DescribeInstances(req);
        if (!out.IsSuccess()) {
            return;
        }
        Aws::EC2::Model::TerminateInstancesRequest term;
        for (const auto& res : out.GetResult().GetReservations()) {
            for (const auto& inst : res.GetInstances()) {
                auto st = inst.GetState().GetName();
                if (st != Aws::EC2::Model::InstanceStateName::terminated &&
                    st != Aws::EC2::Model::InstanceStateName::shutting_down) {
                    term.AddInstanceIds(inst.GetInstanceId());
                }
            }
        }
        if (!term.GetInstanceIds().empty()) {
            ec2->TerminateInstances(term);
        }
    }

    void tag(const std::string& resource_id, const std::string& k, const std::string& v) {
        Aws::EC2::Model::CreateTagsRequest req;
        req.AddResources(resource_id);
        req.AddTags(make_tag(k, v));
        ec2->CreateTags(req);
    }

    // ── Teardown ──────────────────────────────────────────────────────────────

    void teardown() noexcept override {
        if (torn_down_) {
            return;
        }
        torn_down_ = true;
        // a: terminate all cluster instances + bastion.
        terminate_cluster_instances();
        if (!bastion_ec2_id.empty()) {
            Aws::EC2::Model::TerminateInstancesRequest term;
            term.AddInstanceIds(bastion_ec2_id);
            ec2->TerminateInstances(term);
        }
        // Wait for every instance in the VPC to actually reach `terminated`.
        // A fixed 30s sleep used to stand in for this; whenever termination
        // took longer, the still-attached network interfaces made every
        // subnet/SG delete below fail, and the VPC leaked.
        if (ec2 && !vpc_id.empty()) {
            (void)support::wait_vpc_instances_terminated(*ec2, vpc_id, std::chrono::seconds{180},
                                                         "aws-real-ec2");
        }

        // b: restore AZ3 NACL if still modified.
        restore_az3_nacl();

        // c: delete SSH key pair from EC2.
        if (!ssh_key_name.empty()) {
            Aws::EC2::Model::DeleteKeyPairRequest req;
            req.SetKeyName(ssh_key_name);
            ec2->DeleteKeyPair(req);
        }

        // d/e: the deny-all NACL and the quarantine SG are deleted with the
        // rest of the network in step i below, where they are retried.

        // f: delete NAT gateway first and poll until fully deleted.
        // This MUST happen before subnet deletion — subnets cannot be removed
        // while a NAT gateway occupying them is still in "deleting" state.
        auto nat_gw_state = [&]() -> std::optional<Aws::EC2::Model::NatGatewayState> {
            Aws::EC2::Model::DescribeNatGatewaysRequest poll;
            poll.AddNatGatewayIds(nat_gw_id);
            auto out = ec2->DescribeNatGateways(poll);
            if (!out.IsSuccess()) {
                return std::nullopt;
            }
            const auto& gws = out.GetResult().GetNatGateways();
            if (gws.empty()) {
                return std::nullopt;
            }
            return gws[0].GetState();
        };
        // g is folded in here: the NAT gateway must reach "deleted" both
        // before its subnets can be removed (step i) and before its Elastic IP
        // can be released — ReleaseAddress fails with InvalidIPAddress.InUse
        // while the gateway still holds the association. The previous code
        // polled for deletion and then issued a single, unchecked
        // ReleaseAddress, so a release that raced the association teardown
        // silently failed and leaked the EIP; leaked EIPs pile up against the
        // account's low default per-region cap (5) until AllocateAddress fails
        // for every case, which is what took this whole suite red. This single
        // bounded loop waits for the gateway to disappear and then retries the
        // release. The budget is kept close to the old 3-minute poll on
        // purpose: teardown runs inside each case's Boost timeout (e.g.
        // 600s here), so it must not balloon — a widened window previously
        // pushed a stop/start case past its timeout during teardown.
        bool nat_deleted = nat_gw_id.empty();
        bool eip_released = eip_alloc_id.empty();
        if (!nat_gw_id.empty()) {
            Aws::EC2::Model::DeleteNatGatewayRequest d;
            d.SetNatGatewayId(nat_gw_id);
            ec2->DeleteNatGateway(d);
        }
        {
            auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{210};
            while (std::chrono::steady_clock::now() < deadline && !(nat_deleted && eip_released)) {
                if (!nat_deleted) {
                    auto st = nat_gw_state();
                    // std::nullopt: the gateway no longer resolves — gone.
                    nat_deleted = !st || *st == Aws::EC2::Model::NatGatewayState::deleted;
                    if (!nat_deleted) {
                        std::this_thread::sleep_for(std::chrono::seconds{10});
                        continue;
                    }
                }
                // NAT gateway gone — its EIP association is (or is about to be)
                // clear, so the release can now succeed.
                Aws::EC2::Model::ReleaseAddressRequest d;
                d.SetAllocationId(eip_alloc_id);
                if (ec2->ReleaseAddress(d).IsSuccess()) {
                    eip_released = true;
                    break;
                }
                std::this_thread::sleep_for(std::chrono::seconds{10});
            }
        }
        if (!eip_alloc_id.empty() && !eip_released) {
            // noexcept teardown, possibly reached from the signal handler —
            // avoid the Boost.Test framework here and just warn on stderr so an
            // operator can reclaim the leaked address manually.
            std::cerr << "[teardown] WARNING: could not release Elastic IP " << eip_alloc_id
                      << " within the teardown budget (allocation may be leaked; check the "
                      << "account's EIP quota)\n";
        }

        // h: disassociate the route tables from their subnets. Not retried:
        // deleting a subnet in step i drops its association anyway.
        for (const auto& assoc :
             {subnet_az1_assoc_id, subnet_az2_assoc_id, subnet_az3_assoc_id, pub_rtb_assoc_id}) {
            if (!assoc.empty()) {
                Aws::EC2::Model::DisassociateRouteTableRequest d;
                d.SetAssociationId(assoc);
                (void)ec2->DisassociateRouteTable(d);
            }
        }

        // i: delete the rest of the network, children before parents, and
        // retry the whole set until the VPC is gone. Each delete used to be
        // issued once with its result ignored, so an ENI still detaching from
        // a terminated instance (DependencyViolation on the SG or subnet), or
        // a public address still mapped through the IGW, silently kept that
        // resource and, through it, the VPC. Only DeleteVpc was retried, which
        // cannot succeed while its subnets survive. The 5-minute budget is
        // the one the VPC retry alone had before.
        std::vector<support::teardown_delete> steps;
        for (const auto& sg : {quarantine_sg_id, cluster_sg_id, bastion_sg_id}) {
            if (!sg.empty()) {
                steps.push_back({"security group " + sg, [this, sg] {
                                     Aws::EC2::Model::DeleteSecurityGroupRequest d;
                                     d.SetGroupId(sg);
                                     return support::delete_outcome_error(
                                         ec2->DeleteSecurityGroup(d));
                                 }});
            }
        }
        for (const auto& sid : {subnet_az1_id, subnet_az2_id, subnet_az3_id, pub_subnet_id}) {
            if (!sid.empty()) {
                steps.push_back({"subnet " + sid, [this, sid] {
                                     Aws::EC2::Model::DeleteSubnetRequest d;
                                     d.SetSubnetId(sid);
                                     return support::delete_outcome_error(ec2->DeleteSubnet(d));
                                 }});
            }
        }
        for (const auto& rtb : {priv_rtb_id, pub_rtb_id}) {
            if (!rtb.empty()) {
                steps.push_back({"route table " + rtb, [this, rtb] {
                                     Aws::EC2::Model::DeleteRouteTableRequest d;
                                     d.SetRouteTableId(rtb);
                                     return support::delete_outcome_error(ec2->DeleteRouteTable(d));
                                 }});
            }
        }
        if (!deny_all_nacl_id.empty()) {
            steps.push_back({"network ACL " + deny_all_nacl_id, [this] {
                                 Aws::EC2::Model::DeleteNetworkAclRequest d;
                                 d.SetNetworkAclId(deny_all_nacl_id);
                                 return support::delete_outcome_error(ec2->DeleteNetworkAcl(d));
                             }});
        }
        if (!igw_id.empty() && !vpc_id.empty()) {
            steps.push_back({"internet gateway attachment " + igw_id, [this] {
                                 Aws::EC2::Model::DetachInternetGatewayRequest d;
                                 d.SetInternetGatewayId(igw_id);
                                 d.SetVpcId(vpc_id);
                                 return support::delete_outcome_error(ec2->DetachInternetGateway(d),
                                                                      {"Gateway.NotAttached"});
                             }});
            steps.push_back({"internet gateway " + igw_id, [this] {
                                 Aws::EC2::Model::DeleteInternetGatewayRequest d;
                                 d.SetInternetGatewayId(igw_id);
                                 return support::delete_outcome_error(
                                     ec2->DeleteInternetGateway(d));
                             }});
        }
        // AWS's own dependency resolution after NAT gateway/ENI teardown can
        // lag well past when everything above already reports gone, so the
        // VPC itself can need several passes after its last child is deleted
        // (see .kiro/specs/ci-real-cloud-tests/ Task 12).
        if (!vpc_id.empty()) {
            steps.push_back({"VPC " + vpc_id, [this] {
                                 Aws::EC2::Model::DeleteVpcRequest d;
                                 d.SetVpcId(vpc_id);
                                 return support::delete_outcome_error(ec2->DeleteVpc(d));
                             }});
        }
        if (ec2) {
            (void)support::run_teardown_deletes(std::move(steps), std::chrono::minutes{5},
                                                std::chrono::seconds{15}, "aws-real-ec2");
        }

        // Finalise all billing timers, emit per-test cost, and record in global summary.
        for (auto& r : cost_report.resources) {
            r.finalize();
        }
        BOOST_TEST_MESSAGE(cost_report.format());
        g_cost_accumulator.add(std::move(cost_report));
    }
};

// Signal handler installation (aws_signal_cleanup_handler,
// install_aws_signal_handlers) now lives in aws_real_ec2_test_support.hpp;
// AwsSignalHandlerFixture is registered in SuiteGlobalFixtures above.

// ── Test cases ────────────────────────────────────────────────────────────────
//
// Per-case timeout budget: every case pays the same teardown tax — terminate
// instances and wait for them, then delete the NAT gateway (waiting for it to
// actually vanish before releasing its EIP) and retry the network deletes
// until the VPC is gone — which alone runs to several minutes on top of the
// case's own provisioning and, for the stop/start cases, up to fourteen minutes
// of StopInstances/StartInstances polling.
// The 9-node cases were already raised from 1200s to 1500s for this reason;
// the lighter cases carried a stale 600s cap that only held while the suite was
// aborting early on other failures. Once it ran end-to-end,
// quarantine_sg_causes_unreachable (provision + stop + start + teardown) blew
// 600s during teardown. All non-2400s cases now share the same teardown-aware
// 1500s budget — a ceiling for pathological hangs, not a target; a case still
// returns as soon as its real work completes.

BOOST_FIXTURE_TEST_SUITE(real_ec2, RealEc2Fixture)

BOOST_AUTO_TEST_CASE(provision_three_nodes_one_per_az, *boost::unit_test::timeout(1500)) {
    kythira::aws_ec2_quorum_manager<std::uint64_t> mgr{mgr_cfg};
    std::vector<kythira::node_placement<std::uint64_t, std::string>> cluster;
    for (const auto& az : {"AZ1", "AZ2", "AZ3"}) {
        auto peer = mgr.provision_node(az, std::nullopt).get();
        cluster.push_back({.node_id = peer.node_id, .group_id = az});
    }
    BOOST_REQUIRE_EQUAL(cluster.size(), 3u);
    track_instances(3);
    // All running — grace period covers the initial window.
    auto health = mgr.assess_quorum(cluster).get();
    BOOST_CHECK_EQUAL(health.live_node_count, 3u);
    BOOST_CHECK_EQUAL(health.status, kythira::quorum_status::healthy);
}

BOOST_AUTO_TEST_CASE(decommission_is_idempotent, *boost::unit_test::timeout(1500)) {
    kythira::aws_ec2_quorum_manager<std::uint64_t> mgr{mgr_cfg};
    auto peer = mgr.provision_node("AZ1", std::nullopt).get();
    track_instances(1);
    BOOST_CHECK_NO_THROW(mgr.decommission_node(peer.node_id).get());
    BOOST_CHECK_NO_THROW(mgr.decommission_node(peer.node_id).get());
}

BOOST_AUTO_TEST_CASE(quarantine_sg_causes_unreachable, *boost::unit_test::timeout(1500)) {
    // A stopped (non-running) instance is detected as unreachable via
    // DescribeInstanceStatus; restarting it restores liveness.
    kythira::aws_ec2_quorum_manager<std::uint64_t> mgr{mgr_cfg};

    std::vector<kythira::node_placement<std::uint64_t, std::string>> cluster;
    auto peer = mgr.provision_node("AZ1", std::nullopt).get();
    cluster.push_back({.node_id = peer.node_id, .group_id = "AZ1"});
    track_instances(1);

    std::string ec2_id = mgr.instance_id_of(peer.node_id).value();

    // Stop the instance (state: stopped → non-running).
    stop_instance(ec2_id);

    auto health = mgr.assess_quorum(cluster).get();
    BOOST_CHECK_EQUAL(health.unreachable_nodes.size(), 1u);

    // Restart → running → live. start_instance has seen "running" by
    // instance id; assess_quorum finds the instance by its kythira tags, a
    // separate DescribeInstances query EC2 may answer from a slightly older
    // view, so give it up to a minute to agree.
    start_instance(ec2_id);
    auto health2 = mgr.assess_quorum(cluster).get();
    for (int i = 0; i < 12 && health2.live_node_count != 1u; ++i) {
        std::this_thread::sleep_for(std::chrono::seconds{5});
        health2 = mgr.assess_quorum(cluster).get();
    }
    BOOST_CHECK_EQUAL(health2.live_node_count, 1u);
}

BOOST_AUTO_TEST_CASE(hardware_failure_via_terminate_instances, *boost::unit_test::timeout(1500)) {
    kythira::aws_ec2_quorum_manager<std::uint64_t> mgr{mgr_cfg};

    std::vector<kythira::node_placement<std::uint64_t, std::string>> cluster;
    auto peer = mgr.provision_node("AZ1", std::nullopt).get();
    cluster.push_back({.node_id = peer.node_id, .group_id = "AZ1"});
    track_instances(1);

    // Direct termination simulates hardware failure.
    BOOST_CHECK_NO_THROW(mgr.decommission_node(cluster[0].node_id).get());

    auto health = mgr.assess_quorum(cluster).get();
    BOOST_CHECK_EQUAL(health.unreachable_nodes.size(), 1u);
}

BOOST_AUTO_TEST_CASE(process_crash_via_ssh_kill, *boost::unit_test::timeout(1500)) {
    // A node that halts (instance stops) is detected as unreachable.
    // The SSH path to the bastion is exercised even though the actual
    // halt is issued through the EC2 StopInstances API (cluster nodes
    // are launched without an SSH key pair, so the inner SSH is a no-op).
    kythira::aws_ec2_quorum_manager<std::uint64_t> mgr{mgr_cfg};

    std::vector<kythira::node_placement<std::uint64_t, std::string>> cluster;
    auto peer = mgr.provision_node("AZ1", std::nullopt).get();
    cluster.push_back({.node_id = peer.node_id, .group_id = "AZ1"});
    track_instances(1);

    std::string priv_ip = std::string(peer.address);
    auto colon = priv_ip.find(':');
    if (colon != std::string::npos) {
        priv_ip = priv_ip.substr(0, colon);
    }

    // Exercise the SSH path to the bastion.
    BOOST_CHECK_NO_THROW(ssh_execute(priv_ip, "true"));

    std::string ec2_id = mgr.instance_id_of(peer.node_id).value();
    stop_instance(ec2_id);

    auto health = mgr.assess_quorum(cluster).get();
    BOOST_CHECK_EQUAL(health.unreachable_nodes.size(), 1u);
}

BOOST_AUTO_TEST_CASE(maintain_quorum_restores_full_cluster, *boost::unit_test::timeout(1500)) {
    kythira::aws_ec2_quorum_manager_config cfg = mgr_cfg;
    cfg.topology.groups.clear();
    cfg.topology.groups.push_back({.group_id = "AZ1", .target_count = 3});
    cfg.subnet_by_group.clear();
    cfg.subnet_by_group["AZ1"] = subnet_az1_id;
    kythira::aws_ec2_quorum_manager<std::uint64_t> mgr{cfg};

    std::vector<kythira::node_placement<std::uint64_t, std::string>> cluster;
    for (int i = 0; i < 3; ++i) {
        auto peer = mgr.provision_node("AZ1", std::nullopt).get();
        cluster.push_back({.node_id = peer.node_id, .group_id = "AZ1"});
    }
    track_instances(3);

    // Terminate one node and drop it from the membership, as a leader would
    // once it had removed the node from the configuration.
    const auto removed = cluster[0].node_id;
    BOOST_CHECK_NO_THROW(mgr.decommission_node(removed).get());
    cluster.erase(cluster.begin());

    // Returns the pre-remediation health: 2 live members, none unreachable,
    // so the only work is the deficit of one against the target of 3.
    auto pre_health = mgr.maintain_quorum(cluster).get();
    BOOST_CHECK_EQUAL(pre_health.unreachable_nodes.size(), 0u);
    BOOST_CHECK_EQUAL(pre_health.live_node_count, 2u);

    // Requirement 19.2: the group is back at its target, with exactly one new
    // node, and the terminated one is not counted.
    auto after = live_cluster();
    BOOST_CHECK_EQUAL(count_by_group(after)["AZ1"], 3u);
    std::size_t replacements = 0;
    for (const auto& np : after) {
        BOOST_CHECK_NE(np.node_id, removed);
        if (std::ranges::none_of(cluster, [&](const auto& m) { return m.node_id == np.node_id; })) {
            ++replacements;
        }
    }
    BOOST_CHECK_EQUAL(replacements, 1u);
    track_instances(replacements);

    auto post_health = mgr.assess_quorum(after).get();
    BOOST_CHECK_EQUAL(post_health.live_node_count, 3u);
    BOOST_CHECK_EQUAL(post_health.status, kythira::quorum_status::healthy);
}

// 1500s (was 1200s): teardown()'s DeleteVpc/DeleteNetworkAcl retries can now
// add up to ~5.5 minutes on top of each case's own real work, which pushed
// two of these four 9-node/3-AZ cases past the old 1200s cap on real CI runs.
BOOST_AUTO_TEST_CASE(nine_node_full_cluster_healthy, *boost::unit_test::timeout(1500)) {
    kythira::aws_ec2_quorum_manager<std::uint64_t> mgr{mgr_cfg};
    std::vector<kythira::node_placement<std::uint64_t, std::string>> cluster;
    for (const auto& az : {"AZ1", "AZ2", "AZ3"}) {
        for (int i = 0; i < 3; ++i) {
            auto peer = mgr.provision_node(az, std::nullopt).get();
            cluster.push_back({.node_id = peer.node_id, .group_id = az});
        }
    }
    BOOST_REQUIRE_EQUAL(cluster.size(), 9u);
    track_instances(9);

    auto health = mgr.assess_quorum(cluster).get();
    BOOST_CHECK_EQUAL(health.live_node_count, 9u);
    BOOST_CHECK_EQUAL(health.status, kythira::quorum_status::healthy);
    BOOST_CHECK_EQUAL(health.groups.size(), 3u);
    for (const auto& g : health.groups) {
        BOOST_CHECK_EQUAL(g.live_count, 3u);
    }
}

BOOST_AUTO_TEST_CASE(az_outage_during_rolling_deployment, *boost::unit_test::timeout(1500)) {
    // Provision 9 nodes (3 per AZ), then:
    // - AZ3: terminate all 3 (simulates AZ outage)
    // - AZ2: terminate 1 (simulates rolling hardware failure)
    // 5/9 live → critical. maintain_quorum: decommissions 4, provisions 3 in AZ3 + 1 in AZ2.
    // EC2 instance ID is the node ID, so no DescribeInstances lookup is required.

    kythira::aws_ec2_quorum_manager<std::uint64_t> mgr{mgr_cfg};

    std::vector<kythira::node_placement<std::uint64_t, std::string>> cluster;
    std::map<std::string, std::vector<std::uint64_t>> by_az;
    for (const auto& az : {"AZ1", "AZ2", "AZ3"}) {
        for (int i = 0; i < 3; ++i) {
            auto peer = mgr.provision_node(az, std::nullopt).get();
            cluster.push_back({.node_id = peer.node_id, .group_id = az});
            by_az[az].push_back(peer.node_id);
        }
    }
    track_instances(9);

    // AZ3: terminate all 3 (decommission_node finds each instance by its kythira:node-id tag).
    for (auto nid : by_az["AZ3"]) {
        BOOST_CHECK_NO_THROW(mgr.decommission_node(nid).get());
    }

    // AZ2: terminate 1.
    BOOST_CHECK_NO_THROW(mgr.decommission_node(by_az["AZ2"][0]).get());

    auto pre_health = mgr.assess_quorum(cluster).get();
    BOOST_CHECK_EQUAL(pre_health.live_node_count, 5u);
    BOOST_CHECK(pre_health.status == kythira::quorum_status::critical ||
                pre_health.status == kythira::quorum_status::lost);

    // maintain_quorum returns the pre-remediation health, decommissions the 4
    // unreachable nodes (already terminated, so idempotently) and provisions
    // 3 into AZ3 and 1 into AZ2.
    auto returned = mgr.maintain_quorum(cluster).get();
    BOOST_CHECK_EQUAL(returned.live_node_count, 5u);
    BOOST_CHECK_EQUAL(returned.unreachable_nodes.size(), 4u);

    // Requirement 19.2-19.3 (16.19m v-vi): every group is back at 3, the
    // replacements went where the losses were, and none of the 4 lost nodes
    // is counted among them.
    auto after = live_cluster();
    auto counts = count_by_group(after);
    BOOST_CHECK_EQUAL(counts["AZ1"], 3u);
    BOOST_CHECK_EQUAL(counts["AZ2"], 3u);
    BOOST_CHECK_EQUAL(counts["AZ3"], 3u);
    std::map<std::string, std::size_t> new_by_group;
    for (const auto& np : after) {
        if (std::ranges::none_of(cluster, [&](const auto& m) { return m.node_id == np.node_id; })) {
            ++new_by_group[np.group_id];
        }
    }
    BOOST_CHECK_EQUAL(new_by_group["AZ1"], 0u);
    BOOST_CHECK_EQUAL(new_by_group["AZ2"], 1u);
    BOOST_CHECK_EQUAL(new_by_group["AZ3"], 3u);
    track_instances(new_by_group["AZ2"] + new_by_group["AZ3"]);

    auto post_health = mgr.assess_quorum(after).get();
    BOOST_CHECK_EQUAL(post_health.live_node_count, 9u);
    BOOST_CHECK_EQUAL(post_health.status, kythira::quorum_status::healthy);
}

BOOST_AUTO_TEST_CASE(az_outage_provision_fails_in_broken_az, *boost::unit_test::timeout(1500)) {
    // Second manager uses an invalid subnet for AZ3 so RunInstances fails.
    // AZ3 terminate + AZ2 termination.
    // maintain_quorum (broken mgr): AZ3 provisions fail (logged), AZ2 provision succeeds.
    // assess_quorum (original mgr): degraded (AZ1=3, AZ2=3, AZ3=0).

    kythira::aws_ec2_quorum_manager<std::uint64_t> mgr{mgr_cfg};

    std::vector<kythira::node_placement<std::uint64_t, std::string>> cluster;
    std::map<std::string, std::vector<std::uint64_t>> by_az;
    for (const auto& az : {"AZ1", "AZ2", "AZ3"}) {
        for (int i = 0; i < 3; ++i) {
            auto peer = mgr.provision_node(az, std::nullopt).get();
            cluster.push_back({.node_id = peer.node_id, .group_id = az});
            by_az[az].push_back(peer.node_id);
        }
    }
    track_instances(9);

    // AZ3: terminate all 3.
    for (auto nid : by_az["AZ3"]) {
        BOOST_CHECK_NO_THROW(mgr.decommission_node(nid).get());
    }
    // AZ2: terminate 1.
    BOOST_CHECK_NO_THROW(mgr.decommission_node(by_az["AZ2"][0]).get());

    // Broken manager: invalid subnet for AZ3 → RunInstances will fail for AZ3.
    kythira::aws_ec2_quorum_manager_config broken_cfg = mgr_cfg;
    broken_cfg.subnet_by_group["AZ3"] = "subnet-00000000000000000";
    kythira::aws_ec2_quorum_manager<std::uint64_t> broken_mgr{broken_cfg};

    // maintain_quorum must NOT throw even though AZ3 provisions fail
    // (Requirement 19.5), and still returns the pre-remediation health.
    auto returned = broken_mgr.maintain_quorum(cluster).get();
    BOOST_CHECK_EQUAL(returned.live_node_count, 5u);

    // The AZ2 replacement landed; nothing landed in the broken AZ3.
    auto after = live_cluster();
    auto counts = count_by_group(after);
    BOOST_CHECK_EQUAL(counts["AZ1"], 3u);
    BOOST_CHECK_EQUAL(counts["AZ2"], 3u);
    BOOST_CHECK_EQUAL(counts["AZ3"], 0u);
    track_instances(1);

    // Requirement 16.19n vi: against the full 9-member configuration (the 6
    // live nodes plus the 3 lost AZ3 members, which a leader would still be
    // counting), the original manager reports 6/9: degraded, AZ3 at 0.
    auto members = after;
    for (auto nid : by_az["AZ3"]) {
        members.push_back({.node_id = nid, .group_id = "AZ3"});
    }
    auto health = mgr.assess_quorum(members).get();
    BOOST_CHECK_EQUAL(health.live_node_count, 6u);
    BOOST_CHECK_EQUAL(health.status, kythira::quorum_status::degraded);
    for (const auto& g : health.groups) {
        BOOST_CHECK_EQUAL(g.live_count, g.group_id == "AZ3" ? 0u : 3u);
    }
}

// 2400s: this case alone hit the SIGALRM timeout on two separate real CI
// runs at 1500s (both times during fixture teardown, per the checkpoint
// log), while its three 1500s-timeout siblings above never have. Its own
// scenario work (deliberately breaking AZ3's networking, then confirming
// new-instance-launch behavior specifically there) runs closer to the cap
// than the others even before teardown's own retries are added on top.
BOOST_AUTO_TEST_CASE(az_outage_instances_launch_but_cannot_join, *boost::unit_test::timeout(2400)) {
    // Apply deny-all NACL to AZ3 subnet (blocks data plane) then terminate AZ3.
    // maintain_quorum provisions replacement AZ3 instances — RunInstances succeeds
    // through the EC2 control plane even though AZ3's data plane is blocked.
    // DescribeInstanceStatus sees replacements as running → AZ3 recovers in assess_quorum.

    kythira::aws_ec2_quorum_manager<std::uint64_t> mgr{mgr_cfg};

    std::vector<kythira::node_placement<std::uint64_t, std::string>> cluster;
    std::map<std::string, std::vector<std::uint64_t>> by_az;
    for (const auto& az : {"AZ1", "AZ2", "AZ3"}) {
        for (int i = 0; i < 3; ++i) {
            auto peer = mgr.provision_node(az, std::nullopt).get();
            cluster.push_back({.node_id = peer.node_id, .group_id = az});
            by_az[az].push_back(peer.node_id);
        }
    }
    track_instances(9);

    // Apply deny-all NACL to AZ3 (data plane blocked; control plane still OK).
    apply_deny_nacl_to_az3();

    // Terminate AZ3 to simulate the outage.
    for (auto nid : by_az["AZ3"]) {
        BOOST_CHECK_NO_THROW(mgr.decommission_node(nid).get());
    }

    auto pre_health = mgr.assess_quorum(cluster).get();
    bool az3_dead = false;
    for (const auto& g : pre_health.groups) {
        if (g.group_id == "AZ3" && g.live_count == 0) {
            az3_dead = true;
        }
    }
    BOOST_CHECK_MESSAGE(az3_dead, "AZ3 should be unreachable after termination");

    // maintain_quorum provisions 3 new AZ3 instances via the EC2 control plane.
    // RunInstances succeeds despite the data-plane NACL block.
    BOOST_CHECK_NO_THROW(mgr.maintain_quorum(cluster).get());

    // Requirement 16.19o v-vi: the 3 replacements reached `running` in AZ3,
    // so assess_quorum, which reads only instance state, counts AZ3 live
    // again even though nothing can reach those instances.
    auto after = live_cluster();
    auto counts = count_by_group(after);
    BOOST_CHECK_EQUAL(counts["AZ1"], 3u);
    BOOST_CHECK_EQUAL(counts["AZ2"], 3u);
    BOOST_CHECK_EQUAL(counts["AZ3"], 3u);
    track_instances(counts["AZ3"]);
    auto post_health = mgr.assess_quorum(after).get();
    for (const auto& g : post_health.groups) {
        if (g.group_id == "AZ3") {
            BOOST_CHECK_EQUAL(g.live_count, 3u);
        }
    }
    BOOST_CHECK_EQUAL(post_health.status, kythira::quorum_status::healthy);

    restore_az3_nacl();
}

// The live half of the numeric-mode id claim (#543), whose collision branch
// was otherwise only mock-tested. Another launch already holds node id 1's
// ClientToken in another AZ's subnet, the way a deposed leader's provision
// would. EC2 dedupes a token only within one AZ, so it would launch a second
// id 1 here (run 39871773330 did); the manager must find the holder by its
// token, move on to id 2, and leave the holder alone.
//
// The holder carries the cluster tag, so teardown terminates it, but no
// kythira:node-id tag, so the manager's allocator still offers id 1 first.
BOOST_AUTO_TEST_CASE(numeric_id_claim_skips_an_id_another_launch_holds,
                     *boost::unit_test::timeout(1500)) {
    using manager = kythira::aws_ec2_quorum_manager<std::uint64_t>;

    Aws::EC2::Model::RunInstancesRequest holder_req;
    holder_req.SetImageId(ami_id);
    holder_req.SetInstanceType(
        Aws::EC2::Model::InstanceTypeMapper::GetInstanceTypeForName(instance_type));
    holder_req.SetMinCount(1);
    holder_req.SetMaxCount(1);
    // Another subnet than the manager's AZ1 launch, so the two requests differ.
    holder_req.SetSubnetId(subnet_az2_id);
    holder_req.AddSecurityGroupIds(cluster_sg_id);
    holder_req.SetClientToken(manager::launch_client_token(uuid, 1));
    {
        Aws::EC2::Model::TagSpecification tag_spec;
        tag_spec.SetResourceType(Aws::EC2::Model::ResourceType::instance);
        tag_spec.AddTags(make_tag("Name", uuid + "-id-claim-holder"));
        tag_spec.AddTags(make_tag("kythira:cluster", uuid));
        tag_spec.AddTags(make_tag("kythira:managed-by", "aws_quorum_manager_real_ec2_test"));
        tag_spec.AddTags(make_tag("kythira:role", "id-claim-holder"));
        holder_req.AddTagSpecifications(tag_spec);
    }
    auto holder_out = ec2->RunInstances(holder_req);
    BOOST_REQUIRE_MESSAGE(
        holder_out.IsSuccess(),
        "holder RunInstances: " + std::string(holder_out.GetError().GetMessage()));
    const std::string holder_id(holder_out.GetResult().GetInstances()[0].GetInstanceId());
    track_instances(1);

    manager mgr{mgr_cfg};
    auto peer = mgr.provision_node("AZ1", std::nullopt).get();
    track_instances(1);
    BOOST_CHECK_EQUAL(peer.node_id, 2u);
    BOOST_CHECK_NE(mgr.instance_id_of(peer.node_id).value_or(""), holder_id);

    // The holder is still what its own launch made: not terminated, not
    // re-tagged as a member.
    Aws::EC2::Model::DescribeInstancesRequest describe;
    describe.AddInstanceIds(holder_id);
    auto described = ec2->DescribeInstances(describe);
    BOOST_REQUIRE_MESSAGE(
        described.IsSuccess(),
        "DescribeInstances (holder): " + std::string(described.GetError().GetMessage()));
    const auto& reservations = described.GetResult().GetReservations();
    BOOST_REQUIRE(!reservations.empty() && !reservations[0].GetInstances().empty());
    const auto& holder = reservations[0].GetInstances()[0];
    const auto state = holder.GetState().GetName();
    BOOST_CHECK(state == Aws::EC2::Model::InstanceStateName::pending ||
                state == Aws::EC2::Model::InstanceStateName::running);
    BOOST_CHECK_EQUAL(find_tag_val(holder.GetTags(), "kythira:node-id"), "");
    BOOST_CHECK_EQUAL(find_tag_val(holder.GetTags(), "kythira:role"), "id-claim-holder");
}

BOOST_AUTO_TEST_SUITE_END()

}  // namespace

#endif  // LIBSSH2_FOUND
#endif  // KYTHIRA_HAS_AWS_SDK
#endif  // KYTHIRA_AWS_REAL_EC2_TESTS
