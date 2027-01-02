// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_snapshots.hpp
/// @brief The EBS snapshot operations (`.kiro/specs/ec2-compatible-api/`
///        task 12, Requirements 9.1 and 9.6): CreateSnapshot,
///        DeleteSnapshot, DescribeSnapshots and fast snapshot restores
///        (Enable, Disable, DescribeFastSnapshotRestores) over the volume
///        group's snapshot records and the volume backend.
///
/// ### The backend stores them
///
/// A snapshot is its backend's: khold cuts every stripe group of the
/// volume at one point, uploads the changed chunks to the object store the
/// operator configured and assembles antikythera's image format v2
/// manifest, so the snapshot's data never passes through EC2 and the
/// mapping from snapshot to manifest is the backend's (Requirement 9.6).
/// hold has no snapshots (Clark's rule: EC2's snapshots come from khold),
/// so a snapshot of a hold volume is refused with UnsupportedOperation.
///
/// What EBS shows besides (the account, the volume and its size, the KMS
/// key, the description, tags and start time) is a `snapshot_record` in
/// the volume group (ec2_volumes.hpp), so a lineage's snapshots share its
/// group. A create commits the record first, so a lost answer leaves a
/// record rather than an unnamed cut, then asks the backend; a refusal
/// marks the record failed and the caller gets EC2's error.
///
/// ### States, derived
///
/// | State | Condition |
/// |---|---|
/// | `pending` | the backend queued, is cutting or is storing it; progress is chunks stored over
/// chunks to store | | `completed` | stored: volumes can be restored from it | | `error` | the
/// backend refused it, failed to store it, or no longer holds it unasked |
///
/// A delete asks the backend, then hides the record. The record itself
/// stays until the backend has swept the data (`volume_service::purge`
/// forgets it then), because the lineage's key must outlive every chunk it
/// encrypted.
///
/// ### Fast snapshot restores
///
/// EBS pre-warms a snapshot per zone, so a volume restored there is fully
/// readable at once. khold's fast restore does the same per volume: it
/// copies every chunk at its fast rate and refuses attachments until the
/// volume is whole, so a fast-restored volume is `creating` until then and
/// never serves a read that waits on the store. There is nothing to warm
/// beforehand, so an enabled pair is `enabled` at once (its enabling,
/// optimizing and enabled times are the same) and a disabled one goes at
/// once (`disabling` in the answer). Pairs are records in the volume group
/// (`enable_fast_restore_command`), at most 50 per account as EBS's
/// default quota, and go with their snapshot. EBS's volume creation
/// credits are not modelled: every restore in an enabled zone is fast.
///
/// ### Left for later
///
/// `CreateSnapshots` (an instance's volumes at one cut) is
/// `instance_image_service` (ec2_instance_images.hpp, task 13) over
/// `snapshot_volumes`; snapshot sharing (`createVolumePermission`),
/// archive tiers, locks, the recycle bin and `CopySnapshot` are not part
/// of task 12 and stay in doc/unsupported.md. `DeleteSnapshot` of a
/// snapshot a registered image uses answers InvalidSnapshot.InUse through
/// `in_use`, which the image service supplies.

#include <kythira/ec2/ec2_catalog.hpp>
#include <kythira/ec2/ec2_filters.hpp>
#include <kythira/ec2/ec2_front_end.hpp>
#include <kythira/ec2/ec2_ids.hpp>
#include <kythira/ec2/ec2_region.hpp>
#include <kythira/ec2/ec2_tags.hpp>
#include <kythira/ec2/ec2_volumes.hpp>

#include <raft/aws_ec2_protocol.hpp>
#include <raft/aws_query_protocol.hpp>

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::ec2 {

class snapshot_service {
public:
    /// Who still needs a snapshot, if anyone: an image's ID (rendered) the
    /// account registered from it. Empty when none does.
    using in_use_fn = std::function<std::string(std::string_view account, std::uint64_t id)>;

    snapshot_service(catalog_store& catalog, volume_record_store& records, volume_backend& backend,
                     region_config region, std::shared_ptr<const aws_query::marker_sealer> sealer)
        : _catalog(catalog),
          _records(records),
          _backend(backend),
          _region(std::move(region)),
          _sealer(std::move(sealer)) {}

    template<class FrontEnd> void register_with(FrontEnd& fe) {
        const auto bind = [this](auto prep, auto exec) -> operation_handler {
            return {[this, prep](call_context& c, const aws_ec2::params& p) {
                        return (this->*prep)(c, p);
                    },
                    [this, exec](call_context& c, const aws_ec2::params& p) {
                        return (this->*exec)(c, p);
                    }};
        };
        fe.on("CreateSnapshot", bind(&snapshot_service::prepare_create, &snapshot_service::create));
        fe.on("DeleteSnapshot",
              bind(&snapshot_service::prepare_snapshot, &snapshot_service::remove));
        fe.on("EnableFastSnapshotRestores",
              bind(&snapshot_service::prepare_fast, &snapshot_service::enable_fast));
        fe.on("DisableFastSnapshotRestores",
              bind(&snapshot_service::prepare_fast, &snapshot_service::disable_fast));
        const auto read = [this](auto exec) -> operation_handler {
            return {[](call_context&, const aws_ec2::params&) -> aws_ec2::result<authz_plan> {
                        return authz_plan{};
                    },
                    [this, exec](call_context& c, const aws_ec2::params& p) {
                        return (this->*exec)(c, p);
                    }};
        };
        fe.on("DescribeSnapshots", read(&snapshot_service::describe));
        fe.on("DescribeFastSnapshotRestores", read(&snapshot_service::describe_fast));
    }

    /// Set by the image service: DeleteSnapshot refuses a snapshot an image
    /// still names.
    auto set_in_use(in_use_fn f) -> void { _in_use = std::move(f); }

    /// One volume of a multi-volume snapshot (CreateSnapshots, CreateImage).
    struct volume_snapshot_request {
        std::uint64_t _volume = 0;
        std::string _description{};
        tag_map _tags{};
        bool _copy_volume_tags = false;  ///< CopyTagsFromSource=volume
    };

    /// Snapshots of several volumes of `account` cut at one point (the
    /// backend takes one `create_snapshots` call): every record first,
    /// then the cut; a refusal marks every record failed. Each volume
    /// must be live; the answer is in the requests' order.
    auto snapshot_volumes(std::string_view account,
                          const std::vector<volume_snapshot_request>& requests)
        -> aws_ec2::result<std::vector<snapshot_record>> {
        std::vector<volume_record> vols;
        for (const auto& q : requests) {
            std::optional<volume_record> v;
            _records.read([&](const volume_record_state_machine& sm) {
                if (const auto* r = sm.find(account, q._volume)) {
                    v = *r;
                }
            });
            if (!v || v->_deleted_ms != 0 || v->_failed) {
                return volume_not_found(render_id(id_kind::volume, q._volume));
            }
            vols.push_back(*v);
        }
        if (requests.empty()) {
            return std::vector<snapshot_record>{};
        }
        const auto ids = _catalog.catalog(
            allocate_ids_command{id_kind::snapshot, static_cast<std::uint64_t>(requests.size())});
        if (!ids) {
            return unavailable();
        }
        if (ids->_status != catalog_status::ok || ids->_end - ids->_first < requests.size()) {
            return aws_ec2::make_error(aws_ec2::codes::internal_error,
                                       "The region has run out of snapshot identifiers.");
        }
        std::vector<snapshot_record> out;
        std::vector<snapshot_spec> specs;
        const auto now = now_ms();
        for (std::size_t i = 0; i < requests.size(); ++i) {
            snapshot_record r;
            r._id = ids->_first + i;
            r._account = std::string(account);
            r._volume = vols[i]._id;
            r._lineage = vols[i]._lineage;
            r._volume_size = vols[i]._size_gib;
            r._kms_key = vols[i]._kms_key;
            r._description = requests[i]._description;
            r._created_ms = now;
            if (requests[i]._copy_volume_tags) {
                r._tags = vols[i]._tags;
            }
            for (const auto& [k, v] : requests[i]._tags) {
                r._tags[k] = v;  // the call's own tags win over the volume's
            }
            const auto put = _records.submit(put_snapshot_command{r});
            if (!put ||
                (*put != volume_record_status::ok && *put != volume_record_status::duplicate)) {
                for (const auto& done : out) {
                    (void)_records.submit(fail_snapshot_command{done._account, done._id});
                }
                return unavailable();
            }
            specs.push_back(snapshot_spec{._id = r._id, ._volume = r._volume});
            out.push_back(std::move(r));
        }
        const auto refused = _backend.create_snapshots(specs);
        if (refused != volume_refusal::none) {
            for (auto& r : out) {
                (void)_records.submit(fail_snapshot_command{r._account, r._id});
            }
            return refusal_error(refused, render_id(id_kind::volume, out.front()._volume));
        }
        return out;
    }

    /// A snapshot's condition now, from the backend.
    [[nodiscard]] auto condition(std::uint64_t id) const -> std::optional<snapshot_condition> {
        return _backend.snapshot_condition(id);
    }

    /// CreateSnapshots' `SnapshotInfo` for `s`.
    auto render_info(aws_query::xml_writer& w, const snapshot_record& s) const -> void {
        const auto c = _backend.snapshot_condition(s._id);
        w.element("description", s._description);
        aws_ec2::tag_set(w, s._tags);
        w.boolean("encrypted", true)
            .element("volumeId", render_id(id_kind::volume, s._volume))
            .element("state", state_of(s, c))
            .element("volumeSize", std::to_string(s._volume_size))
            .element("startTime", aws_ec2::timestamp(std::chrono::system_clock::time_point(
                                      std::chrono::milliseconds(s._created_ms))))
            .element("progress", progress_of(s, c))
            .element("ownerId", s._account)
            .element("snapshotId", render_id(id_kind::snapshot, s._id));
    }

    /// The EBS state of a snapshot (DescribeSnapshots' `status`).
    [[nodiscard]] static auto state_of(const snapshot_record& s,
                                       const std::optional<snapshot_condition>& c)
        -> std::string_view {
        if (s._failed || !c) {
            return "error";
        }
        switch (c->_state) {
            case snapshot_state::pending:
                return "pending";
            case snapshot_state::completed:
                return "completed";
            case snapshot_state::failed:
            case snapshot_state::deleting:
                break;
        }
        return "error";
    }

    /// EBS's progress, `0%` to `100%`.
    [[nodiscard]] static auto progress_of(const snapshot_record& s,
                                          const std::optional<snapshot_condition>& c)
        -> std::string {
        const auto state = state_of(s, c);
        if (state == "completed") {
            return "100%";
        }
        if (state != "pending" || c->_stored + c->_pending == 0) {
            return "0%";
        }
        // Never 100% before the manifest is stored.
        return std::to_string(
                   std::min<std::uint64_t>(99, c->_stored * 100 / (c->_stored + c->_pending))) +
               "%";
    }

private:
    catalog_store& _catalog;
    volume_record_store& _records;
    volume_backend& _backend;
    region_config _region;
    std::shared_ptr<const aws_query::marker_sealer> _sealer;
    in_use_fn _in_use;

    using result_xml = aws_ec2::result<std::string>;
    using plan_result = aws_ec2::result<authz_plan>;

    static constexpr std::size_t k_max_description = 255;

    [[nodiscard]] static auto now_ms() -> std::int64_t {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::system_clock::now().time_since_epoch())
            .count();
    }
    [[nodiscard]] static auto unavailable() -> aws_ec2::error {
        return aws_ec2::make_error(aws_ec2::codes::internal_error,
                                   "The request could not be committed in time; retry it.");
    }
    [[nodiscard]] static auto unsupported(std::string m) -> aws_ec2::error {
        return aws_ec2::make_error(aws_ec2::codes::unsupported_operation, std::move(m));
    }
    [[nodiscard]] static auto snapshot_not_found(std::string_view id) -> aws_ec2::error {
        return aws_ec2::make_error("InvalidSnapshot.NotFound",
                                   "The snapshot '" + std::string(id) + "' does not exist.");
    }
    [[nodiscard]] static auto volume_not_found(std::string_view id) -> aws_ec2::error {
        return aws_ec2::make_error("InvalidVolume.NotFound",
                                   "The volume '" + std::string(id) + "' does not exist.");
    }

    template<class F> auto read_records(F&& f) const {
        using R = decltype(f(std::declval<const volume_record_state_machine&>()));
        std::optional<R> out;
        _records.read([&](const volume_record_state_machine& sm) { out = f(sm); });
        return std::move(*out);
    }

    static auto parse(id_kind k, std::string_view name, const aws_ec2::params& p)
        -> aws_ec2::result<std::uint64_t> {
        const auto text = p.get(name);
        if (!text || text->empty()) {
            return aws_ec2::make_error(
                aws_ec2::codes::missing_parameter,
                "The request must contain the parameter " + std::string(name));
        }
        const auto id = parse_id(k, *text);
        if (!id) {
            return aws_ec2::make_error(malformed_id_code(k),
                                       "Invalid id: \"" + std::string(*text) + "\"");
        }
        return *id;
    }

    [[nodiscard]] auto volume(const call_context& ctx, std::uint64_t id) const
        -> std::optional<volume_record> {
        return read_records([&](const volume_record_state_machine& sm) {
            const auto* v = sm.find(ctx._principal.account, id);
            return v == nullptr ? std::nullopt : std::optional{*v};
        });
    }
    [[nodiscard]] auto snapshot(const call_context& ctx, std::uint64_t id) const
        -> std::optional<snapshot_record> {
        return read_records([&](const volume_record_state_machine& sm) {
            const auto* s = sm.find_snapshot(ctx._principal.account, id);
            return s == nullptr || s->_deleted_ms != 0 ? std::nullopt : std::optional{*s};
        });
    }

    [[nodiscard]] static auto refusal_error(volume_refusal r, std::string_view volume)
        -> aws_ec2::error {
        switch (r) {
            case volume_refusal::unsupported:
                return unsupported("Volume " + std::string(volume) +
                                   " cannot be snapshotted: snapshots need a volume class that "
                                   "khold serves (EC2_VOLUME_BACKENDS).");
            case volume_refusal::unknown:
                return volume_not_found(volume);
            case volume_refusal::busy:
                return aws_ec2::make_error("IncorrectState",
                                           "Volume " + std::string(volume) +
                                               " is being created, moved or restored; retry "
                                               "once it settles.");
            case volume_refusal::other:
                return aws_ec2::make_error(
                    aws_ec2::codes::invalid_parameter_value,
                    "Volume " + std::string(volume) + " cannot be snapshotted.");
            default:
                break;
        }
        return unavailable();
    }

    // ---- prepare ----------------------------------------------------------------

    struct create_input {
        std::uint64_t _volume = 0;
        std::string _description{};
        tag_map _tags{};
    };

    [[nodiscard]] static auto create_inputs(const aws_ec2::params& p)
        -> aws_ec2::result<create_input> {
        create_input in;
        auto vol = parse(id_kind::volume, "VolumeId", p);
        if (!vol) {
            return vol.err();
        }
        in._volume = *vol;
        if (p.has("OutpostArn")) {
            return unsupported("OutpostArn is not supported.");
        }
        if (const auto loc = p.get("Location"); loc && *loc != "regional") {
            return unsupported("Only regional snapshots are supported.");
        }
        if (const auto d = p.get("Description")) {
            if (d->size() > k_max_description) {
                return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_value,
                                           "Description must be at most 255 characters.");
            }
            in._description = std::string(*d);
        }
        auto all = tags_on_create(p, {"snapshot"});
        if (!all) {
            return all.err();
        }
        if (const auto it = all->find("snapshot"); it != all->end()) {
            in._tags = it->second;
        }
        return in;
    }

    auto prepare_create(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto in = create_inputs(p);
        if (!in) {
            return in.err();
        }
        authz_plan plan;
        // EC2 checks CreateSnapshot on the volume and on the new snapshot.
        auto& v = plan.on("volume", render_id(id_kind::volume, in->_volume));
        if (const auto rec = volume(ctx, in->_volume)) {
            v._resource_tags = to_pairs(rec->_tags);
            v._keys.emplace_back("ec2:VolumeSize",
                                 std::vector<std::string>{std::to_string(rec->_size_gib)});
        }
        auto& sn = plan.on("snapshot", "*");
        sn._keys.emplace_back("ec2:Encrypted", std::vector<std::string>{"true"});
        if (!in->_tags.empty()) {
            plan.tag_on_create(ctx._operation, "snapshot", "*", to_pairs(in->_tags));
        }
        return plan;
    }

    auto prepare_snapshot(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto id = parse(id_kind::snapshot, "SnapshotId", p);
        if (!id) {
            return id.err();
        }
        authz_plan plan;
        auto& c = plan.on("snapshot", render_id(id_kind::snapshot, *id));
        if (const auto s = snapshot(ctx, *id)) {
            c._resource_tags = to_pairs(s->_tags);
        }
        return plan;
    }

    // ---- execute ----------------------------------------------------------------

    auto render(aws_query::xml_writer& w, const snapshot_record& s,
                const std::optional<snapshot_condition>& c) const -> void {
        w.element("snapshotId", render_id(id_kind::snapshot, s._id))
            .element("volumeId", render_id(id_kind::volume, s._volume))
            .element("status", state_of(s, c))
            .element("startTime", aws_ec2::timestamp(std::chrono::system_clock::time_point(
                                      std::chrono::milliseconds(s._created_ms))))
            .element("progress", progress_of(s, c))
            .element("ownerId", s._account)
            .element("description", s._description)
            .element("volumeSize", std::to_string(s._volume_size))
            .boolean("encrypted", true)
            .element("kmsKeyId", s._kms_key)
            .element("storageTier", "standard");
        aws_ec2::tag_set(w, s._tags);
    }

    auto create(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        auto in = create_inputs(p);
        if (!in) {
            return in.err();
        }
        const auto rendered = render_id(id_kind::volume, in->_volume);
        const auto v = volume(ctx, in->_volume);
        if (!v || v->_deleted_ms != 0 || v->_failed) {
            return volume_not_found(rendered);
        }
        const auto ids = _catalog.catalog(allocate_ids_command{id_kind::snapshot, 1});
        if (!ids) {
            return unavailable();
        }
        if (ids->_status != catalog_status::ok) {
            return aws_ec2::make_error(aws_ec2::codes::internal_error,
                                       "The region has run out of snapshot identifiers.");
        }
        snapshot_record s;
        s._id = ids->_first;
        s._account = v->_account;
        s._volume = v->_id;
        s._lineage = v->_lineage;
        s._volume_size = v->_size_gib;
        s._kms_key = v->_kms_key;
        s._description = in->_description;
        s._created_ms = now_ms();
        s._tags = in->_tags;
        const auto put = _records.submit(put_snapshot_command{s});
        if (!put || (*put != volume_record_status::ok && *put != volume_record_status::duplicate)) {
            return unavailable();
        }
        const std::array specs{snapshot_spec{._id = s._id, ._volume = s._volume}};
        const auto r = _backend.create_snapshots(specs);
        if (r != volume_refusal::none) {
            (void)_records.submit(fail_snapshot_command{s._account, s._id});
            return refusal_error(r, rendered);
        }
        aws_query::xml_writer w;
        render(w, s, _backend.snapshot_condition(s._id));
        return w.str();
    }

    auto remove(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        const auto id = *parse(id_kind::snapshot, "SnapshotId", p);
        const auto rendered = render_id(id_kind::snapshot, id);
        const auto s = snapshot(ctx, id);
        if (!s) {
            return snapshot_not_found(rendered);
        }
        if (_in_use) {
            if (const auto image = _in_use(s->_account, id); !image.empty()) {
                return aws_ec2::make_error(
                    "InvalidSnapshot.InUse",
                    "The snapshot " + rendered + " is currently in use by " + image);
            }
        }
        if (!s->_failed) {
            const auto r = _backend.delete_snapshot(id);
            switch (r) {
                case volume_refusal::none:
                case volume_refusal::unknown_snapshot:
                case volume_refusal::unsupported:
                    break;
                case volume_refusal::snapshot_busy:
                    return aws_ec2::make_error(
                        "InvalidSnapshot.InUse",
                        "The snapshot " + rendered +
                            " is still being taken, or a volume restored from it is still "
                            "copying from it.");
                default:
                    return unavailable();
            }
        }
        if (!_records.submit(delete_snapshot_record_command{s->_account, id, now_ms()})) {
            return unavailable();
        }
        return std::string(aws_ec2::return_true);
    }

    // ---- describe ------------------------------------------------------------------

    /// The accounts `OwnerId.N` names (`self` the caller's), or nothing
    /// when it is absent. `amazon` and other aliases own nothing here.
    [[nodiscard]] static auto owners(const call_context& ctx, const aws_ec2::params& p)
        -> aws_ec2::result<std::optional<std::vector<std::string>>> {
        auto texts = p.list("Owner");
        if (!texts) {
            return texts.err();
        }
        if (texts->empty()) {
            return std::optional<std::vector<std::string>>{};
        }
        std::vector<std::string> out;
        for (const auto& t : *texts) {
            out.push_back(t == "self" ? ctx._principal.account : t);
        }
        return std::optional{std::move(out)};
    }

    auto describe(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        const auto fs =
            filter_set::read(p, {"description", "encrypted", "owner-alias", "owner-id", "progress",
                                 "snapshot-id", "start-time", "status", "storage-tier",
                                 "tag:", "tag-key", "tag-value", "volume-id", "volume-size"});
        if (!fs) {
            return fs.err();
        }
        auto texts = p.list("SnapshotId");
        if (!texts) {
            return texts.err();
        }
        std::vector<std::uint64_t> wanted;
        for (const auto& t : *texts) {
            const auto id = parse_id(id_kind::snapshot, t);
            if (!id) {
                return aws_ec2::make_error(malformed_id_code(id_kind::snapshot),
                                           "Invalid id: \"" + t + "\"");
            }
            wanted.push_back(*id);
        }
        const auto owner = owners(ctx, p);
        if (!owner) {
            return owner.err();
        }
        // RestorableBy.N: nothing is shared, so only the caller (`self` or
        // its account) can restore what it owns, and `all` adds nothing.
        auto restorable = p.list("RestorableBy");
        if (!restorable) {
            return restorable.err();
        }
        const bool restorable_by_caller =
            restorable->empty() || std::ranges::any_of(*restorable, [&](const auto& r) {
                return r == "self" || r == ctx._principal.account;
            });
        const auto context = page_context(ctx._operation, ctx._principal.account);
        const auto req = read_page(p, *_sealer, context, 5, 1000);
        if (!req) {
            return req.err();
        }
        const auto records = read_records([&](const volume_record_state_machine& sm) {
            std::vector<snapshot_record> out;
            for (const auto& [id, s] : sm.snapshots()) {
                if (s._account == ctx._principal.account && s._deleted_ms == 0 &&
                    (wanted.empty() || std::ranges::find(wanted, id) != wanted.end())) {
                    out.push_back(s);
                }
            }
            return out;
        });
        for (const auto id : wanted) {
            if (std::ranges::none_of(records, [&](const auto& s) { return s._id == id; })) {
                return snapshot_not_found(render_id(id_kind::snapshot, id));
            }
        }
        std::vector<std::pair<std::string, std::string>> items;
        for (const auto& s : records) {
            if ((*owner && std::ranges::find(**owner, s._account) == (*owner)->end()) ||
                !restorable_by_caller) {
                continue;
            }
            const auto c = _backend.snapshot_condition(s._id);
            const auto fields = [&](std::string_view n) -> std::vector<std::string> {
                if (n == "description") {
                    return {s._description};
                }
                if (n == "encrypted") {
                    return {"true"};
                }
                if (n == "owner-id") {
                    return {s._account};
                }
                if (n == "progress") {
                    return {progress_of(s, c)};
                }
                if (n == "snapshot-id") {
                    return {render_id(id_kind::snapshot, s._id)};
                }
                if (n == "start-time") {
                    return {aws_ec2::timestamp(std::chrono::system_clock::time_point(
                        std::chrono::milliseconds(s._created_ms)))};
                }
                if (n == "status") {
                    return {std::string(state_of(s, c))};
                }
                if (n == "storage-tier") {
                    return {"standard"};
                }
                if (n == "volume-id") {
                    return {render_id(id_kind::volume, s._volume)};
                }
                if (n == "volume-size") {
                    return {std::to_string(s._volume_size)};
                }
                return {};  // owner-alias: none
            };
            if (!fs->matches(fields, s._tags)) {
                continue;
            }
            aws_query::xml_writer w;
            w.open("item");
            render(w, s, c);
            w.close();
            items.emplace_back(render_id(id_kind::snapshot, s._id), w.str());
        }
        const auto pg = paginate(items, *req, *_sealer, context);
        std::string out = "<snapshotSet>";
        for (const auto& x : pg._items) {
            out += x;
        }
        return out + "</snapshotSet>" + next_token_xml(pg._next_token);
    }

    // ---- fast snapshot restores ----------------------------------------------------

    static constexpr std::string_view k_user_initiated =
        "Client.UserInitiated - Lifecycle state transition";

    [[nodiscard]] auto zone_id(std::string_view name) const -> std::string {
        for (const auto& z : _region._zones) {
            if (z._name == name) {
                return z._id;
            }
        }
        return {};
    }

    struct fast_input {
        std::vector<std::string> _snapshots{};  ///< as given
        std::vector<std::string> _zones{};      ///< names
    };

    [[nodiscard]] auto fast_inputs(const aws_ec2::params& p) const -> aws_ec2::result<fast_input> {
        fast_input in;
        auto snaps = p.list("SourceSnapshotId");
        if (!snaps) {
            return snaps.err();
        }
        if (snaps->empty()) {
            return aws_ec2::make_error(aws_ec2::codes::missing_parameter,
                                       "The request must contain the parameter SourceSnapshotId");
        }
        auto names = p.list("AvailabilityZone");
        auto ids = p.list("AvailabilityZoneId");
        if (!names) {
            return names.err();
        }
        if (!ids) {
            return ids.err();
        }
        if (names->empty() == ids->empty()) {
            return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_combination,
                                       "Specify either AvailabilityZone or AvailabilityZoneId, "
                                       "but not both.");
        }
        for (const auto& t : names->empty() ? *ids : *names) {
            const auto z = std::ranges::find_if(
                _region._zones, [&](const auto& zone) { return zone._name == t || zone._id == t; });
            if (z == _region._zones.end()) {
                return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_value,
                                           "Value (" + t +
                                               ") for parameter availabilityZone is "
                                               "invalid.");
            }
            if (std::ranges::find(in._zones, z->_name) == in._zones.end()) {
                in._zones.push_back(z->_name);
            }
        }
        for (const auto& t : *snaps) {
            if (!parse_id(id_kind::snapshot, t)) {
                return aws_ec2::make_error(malformed_id_code(id_kind::snapshot),
                                           "Invalid id: \"" + t + "\"");
            }
            in._snapshots.push_back(t);
        }
        return in;
    }

    auto prepare_fast(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto in = fast_inputs(p);
        if (!in) {
            return in.err();
        }
        authz_plan plan;
        for (const auto& t : in->_snapshots) {
            auto& c = plan.on("snapshot", t);
            if (const auto s = snapshot(ctx, *parse_id(id_kind::snapshot, t))) {
                c._resource_tags = to_pairs(s->_tags);
            }
        }
        return plan;
    }

    auto write_fast(aws_query::xml_writer& w, std::string_view snapshot, std::string_view zone,
                    std::string_view state, std::string_view owner, std::int64_t since_ms,
                    std::optional<std::int64_t> disabling_ms) const -> void {
        const auto at = [](std::int64_t ms) {
            return aws_ec2::timestamp(
                std::chrono::system_clock::time_point(std::chrono::milliseconds(ms)));
        };
        w.element("snapshotId", snapshot)
            .element("availabilityZone", zone)
            .element("availabilityZoneId", zone_id(zone))
            .element("state", state)
            .element("stateTransitionReason", k_user_initiated)
            .element("ownerId", owner);
        if (since_ms != 0) {
            w.element("enablingTime", at(since_ms))
                .element("optimizingTime", at(since_ms))
                .element("enabledTime", at(since_ms));
        }
        if (disabling_ms) {
            w.element("disablingTime", at(*disabling_ms));
        }
    }

    /// One answer per snapshot: its zones that succeeded and those that
    /// did not, as EBS's successful and unsuccessful sets.
    auto run_fast(call_context& ctx, const aws_ec2::params& p, bool enable) -> result_xml {
        const auto in = *fast_inputs(p);
        aws_query::xml_writer ok;
        aws_query::xml_writer failed;
        ok.open("successful");
        failed.open("unsuccessful");
        for (const auto& text : in._snapshots) {
            const auto id = *parse_id(id_kind::snapshot, text);
            const auto s = snapshot(ctx, id);
            std::vector<std::pair<std::string, aws_ec2::error>> errors;
            for (const auto& zone : in._zones) {
                if (!s) {
                    errors.emplace_back(zone, snapshot_not_found(text));
                    continue;
                }
                const auto before = read_records([&](const volume_record_state_machine& sm) {
                    return sm.fast_restore(id, zone);
                });
                if (!enable) {
                    if (!_records.submit(
                            disable_fast_restore_command{s->_account, id, std::string(zone)})) {
                        errors.emplace_back(zone, unavailable());
                        continue;
                    }
                    ok.open("item");
                    write_fast(ok, text, zone, before ? "disabling" : "disabled", s->_account,
                               before.value_or(0), now_ms());
                    ok.close();
                    continue;
                }
                const auto c = _backend.snapshot_condition(id);
                if (s->_failed || !c || c->_state != snapshot_state::completed) {
                    errors.emplace_back(
                        zone, aws_ec2::make_error("IncorrectState",
                                                  "Snapshot " + text + " is not completed."));
                    continue;
                }
                const auto r = _records.submit(
                    enable_fast_restore_command{s->_account, id, std::string(zone), now_ms()});
                if (!r || *r == volume_record_status::invalid) {
                    errors.emplace_back(zone, unavailable());
                    continue;
                }
                if (*r == volume_record_status::unknown) {
                    errors.emplace_back(zone, snapshot_not_found(text));
                    continue;
                }
                if (*r == volume_record_status::limit) {
                    errors.emplace_back(
                        zone, aws_ec2::make_error("FastSnapshotRestoreLimitExceeded",
                                                  "The account has fast snapshot restore on "
                                                  "for 50 snapshot and zone pairs already."));
                    continue;
                }
                const auto since = read_records([&](const volume_record_state_machine& sm) {
                    return sm.fast_restore(id, zone);
                });
                ok.open("item");
                write_fast(ok, text, zone, "enabled", s->_account, since.value_or(0), std::nullopt);
                ok.close();
            }
            if (!errors.empty()) {
                failed.open("item").element("snapshotId", text);
                failed.open("fastSnapshotRestoreStateErrorSet");
                for (const auto& [zone, e] : errors) {
                    failed.open("item")
                        .element("availabilityZone", zone)
                        .element("availabilityZoneId", zone_id(zone))
                        .open("error")
                        .element("code", e.code)
                        .element("message", e.message)
                        .close()
                        .close();
                }
                failed.close().close();
            }
        }
        ok.close();
        failed.close();
        return ok.str() + failed.str();
    }

    auto enable_fast(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        return run_fast(ctx, p, true);
    }
    auto disable_fast(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        return run_fast(ctx, p, false);
    }

    auto describe_fast(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        const auto fs = filter_set::read(
            p, {"availability-zone", "availability-zone-id", "owner-id", "snapshot-id", "state"});
        if (!fs) {
            return fs.err();
        }
        const auto context = page_context(ctx._operation, ctx._principal.account);
        const auto req = read_page(p, *_sealer, context, 0, 200);
        if (!req) {
            return req.err();
        }
        struct pair_row {
            std::uint64_t _snapshot;
            std::string _zone;
            std::int64_t _since;
        };
        const auto rows = read_records([&](const volume_record_state_machine& sm) {
            std::vector<pair_row> out;
            for (const auto& [key, since] : sm.fast_restores()) {
                const auto* s = sm.find_snapshot(ctx._principal.account, key.first);
                if (s != nullptr && s->_deleted_ms == 0) {
                    out.push_back({key.first, key.second, since});
                }
            }
            return out;
        });
        std::vector<std::pair<std::string, std::string>> items;
        for (const auto& row : rows) {
            const auto id = render_id(id_kind::snapshot, row._snapshot);
            const auto fields = [&](std::string_view n) -> std::vector<std::string> {
                if (n == "availability-zone") {
                    return {row._zone};
                }
                if (n == "availability-zone-id") {
                    return {zone_id(row._zone)};
                }
                if (n == "owner-id") {
                    return {ctx._principal.account};
                }
                if (n == "snapshot-id") {
                    return {id};
                }
                return {"enabled"};  // state
            };
            if (!fs->matches(fields, {})) {
                continue;
            }
            aws_query::xml_writer w;
            w.open("item");
            write_fast(w, id, row._zone, "enabled", ctx._principal.account, row._since,
                       std::nullopt);
            w.close();
            items.emplace_back(id + "/" + row._zone, w.str());
        }
        const auto pg = paginate(items, *req, *_sealer, context);
        std::string out = "<fastSnapshotRestoreSet>";
        for (const auto& x : pg._items) {
            out += x;
        }
        return out + "</fastSnapshotRestoreSet>" + next_token_xml(pg._next_token);
    }
};

}  // namespace kythira::ec2
