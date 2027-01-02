// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// CreateSnapshots and CreateImage (`.kiro/specs/ec2-compatible-api/`
/// task 13, Requirements 8.2 and 9.2): an instance's network volumes
/// snapshotted at one cut, and an image registered from them.
///
/// Both read the instance record for its network volumes (those whose
/// attach finished: a volume still attaching or detaching is left out)
/// and hand them to `snapshot_service::snapshot_volumes`, which commits
/// every snapshot record and then asks the backend for one multi-volume
/// cut, so the snapshots are crash-consistent with each other: what a
/// power cut would have left on the volumes at one instant.
///
/// CreateImage registers the image at once through
/// `image_service::register_created`, with one `Ebs` mapping per
/// snapshot (the device name, size and `DeleteOnTermination` the
/// instance has); the image is `pending` until every snapshot completes.
/// `NoReboot` is honoured as that crash-consistent cut. Without it EC2
/// shuts the guest down cleanly first; there is no guest agent here to
/// ask, so the cut is the same crash-consistent one either way, a
/// documented difference. Only instances whose root is a network volume
/// can make an image (EC2 refuses instance-store roots too); a mapping
/// may leave a data volume out with `NoDevice`, and any other change to
/// the mappings is refused.
///
/// The instance records are read through `instance_store`, so this
/// builds without the fleet layer; `ec2_node` registers it where it
/// hosts instances.

#include <kythira/ec2/ec2_front_end.hpp>
#include <kythira/ec2/ec2_ids.hpp>
#include <kythira/ec2/ec2_images.hpp>
#include <kythira/ec2/ec2_instances.hpp>
#include <kythira/ec2/ec2_snapshots.hpp>
#include <kythira/ec2/ec2_tags.hpp>

#include <raft/aws_ec2_protocol.hpp>
#include <raft/aws_query_protocol.hpp>

#include <algorithm>
#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::ec2 {

class instance_image_service {
public:
    instance_image_service(const instance_store& instances, snapshot_service& snapshots,
                           image_service& images)
        : _instances(instances), _snapshots(snapshots), _images(images) {}

    template<class FrontEnd> void register_with(FrontEnd& fe) {
        const auto bind = [this](auto prep, auto exec) -> operation_handler {
            return {[this, prep](call_context& c, const aws_ec2::params& p) {
                        return (this->*prep)(c, p);
                    },
                    [this, exec](call_context& c, const aws_ec2::params& p) {
                        return (this->*exec)(c, p);
                    }};
        };
        fe.on("CreateSnapshots", bind(&instance_image_service::prepare_snapshots,
                                      &instance_image_service::create_snapshots));
        fe.on("CreateImage",
              bind(&instance_image_service::prepare_image, &instance_image_service::create_image));
    }

private:
    const instance_store& _instances;
    snapshot_service& _snapshots;
    image_service& _images;

    using result_xml = aws_ec2::result<std::string>;
    using plan_result = aws_ec2::result<authz_plan>;

    static constexpr std::size_t k_max_description = 255;

    [[nodiscard]] static auto invalid(std::string m) -> aws_ec2::error {
        return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_value, std::move(m));
    }
    [[nodiscard]] static auto unsupported(std::string m) -> aws_ec2::error {
        return aws_ec2::make_error(aws_ec2::codes::unsupported_operation, std::move(m));
    }
    [[nodiscard]] static auto missing(std::string_view name) -> aws_ec2::error {
        return aws_ec2::make_error(aws_ec2::codes::missing_parameter,
                                   "The request must contain the parameter " + std::string(name));
    }

    [[nodiscard]] static auto instance_id(const aws_ec2::params& p, std::string_view name)
        -> aws_ec2::result<std::uint64_t> {
        const auto text = p.get(name);
        if (!text || text->empty()) {
            return missing(name);
        }
        const auto id = parse_id(id_kind::instance, *text);
        if (!id) {
            return aws_ec2::make_error("InvalidInstanceID.Malformed",
                                       "Invalid id: \"" + std::string(*text) + "\"");
        }
        return *id;
    }

    [[nodiscard]] auto instance(const call_context& ctx, std::uint64_t id) const
        -> aws_ec2::result<instance_record> {
        std::optional<instance_record> out;
        _instances.read([&](const instance_state_machine& sm) {
            if (const auto* v = sm.find(ctx._principal.account, id)) {
                out = *v;
            }
        });
        if (!out || out->_phase == instance_phase::terminated) {
            return aws_ec2::make_error(
                "InvalidInstanceID.NotFound",
                "The instance ID '" + render_id(id_kind::instance, id) + "' does not exist");
        }
        return *out;
    }

    /// The instance's network volumes whose attach has finished.
    [[nodiscard]] static auto network_volumes(const instance_record& v)
        -> std::vector<instance_device> {
        std::vector<instance_device> out;
        for (const auto& d : v._devices) {
            if (d._backing == device_backing::ebs && d._state == device_state::attached) {
                out.push_back(d);
            }
        }
        return out;
    }

    [[nodiscard]] static auto description(const aws_ec2::params& p)
        -> aws_ec2::result<std::string> {
        const auto d = p.get("Description").value_or("");
        if (d.size() > k_max_description) {
            return invalid("Description must be at most 255 characters.");
        }
        return std::string(d);
    }

    // ---- CreateSnapshots ---------------------------------------------------------

    struct snapshots_input {
        instance_record _instance{};
        std::vector<snapshot_service::volume_snapshot_request> _requests{};
    };

    [[nodiscard]] auto snapshots_inputs(const call_context& ctx, const aws_ec2::params& p) const
        -> aws_ec2::result<snapshots_input> {
        if (p.has("OutpostArn")) {
            return unsupported("OutpostArn is not supported.");
        }
        if (const auto loc = p.get("Location"); loc && *loc != "regional") {
            return unsupported("Only regional snapshots are supported.");
        }
        const auto id = instance_id(p, "InstanceSpecification.InstanceId");
        if (!id) {
            return id.err();
        }
        const auto exclude_boot = p.boolean("InstanceSpecification.ExcludeBootVolume");
        if (!exclude_boot) {
            return exclude_boot.err();
        }
        const auto excluded_texts = p.list("InstanceSpecification.ExcludeDataVolumeId");
        if (!excluded_texts) {
            return excluded_texts.err();
        }
        std::set<std::uint64_t> excluded;
        for (const auto& t : *excluded_texts) {
            const auto v = parse_id(id_kind::volume, t);
            if (!v) {
                return aws_ec2::make_error(malformed_id_code(id_kind::volume),
                                           "Invalid id: \"" + std::string(t) + "\"");
            }
            excluded.insert(*v);
        }
        const auto copy = p.get("CopyTagsFromSource");
        if (copy && *copy != "volume") {
            return invalid("Value (" + std::string(*copy) +
                           ") for parameter CopyTagsFromSource is invalid.");
        }
        auto desc = description(p);
        if (!desc) {
            return desc.err();
        }
        auto tags = tags_on_create(p, {"snapshot"});
        if (!tags) {
            return tags.err();
        }
        auto v = instance(ctx, *id);
        if (!v) {
            return v.err();
        }
        snapshots_input in;
        in._instance = *v;
        for (const auto& d : network_volumes(*v)) {
            const bool root = d._name == v->_root_device;
            if (root && excluded.contains(d._volume_id)) {
                return invalid("The root volume " + render_id(id_kind::volume, d._volume_id) +
                               " cannot be excluded as a data volume; use ExcludeBootVolume.");
            }
            if ((root && exclude_boot->value_or(false)) ||
                (!root && excluded.contains(d._volume_id))) {
                continue;
            }
            snapshot_service::volume_snapshot_request q;
            q._volume = d._volume_id;
            q._description = *desc;
            q._copy_volume_tags = copy.has_value();
            if (const auto it = tags->find("snapshot"); it != tags->end()) {
                q._tags = it->second;
            }
            in._requests.push_back(std::move(q));
        }
        if (in._requests.empty()) {
            return invalid("The instance " + render_id(id_kind::instance, v->_id) +
                           " has no network volumes to snapshot.");
        }
        return in;
    }

    auto prepare_snapshots(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto in = snapshots_inputs(ctx, p);
        if (!in) {
            return in.err();
        }
        authz_plan plan;
        auto& i = plan.on("instance", render_id(id_kind::instance, in->_instance._id));
        i._resource_tags = to_pairs(in->_instance._tags);
        for (const auto& q : in->_requests) {
            (void)plan.on("volume", render_id(id_kind::volume, q._volume));
        }
        (void)plan.on("snapshot", "*");
        if (!in->_requests.front()._tags.empty()) {
            plan.tag_on_create(ctx._operation, "snapshot", "*",
                               to_pairs(in->_requests.front()._tags));
        }
        return plan;
    }

    auto create_snapshots(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        auto in = snapshots_inputs(ctx, p);
        if (!in) {
            return in.err();
        }
        auto made = _snapshots.snapshot_volumes(ctx._principal.account, in->_requests);
        if (!made) {
            return made.err();
        }
        aws_query::xml_writer w;
        w.open("snapshotSet");
        for (const auto& s : *made) {
            w.open("item");
            _snapshots.render_info(w, s);
            w.close();
        }
        w.close();
        return w.str();
    }

    // ---- CreateImage ---------------------------------------------------------------

    struct image_input {
        instance_record _instance{};
        std::string _name{};
        std::string _description{};
        std::vector<instance_device> _devices{};  ///< snapshotted, root first
        tag_map _image_tags{};
        tag_map _snapshot_tags{};
    };

    [[nodiscard]] auto image_inputs(const call_context& ctx, const aws_ec2::params& p) const
        -> aws_ec2::result<image_input> {
        const auto id = instance_id(p, "InstanceId");
        if (!id) {
            return id.err();
        }
        if (const auto loc = p.get("SnapshotLocation"); loc && *loc != "regional") {
            return unsupported("Only regional snapshots are supported.");
        }
        if (p.has("BootModeOverride")) {
            return unsupported("BootModeOverride is not supported.");
        }
        image_input in;
        in._name = std::string(p.get("Name").value_or(""));
        if (auto e = _images.name_error(ctx._principal.account, in._name)) {
            return *e;
        }
        auto desc = description(p);
        if (!desc) {
            return desc.err();
        }
        in._description = *desc;
        const auto no_reboot = p.boolean("NoReboot");
        if (!no_reboot) {
            return no_reboot.err();
        }
        auto tags = tags_on_create(p, {"image", "snapshot"});
        if (!tags) {
            return tags.err();
        }
        if (const auto it = tags->find("image"); it != tags->end()) {
            in._image_tags = it->second;
        }
        if (const auto it = tags->find("snapshot"); it != tags->end()) {
            in._snapshot_tags = it->second;
        }
        auto v = instance(ctx, *id);
        if (!v) {
            return v.err();
        }
        in._instance = *v;
        const auto iid = render_id(id_kind::instance, v->_id);
        if (v->_phase != instance_phase::running && v->_phase != instance_phase::stopped) {
            return aws_ec2::make_error(
                "IncorrectInstanceState",
                "The instance '" + iid + "' is not in the 'running' or 'stopped' state.");
        }
        const auto* root = v->root();
        if (root == nullptr || root->_backing != device_backing::ebs) {
            return unsupported("The instance '" + iid +
                               "' has an instance-store root; only instances whose root is a "
                               "network volume can make an image.");
        }
        if (root->_state != device_state::attached) {
            return aws_ec2::make_error(
                "IncorrectInstanceState",
                "The instance '" + iid + "' root volume is still attaching.");
        }
        const auto maps = p.structs("BlockDeviceMapping");
        if (!maps) {
            return maps.err();
        }
        std::set<std::string> dropped;
        for (const auto& m : *maps) {
            const auto name = std::string(m.get("DeviceName").value_or(""));
            if (name.empty()) {
                return missing("BlockDeviceMapping.DeviceName");
            }
            if (!m.has("NoDevice") || m.has("Ebs") || m.has("VirtualName")) {
                return unsupported(
                    "CreateImage takes the instance's volumes as they are; a mapping may only "
                    "leave one out with NoDevice.");
            }
            if (name == v->_root_device) {
                return invalid("The root device " + name + " cannot be left out.");
            }
            dropped.insert(name);
        }
        for (const auto& d : network_volumes(*v)) {
            if (dropped.contains(d._name)) {
                continue;
            }
            if (d._name == v->_root_device) {
                in._devices.insert(in._devices.begin(), d);
            } else {
                in._devices.push_back(d);
            }
        }
        return in;
    }

    auto prepare_image(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto in = image_inputs(ctx, p);
        if (!in) {
            return in.err();
        }
        authz_plan plan;
        auto& i = plan.on("instance", render_id(id_kind::instance, in->_instance._id));
        i._resource_tags = to_pairs(in->_instance._tags);
        (void)plan.on("image", "*");
        (void)plan.on("snapshot", "*");
        if (!in->_image_tags.empty()) {
            plan.tag_on_create(ctx._operation, "image", "*", to_pairs(in->_image_tags));
        }
        if (!in->_snapshot_tags.empty()) {
            plan.tag_on_create(ctx._operation, "snapshot", "*", to_pairs(in->_snapshot_tags));
        }
        return plan;
    }

    auto create_image(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        auto in = image_inputs(ctx, p);
        if (!in) {
            return in.err();
        }
        std::vector<snapshot_service::volume_snapshot_request> requests;
        for (const auto& d : in->_devices) {
            snapshot_service::volume_snapshot_request q;
            q._volume = d._volume_id;
            q._description = "Created by CreateImage(" +
                             render_id(id_kind::instance, in->_instance._id) + ") for " + in->_name;
            q._tags = in->_snapshot_tags;
            requests.push_back(std::move(q));
        }
        auto made = _snapshots.snapshot_volumes(ctx._principal.account, requests);
        if (!made) {
            return made.err();
        }
        image_record img;
        img._name = in->_name;
        img._description = in->_description;
        img._architecture = in->_instance._architecture;
        img._root_device = in->_instance._root_device;
        img._tags = in->_image_tags;
        for (std::size_t k = 0; k < made->size(); ++k) {
            const auto& d = in->_devices[k];
            img._mappings.push_back(
                image_mapping{._device = d._name,
                              ._snapshot = (*made)[k]._id,
                              ._size = d._size_gib,
                              ._delete_on_termination = d._delete_on_termination,
                              ._ebs = true});
        }
        const auto id = _images.register_created(ctx, std::move(img));
        if (!id) {
            // The snapshots stay, as EC2's do when an image fails: the
            // caller can see and delete them.
            return id.err();
        }
        aws_query::xml_writer w;
        w.element("imageId", render_id(id_kind::image, *id));
        return w.str();
    }
};

}  // namespace kythira::ec2
