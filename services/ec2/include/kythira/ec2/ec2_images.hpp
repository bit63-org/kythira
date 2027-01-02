// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file ec2_images.hpp
/// @brief The AMI operations (`.kiro/specs/ec2-compatible-api/` task 12,
///        Requirements 8.1, 8.3 and 8.4): RegisterImage, DescribeImages,
///        DeregisterImage, and the image attributes (launch permissions,
///        description, IMDS support), over the image group's records.
///
/// ### What an image is
///
/// An image is a record: a name, an architecture, a boot mode and the
/// block-device mappings `RunInstances` (task 13) turns into volumes. Its
/// root comes from one of two places (Requirement 8.1):
///
/// - a snapshot (`BlockDeviceMapping` with `Ebs.SnapshotId` on the root
///   device): one of the caller's completed snapshots, restored into the
///   root volume as `CreateVolume` restores one (ec2_volumes.hpp), so the
///   root shares the snapshot's lineage and key;
/// - an image manifest in the operator's object store (`ImageLocation`,
///   `bucket/key`): antikythera's image format, which `image_manifests`
///   reads once at registration. The record keeps the manifest's name
///   (its SHA-256), store, chunk size and length, so a launch names exactly
///   the manifest that was registered and the store cannot substitute
///   another (Requirement 8.4: Kythira S3 when built, or any S3 endpoint,
///   whichever the reader is over).
///
/// The image's data is its snapshots' or its manifest's: nothing is copied
/// at registration. A snapshot an image names cannot be deleted while the
/// image is registered (`in_use`, which the snapshot service asks).
///
/// ### Who sees an image
///
/// The owner, every account its launch permission lists, and everyone when
/// the permission's group is `all` (Requirement 8.3, within the cluster).
/// Only the owner deregisters an image, changes or reads its attributes.
/// A deregistered image is gone from every describe at once; its record is
/// dropped an hour later.
///
/// ### Left for later
///
/// `CreateImage` is `instance_image_service` (ec2_instance_images.hpp,
/// task 13), which registers through `register_created`: its snapshots
/// may still be pending, so an image's state follows them (`state_of`).
/// `CopyImage`, deprecation, the recycle bin, organizations in
/// launch permissions, product codes, kernels and ramdisks, paravirtual
/// images and `DeleteAssociatedSnapshots` are refused.

#include <kythira/ec2/ec2_catalog.hpp>
#include <kythira/ec2/ec2_codec.hpp>
#include <kythira/ec2/ec2_filters.hpp>
#include <kythira/ec2/ec2_front_end.hpp>
#include <kythira/ec2/ec2_ids.hpp>
#include <kythira/ec2/ec2_tags.hpp>
#include <kythira/ec2/ec2_volumes.hpp>

#include <raft/aws_ec2_protocol.hpp>
#include <raft/aws_query_protocol.hpp>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace kythira::ec2 {

/// One block-device mapping of an image.
struct image_mapping {
    std::string _device{};
    std::uint64_t _snapshot = 0;  ///< Ebs from this snapshot (0: empty, or not Ebs)
    std::uint32_t _size = 0;      ///< GiB (0: the snapshot's)
    std::string _volume_type{};   ///< empty: gp2
    std::uint32_t _iops = 0;
    std::uint32_t _throughput = 0;
    bool _delete_on_termination = true;
    bool _ebs = false;            ///< a network volume (else ephemeral or none)
    std::string _virtual_name{};  ///< ephemeralN
    bool _no_device = false;
    friend auto operator==(const image_mapping&, const image_mapping&) -> bool = default;
};

/// The manifest an `ImageLocation` image's root is restored from.
struct image_manifest_ref {
    std::string _location{};  ///< bucket/key, as registered
    std::uint32_t _store = 0;
    std::array<std::byte, 32> _name{};  ///< the manifest's SHA-256
    std::uint8_t _chunk_shift = 0;
    std::uint64_t _bytes = 0;  ///< the image's length
    friend auto operator==(const image_manifest_ref&, const image_manifest_ref&) -> bool = default;
};

struct image_record {
    std::uint64_t _id = 0;
    std::string _account{};
    std::string _name{};
    std::string _description{};
    std::string _architecture{"x86_64"};
    std::string _boot_mode{};  ///< empty: the instance type's default
    std::string _root_device{"/dev/xvda"};
    bool _ena = true;
    bool _sriov = false;
    std::string _tpm{};   ///< "v2.0" or empty
    std::string _imds{};  ///< "v2.0" or empty
    std::vector<image_mapping> _mappings{};
    std::optional<image_manifest_ref> _manifest{};
    std::int64_t _created_ms = 0;
    tag_map _tags{};
    bool _public = false;
    std::set<std::string> _launch_users{};  ///< accounts it is shared with
    std::int64_t _deregistered_ms = 0;      ///< 0: registered
    friend auto operator==(const image_record&, const image_record&) -> bool = default;

    [[nodiscard]] auto launchable_by(std::string_view account) const -> bool {
        return _deregistered_ms == 0 &&
               (_account == account || _public || _launch_users.contains(std::string(account)));
    }
};

inline constexpr std::int64_t k_deregistered_kept_ms = 60LL * 60 * 1000;
/// Accounts one image may be shared with, as EC2's quota.
inline constexpr std::size_t k_max_launch_users = 1000;

// ---- commands -----------------------------------------------------------------

struct put_image_command {
    image_record _record{};
};
struct deregister_image_command {
    std::string _account{};
    std::uint64_t _id = 0;
    std::int64_t _now_ms = 0;
};
/// Launch permission changes: `_reset` clears it first.
struct launch_permission_command {
    std::string _account{};
    std::uint64_t _id = 0;
    bool _reset = false;
    std::vector<std::string> _add{};
    std::vector<std::string> _remove{};
    std::optional<bool> _public{};  ///< group `all` added (true) or removed (false)
};
struct image_text_command {
    std::string _account{};
    std::uint64_t _id = 0;
    std::uint8_t _field = 0;  ///< 0 description, 1 IMDS support
    std::string _value{};
};
struct purge_images_command {
    std::int64_t _now_ms = 0;
};

using image_command =
    std::variant<put_image_command, deregister_image_command, launch_permission_command,
                 image_text_command, purge_images_command>;

enum class image_status : std::uint8_t {
    ok,
    unknown,
    duplicate,  ///< the ID is taken: a retried register
    invalid,
    name_taken,  ///< the account has a registered image of that name
    limit,
};

namespace image_codec {

inline auto put(codec::writer& w, const image_mapping& m) -> void {
    w.str(m._device).u64(m._snapshot).u32(m._size).str(m._volume_type).u32(m._iops);
    w.u32(m._throughput).boolean(m._delete_on_termination).boolean(m._ebs);
    w.str(m._virtual_name).boolean(m._no_device);
}

inline auto get_mapping(codec::reader& r) -> image_mapping {
    image_mapping m;
    m._device = r.str();
    m._snapshot = r.u64();
    m._size = r.u32();
    m._volume_type = r.str();
    m._iops = r.u32();
    m._throughput = r.u32();
    m._delete_on_termination = r.boolean();
    m._ebs = r.boolean();
    m._virtual_name = r.str();
    m._no_device = r.boolean();
    return m;
}

inline auto put_set(codec::writer& w, const std::set<std::string>& s) -> void {
    w.u32(static_cast<std::uint32_t>(s.size()));
    for (const auto& v : s) {
        w.str(v);
    }
}

inline auto get_set(codec::reader& r) -> std::set<std::string> {
    std::set<std::string> out;
    const auto n = r.count(4);
    for (std::uint32_t i = 0; i < n; ++i) {
        out.insert(r.str());
    }
    return out;
}

inline auto put_list(codec::writer& w, const std::vector<std::string>& v) -> void {
    w.u32(static_cast<std::uint32_t>(v.size()));
    for (const auto& s : v) {
        w.str(s);
    }
}

inline auto get_list(codec::reader& r) -> std::vector<std::string> {
    std::vector<std::string> out;
    const auto n = r.count(4);
    for (std::uint32_t i = 0; i < n; ++i) {
        out.push_back(r.str());
    }
    return out;
}

inline auto put(codec::writer& w, const image_record& v) -> void {
    w.u64(v._id).str(v._account).str(v._name).str(v._description).str(v._architecture);
    w.str(v._boot_mode).str(v._root_device).boolean(v._ena).boolean(v._sriov).str(v._tpm);
    w.str(v._imds).u32(static_cast<std::uint32_t>(v._mappings.size()));
    for (const auto& m : v._mappings) {
        put(w, m);
    }
    w.boolean(v._manifest.has_value());
    if (v._manifest) {
        const auto& m = *v._manifest;
        w.str(m._location).u32(m._store).raw(m._name).u8(m._chunk_shift).u64(m._bytes);
    }
    w.i64(v._created_ms).strings(v._tags).boolean(v._public);
    put_set(w, v._launch_users);
    w.i64(v._deregistered_ms);
}

inline auto get_record(codec::reader& r) -> image_record {
    image_record v;
    v._id = r.u64();
    v._account = r.str();
    v._name = r.str();
    v._description = r.str();
    v._architecture = r.str();
    v._boot_mode = r.str();
    v._root_device = r.str();
    v._ena = r.boolean();
    v._sriov = r.boolean();
    v._tpm = r.str();
    v._imds = r.str();
    const auto n = r.count(16);
    for (std::uint32_t i = 0; i < n; ++i) {
        v._mappings.push_back(get_mapping(r));
    }
    if (r.boolean()) {
        image_manifest_ref m;
        m._location = r.str();
        m._store = r.u32();
        const auto name = r.take(m._name.size());
        std::ranges::copy(name, m._name.begin());
        m._chunk_shift = r.u8();
        m._bytes = r.u64();
        v._manifest = std::move(m);
    }
    v._created_ms = r.i64();
    v._tags = r.strings();
    v._public = r.boolean();
    v._launch_users = get_set(r);
    v._deregistered_ms = r.i64();
    return v;
}

}  // namespace image_codec

inline constexpr std::uint8_t k_image_command_version = 1;

[[nodiscard]] inline auto encode_command(const image_command& c) -> std::vector<std::byte> {
    codec::writer w;
    w.u8(k_image_command_version).u8(static_cast<std::uint8_t>(c.index()));
    std::visit(
        [&w](const auto& v) {
            using T = std::decay_t<decltype(v)>;
            if constexpr (std::is_same_v<T, put_image_command>) {
                image_codec::put(w, v._record);
            } else if constexpr (std::is_same_v<T, deregister_image_command>) {
                w.str(v._account).u64(v._id).i64(v._now_ms);
            } else if constexpr (std::is_same_v<T, launch_permission_command>) {
                w.str(v._account).u64(v._id).boolean(v._reset);
                image_codec::put_list(w, v._add);
                image_codec::put_list(w, v._remove);
                w.u8(v._public ? (*v._public ? 1 : 2) : 0);
            } else if constexpr (std::is_same_v<T, image_text_command>) {
                w.str(v._account).u64(v._id).u8(v._field).str(v._value);
            } else {
                w.i64(v._now_ms);
            }
        },
        c);
    return w.take();
}

[[nodiscard]] inline auto decode_image_command(std::span<const std::byte> bytes) -> image_command {
    codec::reader r(bytes);
    if (r.u8() != k_image_command_version) {
        throw ec2_codec_error("ec2 codec: unknown image command version");
    }
    image_command out;
    switch (r.u8()) {
        case 0:
            out = put_image_command{image_codec::get_record(r)};
            break;
        case 1: {
            deregister_image_command c;
            c._account = r.str();
            c._id = r.u64();
            c._now_ms = r.i64();
            out = std::move(c);
            break;
        }
        case 2: {
            launch_permission_command c;
            c._account = r.str();
            c._id = r.u64();
            c._reset = r.boolean();
            c._add = image_codec::get_list(r);
            c._remove = image_codec::get_list(r);
            const auto pub = r.u8();
            if (pub > 2) {
                throw ec2_codec_error("ec2 codec: bad launch permission group");
            }
            if (pub != 0) {
                c._public = pub == 1;
            }
            out = std::move(c);
            break;
        }
        case 3: {
            image_text_command c;
            c._account = r.str();
            c._id = r.u64();
            c._field = r.u8();
            c._value = r.str();
            if (c._field > 1) {
                throw ec2_codec_error("ec2 codec: unknown image field");
            }
            out = std::move(c);
            break;
        }
        case 4:
            out = purge_images_command{r.i64()};
            break;
        default:
            throw ec2_codec_error("ec2 codec: unknown image command");
    }
    r.expect_end("image command");
    return out;
}

/// The image group's state machine.
class image_state_machine {
public:
    auto apply(const std::vector<std::byte>& command, std::uint64_t index)
        -> std::vector<std::byte> {
        _last_applied = index;
        auto st = image_status::invalid;
        try {
            const auto c = decode_image_command(command);
            st = std::visit([this](const auto& v) { return apply_one(v); }, c);
        } catch (const ec2_codec_error&) {
            st = image_status::invalid;
        }
        return {std::byte{static_cast<std::uint8_t>(st)}};
    }

    [[nodiscard]] auto get_state() const -> std::vector<std::byte> {
        codec::writer w;
        w.u8(k_snapshot_version).u32(static_cast<std::uint32_t>(_images.size()));
        for (const auto& [_, v] : _images) {
            image_codec::put(w, v);
        }
        return w.take();
    }

    auto restore_from_snapshot(const std::vector<std::byte>& data, std::uint64_t index) -> void {
        codec::reader r(data);
        if (r.u8() != k_snapshot_version) {
            throw ec2_codec_error("ec2 codec: unknown image snapshot version");
        }
        std::map<std::uint64_t, image_record> out;
        const auto n = r.count(16);
        for (std::uint32_t i = 0; i < n; ++i) {
            auto v = image_codec::get_record(r);
            if (v._id == 0 || !out.emplace(v._id, v).second) {
                throw ec2_codec_error("ec2 codec: bad image ID in snapshot");
            }
        }
        r.expect_end("image snapshot");
        _images = std::move(out);
        _last_applied = index;
    }

    [[nodiscard]] auto last_applied_index() const -> std::uint64_t { return _last_applied; }
    [[nodiscard]] auto images() const -> const std::map<std::uint64_t, image_record>& {
        return _images;
    }
    [[nodiscard]] auto find(std::uint64_t id) const -> const image_record* {
        const auto it = _images.find(id);
        return it == _images.end() ? nullptr : &it->second;
    }

private:
    static constexpr std::uint8_t k_snapshot_version = 1;

    auto owned(std::string_view account, std::uint64_t id) -> image_record* {
        const auto it = _images.find(id);
        return it == _images.end() || it->second._account != account ||
                       it->second._deregistered_ms != 0
                   ? nullptr
                   : &it->second;
    }

    auto apply_one(const put_image_command& c) -> image_status {
        const auto& v = c._record;
        if (v._id == 0 || v._account.empty() || v._name.empty()) {
            return image_status::invalid;
        }
        if (_images.contains(v._id)) {
            return image_status::duplicate;
        }
        if (std::ranges::any_of(_images, [&](const auto& kv) {
                return kv.second._account == v._account && kv.second._name == v._name &&
                       kv.second._deregistered_ms == 0;
            })) {
            return image_status::name_taken;
        }
        _images.emplace(v._id, v);
        return image_status::ok;
    }
    auto apply_one(const deregister_image_command& c) -> image_status {
        auto* v = owned(c._account, c._id);
        if (v == nullptr) {
            return image_status::unknown;
        }
        v->_deregistered_ms = c._now_ms;
        return image_status::ok;
    }
    auto apply_one(const launch_permission_command& c) -> image_status {
        auto* v = owned(c._account, c._id);
        if (v == nullptr) {
            return image_status::unknown;
        }
        auto users = c._reset ? std::set<std::string>{} : v->_launch_users;
        for (const auto& u : c._remove) {
            users.erase(u);
        }
        for (const auto& u : c._add) {
            if (u != v->_account) {
                users.insert(u);
            }
        }
        if (users.size() > k_max_launch_users) {
            return image_status::limit;
        }
        v->_launch_users = std::move(users);
        if (c._reset) {
            v->_public = false;
        }
        if (c._public) {
            v->_public = *c._public;
        }
        return image_status::ok;
    }
    auto apply_one(const image_text_command& c) -> image_status {
        auto* v = owned(c._account, c._id);
        if (v == nullptr) {
            return image_status::unknown;
        }
        (c._field == 0 ? v->_description : v->_imds) = c._value;
        return image_status::ok;
    }
    auto apply_one(const purge_images_command& c) -> image_status {
        std::erase_if(_images, [&](const auto& kv) {
            return kv.second._deregistered_ms != 0 &&
                   c._now_ms - kv.second._deregistered_ms > k_deregistered_kept_ms;
        });
        return image_status::ok;
    }

    std::map<std::uint64_t, image_record> _images;
    std::uint64_t _last_applied = 0;
};

/// The image group, as the service reaches it.
class image_store {
public:
    image_store() = default;
    image_store(const image_store&) = delete;
    image_store(image_store&&) = delete;
    auto operator=(const image_store&) -> image_store& = delete;
    auto operator=(image_store&&) -> image_store& = delete;
    virtual ~image_store() = default;

    virtual auto submit(const image_command& c) -> std::optional<image_status> = 0;
    virtual auto read(const std::function<void(const image_state_machine&)>& f) const -> void = 0;
};

class local_image_store final : public image_store {
public:
    auto submit(const image_command& c) -> std::optional<image_status> override {
        const std::scoped_lock lock(_mutex);
        return static_cast<image_status>(
            std::to_integer<std::uint8_t>(_sm.apply(encode_command(c), ++_index).front()));
    }
    auto read(const std::function<void(const image_state_machine&)>& f) const -> void override {
        const std::scoped_lock lock(_mutex);
        f(_sm);
    }

private:
    mutable std::mutex _mutex;
    image_state_machine _sm;
    std::uint64_t _index = 0;
};

/// Reads an `ImageLocation` manifest from the operator's object store:
/// its store, name (SHA-256 of its bytes), chunk size and length, or an
/// error message when it is missing or is not a manifest. The daemon's
/// reader decodes antikythera's format (`objstore/image_manifest.hpp`)
/// over the S3 endpoint it is configured with.
class image_manifests {
public:
    image_manifests() = default;
    image_manifests(const image_manifests&) = delete;
    image_manifests(image_manifests&&) = delete;
    auto operator=(const image_manifests&) -> image_manifests& = delete;
    auto operator=(image_manifests&&) -> image_manifests& = delete;
    virtual ~image_manifests() = default;

    struct found {
        std::optional<image_manifest_ref> _manifest{};
        std::string _error{};  ///< why not, when not
    };
    virtual auto read(std::string_view bucket, std::string_view key) -> found = 0;
};

class image_service {
public:
    /// `manifests` may be null: `ImageLocation` is then refused.
    image_service(catalog_store& catalog, image_store& images, volume_record_store& volumes,
                  volume_backend& backend, image_manifests* manifests,
                  std::shared_ptr<const aws_query::marker_sealer> sealer)
        : _catalog(catalog),
          _images(images),
          _volumes(volumes),
          _backend(backend),
          _manifests(manifests),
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
        fe.on("RegisterImage", bind(&image_service::prepare_register, &image_service::register_));
        fe.on("DeregisterImage", bind(&image_service::prepare_image, &image_service::deregister));
        fe.on("ModifyImageAttribute",
              bind(&image_service::prepare_image, &image_service::modify_attribute));
        fe.on("ResetImageAttribute",
              bind(&image_service::prepare_image, &image_service::reset_attribute));
        fe.on("DescribeImageAttribute",
              bind(&image_service::prepare_image, &image_service::describe_attribute));
        fe.on("DescribeImages",
              operation_handler{
                  [](call_context&, const aws_ec2::params&) -> aws_ec2::result<authz_plan> {
                      return authz_plan{};
                  },
                  [this](call_context& c, const aws_ec2::params& p) { return describe(c, p); }});
    }

    /// The registered image of `account` that names `snapshot`, rendered,
    /// or empty: the snapshot service's in-use check.
    [[nodiscard]] auto in_use(std::string_view account, std::uint64_t snapshot) const
        -> std::string {
        std::string out;
        _images.read([&](const image_state_machine& sm) {
            for (const auto& [id, v] : sm.images()) {
                if (v._account == account && v._deregistered_ms == 0 &&
                    std::ranges::any_of(v._mappings,
                                        [&](const auto& m) { return m._snapshot == snapshot; })) {
                    out = render_id(id_kind::image, id);
                    return;
                }
            }
        });
        return out;
    }

    /// Registers an image CreateImage made from an instance's snapshots
    /// (task 13). Unlike RegisterImage its snapshots may still be
    /// pending: the image is `pending` until they complete (`state_of`).
    /// Answers the image's ID; a name the account already uses is
    /// InvalidAMIName.Duplicate.
    auto register_created(const call_context& ctx, image_record v)
        -> aws_ec2::result<std::uint64_t> {
        if (auto e = name_error(ctx._principal.account, v._name)) {
            return *e;
        }
        v._account = ctx._principal.account;
        return put_new(std::move(v));
    }

    /// CreateImage's name checks before it snapshots anything: malformed,
    /// or already one of the account's registered images.
    [[nodiscard]] auto name_error(std::string_view account, std::string_view name) const
        -> std::optional<aws_ec2::error> {
        if (name.empty()) {
            return missing("Name");
        }
        if (!valid_name(name)) {
            return aws_ec2::make_error("InvalidAMIName.Malformed",
                                       "AMI names must be between 3 and 128 characters long, and "
                                       "may contain letters, numbers, '(', ')', '.', '-', '/' "
                                       "and '_'");
        }
        bool taken = false;
        _images.read([&](const image_state_machine& sm) {
            taken = std::ranges::any_of(sm.images(), [&](const auto& kv) {
                return kv.second._account == account && kv.second._name == name &&
                       kv.second._deregistered_ms == 0;
            });
        });
        if (taken) {
            return aws_ec2::make_error(
                "InvalidAMIName.Duplicate",
                "AMI name " + std::string(name) + " is already in use by an AMI.");
        }
        return std::nullopt;
    }

    /// EC2's image state: `pending` while a snapshot it names is still
    /// being taken, `failed` if one failed or is gone, else `available`
    /// (manifest images always are).
    [[nodiscard]] auto state_of(const image_record& v) const -> std::string_view {
        bool pending = false;
        for (const auto& m : v._mappings) {
            if (m._snapshot == 0) {
                continue;
            }
            bool failed = false;
            bool known = false;
            _volumes.read([&](const volume_record_state_machine& sm) {
                if (const auto* r = sm.find_snapshot(v._account, m._snapshot)) {
                    known = true;
                    failed = r->_failed || r->_deleted_ms != 0;
                }
            });
            // A backend that cannot answer now (no leader) changes nothing:
            // the records alone decide.
            const auto c = _backend.snapshot_condition(m._snapshot);
            if (!known || failed ||
                (c &&
                 (c->_state == snapshot_state::failed || c->_state == snapshot_state::deleting))) {
                return "failed";
            }
            pending = pending || (c && c->_state == snapshot_state::pending);
        }
        return pending ? "pending" : "available";
    }

    /// The leader's sweep: drops images deregistered an hour ago.
    auto purge(std::int64_t now_ms) -> void { (void)_images.submit(purge_images_command{now_ms}); }

private:
    catalog_store& _catalog;
    image_store& _images;
    volume_record_store& _volumes;
    volume_backend& _backend;
    image_manifests* _manifests;
    std::shared_ptr<const aws_query::marker_sealer> _sealer;

    using result_xml = aws_ec2::result<std::string>;
    using plan_result = aws_ec2::result<authz_plan>;

    [[nodiscard]] static auto now_ms() -> std::int64_t {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
                   std::chrono::system_clock::now().time_since_epoch())
            .count();
    }
    [[nodiscard]] static auto invalid(std::string m) -> aws_ec2::error {
        return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_value, std::move(m));
    }
    [[nodiscard]] static auto unsupported(std::string m) -> aws_ec2::error {
        return aws_ec2::make_error(aws_ec2::codes::unsupported_operation, std::move(m));
    }
    [[nodiscard]] static auto unavailable() -> aws_ec2::error {
        return aws_ec2::make_error(aws_ec2::codes::internal_error,
                                   "The request could not be committed in time; retry it.");
    }
    [[nodiscard]] static auto not_found(std::string_view id) -> aws_ec2::error {
        return aws_ec2::make_error("InvalidAMIID.NotFound",
                                   "The image id '[" + std::string(id) + "]' does not exist");
    }
    [[nodiscard]] static auto missing(std::string_view name) -> aws_ec2::error {
        return aws_ec2::make_error(aws_ec2::codes::missing_parameter,
                                   "The request must contain the parameter " + std::string(name));
    }

    template<class F> auto read_images(F&& f) const {
        using R = decltype(f(std::declval<const image_state_machine&>()));
        std::optional<R> out;
        _images.read([&](const image_state_machine& sm) { out = f(sm); });
        return std::move(*out);
    }

    [[nodiscard]] auto image(std::uint64_t id) const -> std::optional<image_record> {
        return read_images([&](const image_state_machine& sm) {
            const auto* v = sm.find(id);
            return v == nullptr ? std::nullopt : std::optional{*v};
        });
    }

    static auto image_id(const aws_ec2::params& p) -> aws_ec2::result<std::uint64_t> {
        const auto text = p.get("ImageId");
        if (!text || text->empty()) {
            return missing("ImageId");
        }
        const auto id = parse_id(id_kind::image, *text);
        if (!id) {
            return aws_ec2::make_error(malformed_id_code(id_kind::image),
                                       "Invalid id: \"" + std::string(*text) + "\"");
        }
        return *id;
    }

    /// The caller's image, or NotFound when it cannot see it and AuthFailure
    /// when it can but does not own it.
    [[nodiscard]] auto owned(const call_context& ctx, std::uint64_t id) const
        -> aws_ec2::result<image_record> {
        const auto v = image(id);
        const auto rendered = render_id(id_kind::image, id);
        if (!v || !v->launchable_by(ctx._principal.account)) {
            return not_found(rendered);
        }
        if (v->_account != ctx._principal.account) {
            return aws_ec2::make_error("AuthFailure", "Not authorized for image:" + rendered);
        }
        return *v;
    }

    // ---- RegisterImage --------------------------------------------------------------

    [[nodiscard]] static auto valid_name(std::string_view n) -> bool {
        if (n.size() < 3 || n.size() > 128) {
            return false;
        }
        return std::ranges::all_of(n, [](char c) {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                   std::string_view("()[] ./-'@_").find(c) != std::string_view::npos;
        });
    }

    [[nodiscard]] auto snapshot_of(const call_context& ctx, std::string_view text) const
        -> aws_ec2::result<snapshot_record> {
        const auto id = parse_id(id_kind::snapshot, text);
        if (!id) {
            return aws_ec2::make_error(malformed_id_code(id_kind::snapshot),
                                       "Invalid id: \"" + std::string(text) + "\"");
        }
        std::optional<snapshot_record> s;
        _volumes.read([&](const volume_record_state_machine& sm) {
            if (const auto* r = sm.find_snapshot(ctx._principal.account, *id);
                r != nullptr && r->_deleted_ms == 0) {
                s = *r;
            }
        });
        if (!s) {
            return aws_ec2::make_error("InvalidSnapshot.NotFound",
                                       "The snapshot '" + std::string(text) + "' does not exist.");
        }
        const auto c = _backend.snapshot_condition(*id);
        if (s->_failed || !c || c->_state != snapshot_state::completed) {
            return aws_ec2::make_error("IncorrectState",
                                       "Snapshot " + std::string(text) + " is not completed.");
        }
        return *s;
    }

    [[nodiscard]] auto mapping_of(const call_context& ctx, const aws_ec2::params& e) const
        -> aws_ec2::result<image_mapping> {
        image_mapping m;
        const auto device = e.get("DeviceName");
        if (!device || device->empty()) {
            return missing("BlockDeviceMapping.N.DeviceName");
        }
        m._device = std::string(*device);
        const auto ebs = e.sub("Ebs");
        const bool has_ebs = !ebs.empty();
        const auto virtual_name = e.get("VirtualName");
        const bool no_device = e.has("NoDevice");
        if (static_cast<int>(has_ebs) + static_cast<int>(virtual_name.has_value()) +
                static_cast<int>(no_device) !=
            1) {
            return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_combination,
                                       "Each block device mapping needs exactly one of Ebs, "
                                       "VirtualName or NoDevice.");
        }
        if (no_device) {
            m._no_device = true;
            return m;
        }
        if (virtual_name) {
            if (!virtual_name->starts_with("ephemeral")) {
                return invalid("Value (" + std::string(*virtual_name) +
                               ") for parameter virtualName is invalid.");
            }
            m._virtual_name = std::string(*virtual_name);
            return m;
        }
        m._ebs = true;
        for (const auto* name : {"OutpostArn", "KmsKeyId", "AvailabilityZone", "AvailabilityZoneId",
                                 "EbsCardIndex", "VolumeInitializationRate"}) {
            if (ebs.has(name)) {
                return unsupported("Ebs." + std::string(name) +
                                   " is not supported in an image's mappings.");
            }
        }
        auto encrypted = ebs.boolean("Encrypted");
        if (!encrypted) {
            return encrypted.err();
        }
        if (*encrypted && !**encrypted) {
            return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_combination,
                                       "Every volume is encrypted; Encrypted cannot be false.");
        }
        auto size = ebs.integer("VolumeSize", 1, 16384);
        auto iops = ebs.integer("Iops", 100, 256000);
        auto tput = ebs.integer("Throughput", 125, 4000);
        for (const auto* r : {&size, &iops, &tput}) {
            if (!*r) {
                return r->err();
            }
        }
        auto del = ebs.boolean("DeleteOnTermination");
        if (!del) {
            return del.err();
        }
        m._size = static_cast<std::uint32_t>(size->value_or(0));
        m._iops = static_cast<std::uint32_t>(iops->value_or(0));
        m._throughput = static_cast<std::uint32_t>(tput->value_or(0));
        m._delete_on_termination = del->value_or(true);
        if (const auto t = ebs.get("VolumeType")) {
            if (!parse_volume_type(*t)) {
                return (*t == "st1" || *t == "sc1" || *t == "standard")
                           ? unsupported("Volume type " + std::string(*t) + " is not supported.")
                           : invalid("Value (" + std::string(*t) +
                                     ") for parameter volumeType is invalid.");
            }
            m._volume_type = std::string(*t);
        }
        if (const auto snap = ebs.get("SnapshotId"); snap && !snap->empty()) {
            auto s = snapshot_of(ctx, *snap);
            if (!s) {
                return s.err();
            }
            if (m._size != 0 && m._size < s->_volume_size) {
                return invalid("Volume of size " + std::to_string(m._size) +
                               "GiB is smaller than snapshot '" + std::string(*snap) +
                               "', expect size >= " + std::to_string(s->_volume_size) + "GiB");
            }
            m._snapshot = s->_id;
        } else if (m._size == 0) {
            return missing("BlockDeviceMapping.N.Ebs.VolumeSize");
        }
        return m;
    }

    struct register_input {
        image_record _record{};
        std::optional<std::pair<std::string, std::string>> _location{};  ///< bucket, key
    };

    [[nodiscard]] auto register_inputs(const call_context& ctx, const aws_ec2::params& p) const
        -> aws_ec2::result<register_input> {
        register_input in;
        auto& v = in._record;
        const auto name = p.get("Name");
        if (!name || name->empty()) {
            return missing("Name");
        }
        if (!valid_name(*name)) {
            return aws_ec2::make_error("InvalidAMIName.Malformed",
                                       "AMI names must be between 3 and 128 characters long, and "
                                       "may contain letters, numbers, '(', ')', '.', '-', '/' "
                                       "and '_'");
        }
        v._name = std::string(*name);
        if (const auto d = p.get("Description")) {
            if (d->size() > 255) {
                return invalid("Description must be at most 255 characters.");
            }
            v._description = std::string(*d);
        }
        for (const auto* n : {"KernelId", "RamdiskId", "UefiData"}) {
            if (p.has(n)) {
                return unsupported(std::string(n) + " is not supported.");
            }
        }
        if (p.has("BillingProduct")) {
            return unsupported("BillingProduct is not supported.");
        }
        if (const auto a = p.get("Architecture")) {
            if (*a != "x86_64" && *a != "arm64") {
                return (*a == "i386" || *a == "x86_64_mac" || *a == "arm64_mac")
                           ? unsupported("Architecture " + std::string(*a) +
                                         " is not supported; use x86_64 or arm64.")
                           : invalid("Value (" + std::string(*a) +
                                     ") for parameter architecture is invalid.");
            }
            v._architecture = std::string(*a);
        }
        if (const auto t = p.get("VirtualizationType"); t && *t != "hvm") {
            return *t == "paravirtual" ? unsupported("Only hvm images are supported.")
                                       : invalid("Value (" + std::string(*t) +
                                                 ") for parameter virtualizationType is invalid.");
        }
        if (const auto b = p.get("BootMode")) {
            if (*b != "legacy-bios" && *b != "uefi" && *b != "uefi-preferred") {
                return invalid("Value (" + std::string(*b) +
                               ") for parameter bootMode is invalid.");
            }
            v._boot_mode = std::string(*b);
        }
        for (const auto& [param, field] : {std::pair{"TpmSupport", &image_record::_tpm},
                                           std::pair{"ImdsSupport", &image_record::_imds}}) {
            if (const auto t = p.get(param)) {
                if (*t != "v2.0") {
                    return invalid("Value (" + std::string(*t) + ") for parameter " +
                                   std::string(param) + " is invalid.");
                }
                v.*field = "v2.0";
            }
        }
        if (v._tpm == "v2.0" && v._boot_mode != "uefi") {
            return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_combination,
                                       "TpmSupport requires BootMode uefi.");
        }
        auto ena = p.boolean("EnaSupport");
        if (!ena) {
            return ena.err();
        }
        v._ena = ena->value_or(true);
        if (const auto s = p.get("SriovNetSupport")) {
            if (*s != "simple") {
                return invalid("Value (" + std::string(*s) +
                               ") for parameter sriovNetSupport is invalid.");
            }
            v._sriov = true;
        }
        if (const auto r = p.get("RootDeviceName")) {
            if (!r->starts_with("/dev/")) {
                return invalid("Value (" + std::string(*r) +
                               ") for parameter rootDeviceName is invalid.");
            }
            v._root_device = std::string(*r);
        }
        auto mappings = p.structs("BlockDeviceMapping");
        if (!mappings) {
            return mappings.err();
        }
        for (const auto& e : *mappings) {
            auto m = mapping_of(ctx, e);
            if (!m) {
                return m.err();
            }
            if (std::ranges::any_of(v._mappings,
                                    [&](const auto& x) { return x._device == m->_device; })) {
                return invalid("Device " + m->_device + " is mapped twice.");
            }
            v._mappings.push_back(*m);
        }
        const auto root = std::ranges::find_if(
            v._mappings, [&](const auto& m) { return m._device == v._root_device; });
        const bool snapshot_root = root != v._mappings.end() && root->_snapshot != 0;
        if (const auto loc = p.get("ImageLocation"); loc && !loc->empty()) {
            if (snapshot_root) {
                return aws_ec2::make_error(aws_ec2::codes::invalid_parameter_combination,
                                           "Give the root either a snapshot or an "
                                           "ImageLocation, not both.");
            }
            const auto slash = loc->find('/');
            if (slash == std::string_view::npos || slash == 0 || slash + 1 == loc->size()) {
                return invalid("ImageLocation must be bucket/key.");
            }
            in._location =
                std::pair{std::string(loc->substr(0, slash)), std::string(loc->substr(slash + 1))};
        } else if (!snapshot_root) {
            return aws_ec2::make_error(aws_ec2::codes::missing_parameter,
                                       "The root device " + v._root_device +
                                           " needs a block device mapping with a snapshot, or "
                                           "the request an ImageLocation.");
        }
        auto all = tags_on_create(p, {"image"});
        if (!all) {
            return all.err();
        }
        if (const auto it = all->find("image"); it != all->end()) {
            v._tags = it->second;
        }
        return in;
    }

    auto prepare_register(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        auto in = register_inputs(ctx, p);
        if (!in) {
            return in.err();
        }
        authz_plan plan;
        plan.on("image", "*");
        for (const auto& m : in->_record._mappings) {
            if (m._snapshot != 0) {
                plan.on("snapshot", render_id(id_kind::snapshot, m._snapshot));
            }
        }
        if (!in->_record._tags.empty()) {
            plan.tag_on_create(ctx._operation, "image", "*", to_pairs(in->_record._tags));
        }
        return plan;
    }

    auto register_(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        auto in = register_inputs(ctx, p);
        if (!in) {
            return in.err();
        }
        auto v = in->_record;
        if (in->_location) {
            if (_manifests == nullptr) {
                return unsupported(
                    "ImageLocation needs an image store (EC2_IMAGE_STORE); none is "
                    "configured.");
            }
            auto found = _manifests->read(in->_location->first, in->_location->second);
            if (!found._manifest) {
                return invalid("ImageLocation " + in->_location->first + "/" +
                               in->_location->second +
                               " is not an image manifest: " + found._error);
            }
            found._manifest->_location = in->_location->first + "/" + in->_location->second;
            v._manifest = *found._manifest;
        }
        v._account = ctx._principal.account;
        const auto id = put_new(std::move(v));
        if (!id) {
            return id.err();
        }
        aws_query::xml_writer w;
        w.element("imageId", render_id(id_kind::image, *id));
        return w.str();
    }

    /// A new image's ID, creation time and record.
    auto put_new(image_record v) -> aws_ec2::result<std::uint64_t> {
        const auto ids = _catalog.catalog(allocate_ids_command{id_kind::image, 1});
        if (!ids) {
            return unavailable();
        }
        if (ids->_status != catalog_status::ok) {
            return aws_ec2::make_error(aws_ec2::codes::internal_error,
                                       "The region has run out of image identifiers.");
        }
        v._id = ids->_first;
        v._created_ms = now_ms();
        const auto r = _images.submit(put_image_command{v});
        if (!r || (*r != image_status::ok && *r != image_status::duplicate)) {
            if (r && *r == image_status::name_taken) {
                return aws_ec2::make_error("InvalidAMIName.Duplicate",
                                           "AMI name " + v._name + " is already in use by an AMI.");
            }
            return unavailable();
        }
        return v._id;
    }

    // ---- the rest ----------------------------------------------------------------------

    auto prepare_image(call_context& ctx, const aws_ec2::params& p) -> plan_result {
        (void)ctx;
        auto id = image_id(p);
        if (!id) {
            return id.err();
        }
        authz_plan plan;
        auto& c = plan.on("image", render_id(id_kind::image, *id));
        if (const auto v = image(*id)) {
            c._resource_tags = to_pairs(v->_tags);
        }
        return plan;
    }

    auto deregister(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        const auto id = *image_id(p);
        auto del = p.boolean("DeleteAssociatedSnapshots");
        if (!del) {
            return del.err();
        }
        if (del->value_or(false)) {
            return unsupported(
                "DeleteAssociatedSnapshots is not supported; delete the "
                "snapshots after deregistering.");
        }
        auto v = owned(ctx, id);
        if (!v) {
            return v.err();
        }
        const auto r = _images.submit(deregister_image_command{v->_account, id, now_ms()});
        if (!r) {
            return unavailable();
        }
        if (*r == image_status::unknown) {
            return not_found(render_id(id_kind::image, id));
        }
        return std::string(aws_ec2::return_true);
    }

    [[nodiscard]] static auto valid_account(std::string_view a) -> bool {
        return a.size() == 12 &&
               std::ranges::all_of(a, [](char c) { return c >= '0' && c <= '9'; });
    }

    /// The launch permission change a ModifyImageAttribute asks for, in
    /// either of EC2's two forms.
    [[nodiscard]] static auto launch_change(const aws_ec2::params& p, launch_permission_command& c)
        -> std::optional<aws_ec2::error> {
        const auto bad_user = [](const std::string& u) {
            return aws_ec2::make_error(
                "InvalidAMIAttributeItemValue",
                "Invalid attribute item value \"" + u + "\" for userId item type.");
        };
        const auto bad_group = [](const std::string& g) {
            return aws_ec2::make_error(
                "InvalidAMIAttributeItemValue",
                "Invalid attribute item value \"" + g + "\" for group item type.");
        };
        for (const auto& [part, add] : {std::pair{"Add", true}, std::pair{"Remove", false}}) {
            auto items = p.structs(std::string("LaunchPermission.") + part);
            if (!items) {
                return items.err();
            }
            for (const auto& e : *items) {
                if (e.has("OrganizationArn") || e.has("OrganizationalUnitArn")) {
                    return unsupported("Organizations in launch permissions are not supported.");
                }
                if (const auto u = e.get("UserId")) {
                    if (!valid_account(*u)) {
                        return bad_user(std::string(*u));
                    }
                    (add ? c._add : c._remove).emplace_back(*u);
                }
                if (const auto g = e.get("Group")) {
                    if (*g != "all") {
                        return bad_group(std::string(*g));
                    }
                    c._public = add;
                }
            }
        }
        if (const auto op = p.get("OperationType")) {
            if (*op != "add" && *op != "remove") {
                return aws_ec2::make_error(
                    aws_ec2::codes::invalid_parameter_value,
                    "Value (" + std::string(*op) + ") for parameter operationType is invalid.");
            }
            const bool add = *op == "add";
            auto users = p.list("UserId");
            auto groups = p.list("UserGroup");
            if (!users) {
                return users.err();
            }
            if (!groups) {
                return groups.err();
            }
            for (const auto& u : *users) {
                if (!valid_account(u)) {
                    return bad_user(u);
                }
                (add ? c._add : c._remove).push_back(u);
            }
            for (const auto& g : *groups) {
                if (g != "all") {
                    return bad_group(g);
                }
                c._public = add;
            }
        }
        if (p.has("OrganizationArn") || p.has("OrganizationalUnitArn")) {
            return unsupported("Organizations in launch permissions are not supported.");
        }
        return std::nullopt;
    }

    auto modify_attribute(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        const auto id = *image_id(p);
        auto v = owned(ctx, id);
        if (!v) {
            return v.err();
        }
        if (p.has("ProductCode")) {
            return unsupported("Product codes are not supported.");
        }
        const auto attribute = p.get("Attribute");
        std::optional<image_command> change;
        const auto description = p.get("Description.Value");
        if (description || (attribute && *attribute == "description")) {
            const auto text = description ? description : p.get("Value");
            if (!text || text->size() > 255) {
                return invalid("Description must be given, at most 255 characters.");
            }
            change = image_text_command{v->_account, id, 0, std::string(*text)};
        } else if (const auto imds = p.get("ImdsSupport.Value");
                   imds || (attribute && *attribute == "imdsSupport")) {
            const auto text = imds ? imds : p.get("Value");
            if (!text || *text != "v2.0") {
                return invalid("ImdsSupport can only be set to v2.0.");
            }
            change = image_text_command{v->_account, id, 1, "v2.0"};
        } else if (p.has("LaunchPermission") || (attribute && *attribute == "launchPermission") ||
                   p.has("OperationType")) {
            launch_permission_command c;
            c._account = v->_account;
            c._id = id;
            if (auto e = launch_change(p, c)) {
                return *e;
            }
            if (c._add.empty() && c._remove.empty() && !c._public) {
                return missing("LaunchPermission");
            }
            change = std::move(c);
        } else if (attribute) {
            return unsupported("Attribute " + std::string(*attribute) + " cannot be modified.");
        } else {
            return missing("Attribute");
        }
        const auto r = _images.submit(*change);
        if (!r) {
            return unavailable();
        }
        if (*r == image_status::limit) {
            return aws_ec2::make_error("ResourceLimitExceeded",
                                       "An image can be shared with at most 1000 accounts.");
        }
        if (*r != image_status::ok) {
            return not_found(render_id(id_kind::image, id));
        }
        return std::string(aws_ec2::return_true);
    }

    auto reset_attribute(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        const auto id = *image_id(p);
        const auto attribute = p.get("Attribute");
        if (!attribute) {
            return missing("Attribute");
        }
        if (*attribute != "launchPermission") {
            return invalid("Value (" + std::string(*attribute) +
                           ") for parameter attribute is invalid; only launchPermission resets.");
        }
        auto v = owned(ctx, id);
        if (!v) {
            return v.err();
        }
        launch_permission_command c;
        c._account = v->_account;
        c._id = id;
        c._reset = true;
        if (!_images.submit(c)) {
            return unavailable();
        }
        return std::string(aws_ec2::return_true);
    }

    auto write_mappings(aws_query::xml_writer& w, const image_record& v) const -> void {
        w.open("blockDeviceMapping");
        for (const auto& m : v._mappings) {
            w.open("item").element("deviceName", m._device);
            if (m._ebs) {
                std::uint32_t size = m._size;
                if (size == 0 && m._snapshot != 0) {
                    _volumes.read([&](const volume_record_state_machine& sm) {
                        if (const auto* s = sm.find_snapshot(v._account, m._snapshot)) {
                            size = s->_volume_size;
                        }
                    });
                }
                w.open("ebs");
                if (m._snapshot != 0) {
                    w.element("snapshotId", render_id(id_kind::snapshot, m._snapshot));
                }
                w.element("volumeSize", std::to_string(size))
                    .boolean("deleteOnTermination", m._delete_on_termination)
                    .element("volumeType", m._volume_type.empty() ? "gp2" : m._volume_type)
                    .boolean("encrypted", true);
                if (m._iops != 0) {
                    w.element("iops", std::to_string(m._iops));
                }
                if (m._throughput != 0) {
                    w.element("throughput", std::to_string(m._throughput));
                }
                w.close();
            } else if (!m._virtual_name.empty()) {
                w.element("virtualName", m._virtual_name);
            } else {
                w.element("noDevice", "");
            }
            w.close();
        }
        w.close();
    }

    auto describe_attribute(call_context& ctx, const aws_ec2::params& p) -> result_xml {
        const auto id = *image_id(p);
        const auto attribute = p.get("Attribute");
        if (!attribute) {
            return missing("Attribute");
        }
        auto v = owned(ctx, id);
        if (!v) {
            return v.err();
        }
        aws_query::xml_writer w;
        w.element("imageId", render_id(id_kind::image, id));
        const auto value = [&](std::string_view name, std::string_view text) {
            if (text.empty()) {
                w.raw("<" + std::string(name) + "/>");
            } else {
                w.open(name).element("value", text).close();
            }
        };
        if (*attribute == "launchPermission") {
            w.open("launchPermission");
            for (const auto& u : v->_launch_users) {
                w.open("item").element("userId", u).close();
            }
            if (v->_public) {
                w.open("item").element("group", "all").close();
            }
            w.close();
        } else if (*attribute == "description") {
            value("description", v->_description);
        } else if (*attribute == "bootMode") {
            value("bootMode", v->_boot_mode);
        } else if (*attribute == "tpmSupport") {
            value("tpmSupport", v->_tpm);
        } else if (*attribute == "imdsSupport") {
            value("imdsSupport", v->_imds);
        } else if (*attribute == "sriovNetSupport") {
            value("sriovNetSupport", v->_sriov ? "simple" : "");
        } else if (*attribute == "blockDeviceMapping") {
            write_mappings(w, *v);
        } else if (*attribute == "kernel" || *attribute == "ramdisk" ||
                   *attribute == "productCodes" || *attribute == "uefiData" ||
                   *attribute == "lastLaunchedTime") {
            w.raw("<" + std::string(*attribute) + "/>");
        } else if (*attribute == "deregistrationProtection") {
            value("deregistrationProtection", "disabled");
        } else {
            return invalid("Value (" + std::string(*attribute) +
                           ") for parameter attribute is invalid.");
        }
        return w.str();
    }

    auto render(aws_query::xml_writer& w, const image_record& v) const -> void {
        w.element("imageId", render_id(id_kind::image, v._id))
            .element("imageLocation",
                     v._manifest ? v._manifest->_location : v._account + "/" + v._name)
            .element("imageState", state_of(v))
            .element("imageOwnerId", v._account)
            .element("creationDate", aws_ec2::timestamp(std::chrono::system_clock::time_point(
                                         std::chrono::milliseconds(v._created_ms))))
            .boolean("isPublic", v._public)
            .element("architecture", v._architecture)
            .element("imageType", "machine")
            .element("platformDetails", "Linux/UNIX")
            .element("usageOperation", "RunInstances")
            .element("name", v._name);
        if (!v._description.empty()) {
            w.element("description", v._description);
        }
        w.element("rootDeviceType", "ebs").element("rootDeviceName", v._root_device);
        write_mappings(w, v);
        w.element("virtualizationType", "hvm").element("hypervisor", "xen");
        aws_ec2::tag_set(w, v._tags);
        w.boolean("enaSupport", v._ena);
        if (v._sriov) {
            w.element("sriovNetSupport", "simple");
        }
        if (!v._boot_mode.empty()) {
            w.element("bootMode", v._boot_mode);
        }
        if (!v._tpm.empty()) {
            w.element("tpmSupport", v._tpm);
        }
        if (!v._imds.empty()) {
            w.element("imdsSupport", v._imds);
        }
    }

    [[nodiscard]] static auto accounts(const call_context& ctx, const aws_ec2::params& p,
                                       std::string_view name)
        -> aws_ec2::result<std::optional<std::vector<std::string>>> {
        auto texts = p.list(name);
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
        const auto fs = filter_set::read(p, {"architecture",
                                             "block-device-mapping.delete-on-termination",
                                             "block-device-mapping.device-name",
                                             "block-device-mapping.snapshot-id",
                                             "block-device-mapping.volume-size",
                                             "block-device-mapping.volume-type",
                                             "block-device-mapping.encrypted",
                                             "boot-mode",
                                             "description",
                                             "ena-support",
                                             "hypervisor",
                                             "image-id",
                                             "image-type",
                                             "is-public",
                                             "name",
                                             "owner-alias",
                                             "owner-id",
                                             "platform-details",
                                             "root-device-name",
                                             "root-device-type",
                                             "state",
                                             "sriov-net-support",
                                             "tag:",
                                             "tag-key",
                                             "tag-value",
                                             "tpm-support",
                                             "usage-operation",
                                             "virtualization-type",
                                             "imds-support"});
        if (!fs) {
            return fs.err();
        }
        auto texts = p.list("ImageId");
        if (!texts) {
            return texts.err();
        }
        std::vector<std::uint64_t> wanted;
        for (const auto& t : *texts) {
            const auto id = parse_id(id_kind::image, t);
            if (!id) {
                return aws_ec2::make_error(malformed_id_code(id_kind::image),
                                           "Invalid id: \"" + t + "\"");
            }
            wanted.push_back(*id);
        }
        const auto owners = accounts(ctx, p, "Owner");
        if (!owners) {
            return owners.err();
        }
        const auto executable = accounts(ctx, p, "ExecutableBy");
        if (!executable) {
            return executable.err();
        }
        const auto context = page_context(ctx._operation, ctx._principal.account);
        const auto req = read_page(p, *_sealer, context, 5, 1000);
        if (!req) {
            return req.err();
        }
        const auto& me = ctx._principal.account;
        const auto visible = read_images([&](const image_state_machine& sm) {
            std::vector<image_record> out;
            for (const auto& [id, v] : sm.images()) {
                if (v.launchable_by(me) &&
                    (wanted.empty() || std::ranges::find(wanted, id) != wanted.end())) {
                    out.push_back(v);
                }
            }
            return out;
        });
        for (const auto id : wanted) {
            if (std::ranges::none_of(visible, [&](const auto& v) { return v._id == id; })) {
                return not_found(render_id(id_kind::image, id));
            }
        }
        std::vector<std::pair<std::string, std::string>> items;
        for (const auto& v : visible) {
            if (*owners && std::ranges::find(**owners, v._account) == (*owners)->end()) {
                continue;
            }
            // ExecutableBy: `all` names public images; an account, those
            // it may launch by an explicit permission (its own included).
            if (*executable && std::ranges::none_of(**executable, [&](const std::string& e) {
                    return e == "all" ? v._public : v._account == e || v._launch_users.contains(e);
                })) {
                continue;
            }
            const auto fields = [&](std::string_view n) -> std::vector<std::string> {
                if (n.starts_with("block-device-mapping.")) {
                    const auto f = n.substr(21);
                    std::vector<std::string> out;
                    for (const auto& m : v._mappings) {
                        if (f == "device-name") {
                            out.push_back(m._device);
                        } else if (!m._ebs) {
                            continue;
                        } else if (f == "snapshot-id" && m._snapshot != 0) {
                            out.push_back(render_id(id_kind::snapshot, m._snapshot));
                        } else if (f == "volume-size" && m._size != 0) {
                            out.push_back(std::to_string(m._size));
                        } else if (f == "volume-type") {
                            out.push_back(m._volume_type.empty() ? "gp2" : m._volume_type);
                        } else if (f == "delete-on-termination") {
                            out.emplace_back(m._delete_on_termination ? "true" : "false");
                        } else if (f == "encrypted") {
                            out.emplace_back("true");
                        }
                    }
                    return out;
                }
                if (n == "architecture") {
                    return {v._architecture};
                }
                if (n == "boot-mode") {
                    return {v._boot_mode};
                }
                if (n == "description") {
                    return {v._description};
                }
                if (n == "ena-support") {
                    return {v._ena ? "true" : "false"};
                }
                if (n == "hypervisor") {
                    return {"xen"};
                }
                if (n == "image-id") {
                    return {render_id(id_kind::image, v._id)};
                }
                if (n == "image-type") {
                    return {"machine"};
                }
                if (n == "is-public") {
                    return {v._public ? "true" : "false"};
                }
                if (n == "name") {
                    return {v._name};
                }
                if (n == "owner-id") {
                    return {v._account};
                }
                if (n == "platform-details") {
                    return {"Linux/UNIX"};
                }
                if (n == "root-device-name") {
                    return {v._root_device};
                }
                if (n == "root-device-type") {
                    return {"ebs"};
                }
                if (n == "state") {
                    return {std::string(state_of(v))};
                }
                if (n == "sriov-net-support") {
                    return v._sriov ? std::vector<std::string>{"simple"}
                                    : std::vector<std::string>{};
                }
                if (n == "tpm-support") {
                    return {v._tpm};
                }
                if (n == "imds-support") {
                    return {v._imds};
                }
                if (n == "usage-operation") {
                    return {"RunInstances"};
                }
                if (n == "virtualization-type") {
                    return {"hvm"};
                }
                return {};  // owner-alias: none
            };
            if (!fs->matches(fields, v._tags)) {
                continue;
            }
            aws_query::xml_writer w;
            w.open("item");
            render(w, v);
            w.close();
            items.emplace_back(render_id(id_kind::image, v._id), w.str());
        }
        const auto pg = paginate(items, *req, *_sealer, context);
        std::string out = "<imagesSet>";
        for (const auto& x : pg._items) {
            out += x;
        }
        return out + "</imagesSet>" + next_token_xml(pg._next_token);
    }
};

}  // namespace kythira::ec2
