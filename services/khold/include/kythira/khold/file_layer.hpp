// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// The files under a khold block store (.kiro/specs/khold-block-service/
// task 6, design "Thin provisioning and reservations" and "The log carries
// descriptors"): the few operations the store needs, behind an interface,
// so the same store runs on a real file system (PosixFileLayer) and on an
// in-memory layer with a crash model, injected errors and a space limit
// (MemFileLayer). The crash-consistency tests reach every step of a store
// operation through the latter.
//
// Semantics every layer keeps:
//
//   - files are sparse: a read past the end, or of a range never written,
//     returns zeros;
//   - sync() is fdatasync: everything written to the file before it is
//     durable when it returns;
//   - punch() makes a byte range read as zeros and frees every whole
//     file-system block inside it (fallocate PUNCH_HOLE | KEEP_SIZE); the
//     parts of blocks at either end are zeroed in place;
//   - next_data() finds the first allocated byte at or after an offset
//     (lseek SEEK_DATA), so a scan of a sparse file skips its holes;
//   - errors are errno values. EIO, ENOSPC and the rest reach the store,
//     which decides what each means.

#include <algorithm>
#include <array>
#include <cerrno>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <filesystem>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <set>
#include <span>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

namespace kythira::khold {

using FileResult = std::expected<void, int>;  // errno on failure
template<typename T> using FileValue = std::expected<T, int>;

class File {
public:
    File() = default;
    File(const File&) = delete;
    auto operator=(const File&) -> File& = delete;
    File(File&&) = delete;
    auto operator=(File&&) -> File& = delete;
    virtual ~File() = default;

    [[nodiscard]] virtual auto pread(std::uint64_t offset, std::span<std::byte> out)
        -> FileResult = 0;
    [[nodiscard]] virtual auto pwrite(std::uint64_t offset, std::span<const std::byte> in)
        -> FileResult = 0;
    [[nodiscard]] virtual auto sync() -> FileResult = 0;
    [[nodiscard]] virtual auto punch(std::uint64_t offset, std::uint64_t length) -> FileResult = 0;
    [[nodiscard]] virtual auto truncate(std::uint64_t size) -> FileResult = 0;
    [[nodiscard]] virtual auto size() const -> FileValue<std::uint64_t> = 0;
    // Bytes the file occupies on its device (st_blocks * 512).
    [[nodiscard]] virtual auto allocated_bytes() const -> FileValue<std::uint64_t> = 0;
    // The first allocated offset at or after `offset`; nullopt past the
    // last one.
    [[nodiscard]] virtual auto next_data(std::uint64_t offset) const
        -> FileValue<std::optional<std::uint64_t>> = 0;
};

class FileLayer {
public:
    FileLayer() = default;
    FileLayer(const FileLayer&) = delete;
    auto operator=(const FileLayer&) -> FileLayer& = delete;
    FileLayer(FileLayer&&) = delete;
    auto operator=(FileLayer&&) -> FileLayer& = delete;
    virtual ~FileLayer() = default;

    // Fails with EEXIST if it is there already.
    [[nodiscard]] virtual auto make_dir(const std::filesystem::path& dir) -> FileResult = 0;
    [[nodiscard]] virtual auto exists(const std::filesystem::path& p) const -> bool = 0;
    [[nodiscard]] virtual auto open(const std::filesystem::path& p, bool create)
        -> FileValue<std::unique_ptr<File>> = 0;
    [[nodiscard]] virtual auto remove_all(const std::filesystem::path& p) -> FileResult = 0;
    // Makes a directory's entries (new files, removals) durable.
    [[nodiscard]] virtual auto sync_dir(const std::filesystem::path& dir) -> FileResult = 0;
    // Bytes an unprivileged writer may still allocate on the file system
    // holding `p` (statvfs f_bavail * f_frsize).
    [[nodiscard]] virtual auto free_bytes(const std::filesystem::path& p) const
        -> FileValue<std::uint64_t> = 0;
    // The allocation unit of the file system holding `p` (f_bsize).
    [[nodiscard]] virtual auto block_size(const std::filesystem::path& p) const
        -> FileValue<std::uint64_t> = 0;
};

// ---------------------------------------------------------------------------
// PosixFileLayer: the real file system.

namespace detail {

[[nodiscard]] inline auto errno_or(int fallback) noexcept -> int {
    return errno != 0 ? errno : fallback;
}

class PosixFile final : public File {
public:
    explicit PosixFile(int fd) noexcept : _fd{fd} {}
    PosixFile(const PosixFile&) = delete;
    auto operator=(const PosixFile&) -> PosixFile& = delete;
    PosixFile(PosixFile&&) = delete;
    auto operator=(PosixFile&&) -> PosixFile& = delete;
    ~PosixFile() override {
        if (_fd >= 0) {
            ::close(_fd);
        }
    }

    auto pread(std::uint64_t offset, std::span<std::byte> out) -> FileResult override {
        std::size_t done = 0;
        while (done < out.size()) {
            const auto n = ::pread(_fd, out.data() + done, out.size() - done,
                                   static_cast<off_t>(offset + done));
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return std::unexpected(errno_or(EIO));
            }
            if (n == 0) {  // past the end: sparse zeros
                std::memset(out.data() + done, 0, out.size() - done);
                break;
            }
            done += static_cast<std::size_t>(n);
        }
        return {};
    }

    auto pwrite(std::uint64_t offset, std::span<const std::byte> in) -> FileResult override {
        std::size_t done = 0;
        while (done < in.size()) {
            const auto n = ::pwrite(_fd, in.data() + done, in.size() - done,
                                    static_cast<off_t>(offset + done));
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return std::unexpected(errno_or(EIO));
            }
            done += static_cast<std::size_t>(n);
        }
        return {};
    }

    auto sync() -> FileResult override {
        if (::fdatasync(_fd) != 0) {
            return std::unexpected(errno_or(EIO));
        }
        return {};
    }

    auto punch(std::uint64_t offset, std::uint64_t length) -> FileResult override {
        if (length == 0) {
            return {};
        }
#if defined(FALLOC_FL_PUNCH_HOLE) && defined(FALLOC_FL_KEEP_SIZE)
        if (::fallocate(_fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE, static_cast<off_t>(offset),
                        static_cast<off_t>(length)) == 0) {
            return {};
        }
        if (errno != EOPNOTSUPP && errno != ENOSYS) {
            return std::unexpected(errno_or(EIO));
        }
#endif
        // No hole punching here: write zeros, which reads the same and
        // frees nothing.
        static constexpr std::size_t zero_chunk = std::size_t{1} << 16U;
        static const std::array<std::byte, zero_chunk> zeros{};
        std::uint64_t done = 0;
        while (done < length) {
            const auto n =
                static_cast<std::size_t>(std::min<std::uint64_t>(length - done, zero_chunk));
            if (auto r = pwrite(offset + done, std::span{zeros}.first(n)); !r) {
                return r;
            }
            done += n;
        }
        return {};
    }

    auto truncate(std::uint64_t size) -> FileResult override {
        if (::ftruncate(_fd, static_cast<off_t>(size)) != 0) {
            return std::unexpected(errno_or(EIO));
        }
        return {};
    }

    [[nodiscard]] auto size() const -> FileValue<std::uint64_t> override {
        struct stat st{};
        if (::fstat(_fd, &st) != 0) {
            return std::unexpected(errno_or(EIO));
        }
        return static_cast<std::uint64_t>(st.st_size);
    }

    [[nodiscard]] auto allocated_bytes() const -> FileValue<std::uint64_t> override {
        static constexpr std::uint64_t st_block_unit = 512;
        struct stat st{};
        if (::fstat(_fd, &st) != 0) {
            return std::unexpected(errno_or(EIO));
        }
        return static_cast<std::uint64_t>(st.st_blocks) * st_block_unit;
    }

    [[nodiscard]] auto next_data(std::uint64_t offset) const
        -> FileValue<std::optional<std::uint64_t>> override {
#if defined(SEEK_DATA)
        const auto at = ::lseek(_fd, static_cast<off_t>(offset), SEEK_DATA);
        if (at >= 0) {
            return std::optional<std::uint64_t>{static_cast<std::uint64_t>(at)};
        }
        if (errno == ENXIO) {
            return std::optional<std::uint64_t>{};
        }
        if (errno != EINVAL && errno != EOPNOTSUPP) {
            return std::unexpected(errno_or(EIO));
        }
#endif
        // No SEEK_DATA: every byte below the size may hold data.
        auto sz = size();
        if (!sz) {
            return std::unexpected(sz.error());
        }
        if (offset >= *sz) {
            return std::optional<std::uint64_t>{};
        }
        return std::optional<std::uint64_t>{offset};
    }

private:
    int _fd{-1};
};

}  // namespace detail

class PosixFileLayer final : public FileLayer {
public:
    auto make_dir(const std::filesystem::path& dir) -> FileResult override {
        if (::mkdir(dir.c_str(), S_IRWXU) != 0) {
            return std::unexpected(detail::errno_or(EIO));
        }
        return {};
    }

    [[nodiscard]] auto exists(const std::filesystem::path& p) const -> bool override {
        std::error_code ec;
        return std::filesystem::exists(p, ec);
    }

    auto open(const std::filesystem::path& p, bool create)
        -> FileValue<std::unique_ptr<File>> override {
        static constexpr mode_t file_mode = S_IRUSR | S_IWUSR;
        const int flags = O_RDWR | O_CLOEXEC | (create ? O_CREAT : 0);
        const int fd = ::open(p.c_str(), flags, file_mode);
        if (fd < 0) {
            return std::unexpected(detail::errno_or(EIO));
        }
        return std::make_unique<detail::PosixFile>(fd);
    }

    auto remove_all(const std::filesystem::path& p) -> FileResult override {
        std::error_code ec;
        std::filesystem::remove_all(p, ec);
        if (ec) {
            return std::unexpected(ec.value());
        }
        return {};
    }

    auto sync_dir(const std::filesystem::path& dir) -> FileResult override {
        const int fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (fd < 0) {
            return std::unexpected(detail::errno_or(EIO));
        }
        const int rc = ::fsync(fd);
        const int err = detail::errno_or(EIO);
        ::close(fd);
        if (rc != 0) {
            return std::unexpected(err);
        }
        return {};
    }

    [[nodiscard]] auto free_bytes(const std::filesystem::path& p) const
        -> FileValue<std::uint64_t> override {
        struct statvfs vfs{};
        if (::statvfs(p.c_str(), &vfs) != 0) {
            return std::unexpected(detail::errno_or(EIO));
        }
        return static_cast<std::uint64_t>(vfs.f_bavail) * static_cast<std::uint64_t>(vfs.f_frsize);
    }

    [[nodiscard]] auto block_size(const std::filesystem::path& p) const
        -> FileValue<std::uint64_t> override {
        struct statvfs vfs{};
        if (::statvfs(p.c_str(), &vfs) != 0) {
            return std::unexpected(detail::errno_or(EIO));
        }
        return static_cast<std::uint64_t>(vfs.f_bsize);
    }
};

// ---------------------------------------------------------------------------
// MemFileLayer: files in memory, with a crash model, injected errors and a
// space limit.
//
// Each file keeps what is durable and the operations since its last sync.
// crash(seed) keeps a random subset of those unsynced operations, in order,
// each write or punch possibly torn at 512-byte sectors, drops the rest and
// makes the result the new durable state, as power loss can. With
// fail_after(n), the n-th mutating operation from now and every later one
// fail with EIO without taking effect: the moment of the crash.
//
// Faults (add_fault) make chosen operations on chosen byte ranges of
// chosen files fail with a chosen errno, without taking effect: a bad
// sector (EIO on read), a failing write path, an fsync error, a full
// device (ENOSPC). A fault with a `delay` first stalls the operation for
// that long, and with `error` 0 then lets it go through: a slow disk.
// Faults may be changed from another thread while operations run.
// set_capacity() bounds the pages all files may occupy;
// a write that would allocate past it fails with ENOSPC.
//
// Storage is in 4 KiB pages, so allocated_bytes(), punch() and
// free_bytes() behave as on a file system with 4 KiB blocks. Directory
// entries are not modelled: a created or removed name is durable at once.

enum class MemOp : std::uint8_t {
    read,
    write,
    sync,
    punch,
};

struct MemFault {
    std::string path_suffix;  // matches a file whose path ends with this
    MemOp op{MemOp::read};
    std::uint64_t offset{0};  // the byte range it applies to (read, write, punch)
    std::uint64_t length{std::numeric_limits<std::uint64_t>::max()};
    int error{EIO};                      // 0: only the delay
    std::chrono::microseconds delay{0};  // stall before failing or going through
};

class MemFileLayer final : public FileLayer {
public:
    static constexpr std::uint64_t page_size = 4096;
    static constexpr std::uint64_t sector_size = 512;
    using Page = std::array<std::byte, page_size>;
    using Pages = std::map<std::uint64_t, Page>;

    struct Pending {
        enum class Kind : std::uint8_t {
            write,
            punch,
            truncate
        };
        Kind kind{Kind::write};
        std::uint64_t offset{0};
        std::uint64_t length{0};  // punch length, or the new size
        std::vector<std::byte> bytes;
    };

    struct FileState {
        Pages durable;
        std::uint64_t durable_size{0};
        Pages current;
        std::uint64_t current_size{0};
        std::vector<Pending> pending;
    };

    auto make_dir(const std::filesystem::path& dir) -> FileResult override {
        if (!step()) {
            return std::unexpected(EIO);
        }
        if (!_dirs.insert(dir.lexically_normal().string()).second) {
            return std::unexpected(EEXIST);
        }
        return {};
    }

    [[nodiscard]] auto exists(const std::filesystem::path& p) const -> bool override {
        const auto key = p.lexically_normal().string();
        return _dirs.contains(key) || _files.contains(key);
    }

    auto open(const std::filesystem::path& p, bool create)
        -> FileValue<std::unique_ptr<File>> override;

    auto remove_all(const std::filesystem::path& p) -> FileResult override {
        if (!step()) {
            return std::unexpected(EIO);
        }
        const auto key = p.lexically_normal().string();
        const auto prefix = key + "/";
        std::erase_if(_files, [&](const auto& kv) {
            return kv.first == key || kv.first.starts_with(prefix);
        });
        std::erase_if(_dirs, [&](const auto& d) { return d == key || d.starts_with(prefix); });
        return {};
    }

    auto sync_dir(const std::filesystem::path& /*dir*/) -> FileResult override {
        if (!step()) {
            return std::unexpected(EIO);
        }
        return {};
    }

    [[nodiscard]] auto free_bytes(const std::filesystem::path& /*p*/) const
        -> FileValue<std::uint64_t> override {
        const auto used = used_pages();
        return used >= _capacity_pages ? 0 : (_capacity_pages - used) * page_size;
    }

    [[nodiscard]] auto block_size(const std::filesystem::path& /*p*/) const
        -> FileValue<std::uint64_t> override {
        return page_size;
    }

    auto fail_after(std::uint64_t ops) -> void { _fail_in = ops; }
    auto add_fault(MemFault fault) -> void {
        const std::lock_guard lock{_faults_mu};
        _faults.push_back(std::move(fault));
    }
    auto clear_faults() -> void {
        const std::lock_guard lock{_faults_mu};
        _faults.clear();
    }
    auto set_capacity(std::uint64_t bytes) -> void { _capacity_pages = bytes / page_size; }
    // Mutating operations so far (to enumerate crash points).
    [[nodiscard]] auto ops() const noexcept -> std::uint64_t { return _ops; }
    [[nodiscard]] auto used_pages() const noexcept -> std::uint64_t {
        std::uint64_t n = 0;
        for (const auto& [_, f] : _files) {
            n += f->current.size();
        }
        return n;
    }

    // Power loss: see above. Clears fail_after (faults stay). Open File
    // handles keep working on the new state, but a store should be
    // reopened.
    auto crash(std::uint64_t seed) -> void {
        std::mt19937_64 rng{seed};
        for (auto& [_, f] : _files) {
            Pages pages = f->durable;
            std::uint64_t size = f->durable_size;
            for (const auto& op : f->pending) {
                if ((rng() & 1U) == 0) {
                    continue;  // never reached the media
                }
                const bool torn = (rng() % 4) == 0;
                switch (op.kind) {
                    case Pending::Kind::write:
                        for (std::uint64_t s = 0; s < op.bytes.size(); s += sector_size) {
                            if (torn && (rng() & 1U) == 0) {
                                continue;
                            }
                            const auto n =
                                std::min<std::uint64_t>(sector_size, op.bytes.size() - s);
                            apply_write(pages, op.offset + s, std::span{op.bytes}.subspan(s, n));
                        }
                        size = std::max(size, op.offset + op.bytes.size());
                        break;
                    case Pending::Kind::punch:
                        for (std::uint64_t s = 0; s < op.length; s += sector_size) {
                            if (torn && (rng() & 1U) == 0) {
                                continue;
                            }
                            apply_punch(pages, op.offset + s,
                                        std::min<std::uint64_t>(sector_size, op.length - s));
                        }
                        break;
                    case Pending::Kind::truncate:
                        apply_truncate(pages, op.length);
                        size = op.length;
                        break;
                }
            }
            f->durable = pages;
            f->durable_size = size;
            f->current = std::move(pages);
            f->current_size = size;
            f->pending.clear();
        }
        _fail_in = 0;
        _failed = false;
    }

    // The fault matching an operation on `path` over [offset, offset+len).
    [[nodiscard]] auto fault(const std::string& path, MemOp op, std::uint64_t offset,
                             std::uint64_t length) const -> std::optional<int> {
        std::chrono::microseconds delay{0};
        std::optional<int> error;
        {
            const std::lock_guard lock{_faults_mu};
            for (const auto& f : _faults) {
                if (f.op != op || !path.ends_with(f.path_suffix)) {
                    continue;
                }
                const auto f_end = f.length > std::numeric_limits<std::uint64_t>::max() - f.offset
                                       ? std::numeric_limits<std::uint64_t>::max()
                                       : f.offset + f.length;
                const auto end = offset + std::max<std::uint64_t>(length, 1);
                if (offset < f_end && f.offset < end) {
                    delay = std::max(delay, f.delay);
                    if (f.error != 0 && !error) {
                        error = f.error;
                    }
                }
            }
        }
        if (delay.count() > 0) {
            std::this_thread::sleep_for(delay);
        }
        return error;
    }

    // Counts a mutating operation; false once the crash point is hit.
    [[nodiscard]] auto step() -> bool {
        if (_failed) {
            return false;
        }
        ++_ops;
        if (_fail_in != 0 && --_fail_in == 0) {
            _failed = true;
            return false;
        }
        return true;
    }

    [[nodiscard]] auto capacity_pages() const noexcept -> std::uint64_t { return _capacity_pages; }

    static auto apply_write(Pages& pages, std::uint64_t offset, std::span<const std::byte> in)
        -> void {
        std::uint64_t done = 0;
        while (done < in.size()) {
            const auto at = offset + done;
            const auto page = at / page_size;
            const auto in_page = at % page_size;
            const auto n = std::min<std::uint64_t>(page_size - in_page, in.size() - done);
            auto [it, _] = pages.try_emplace(page, Page{});
            std::memcpy(it->second.data() + in_page, in.data() + done, n);
            done += n;
        }
    }

    static auto apply_punch(Pages& pages, std::uint64_t offset, std::uint64_t length) -> void {
        std::uint64_t done = 0;
        while (done < length) {
            const auto at = offset + done;
            const auto page = at / page_size;
            const auto in_page = at % page_size;
            const auto n = std::min<std::uint64_t>(page_size - in_page, length - done);
            if (auto it = pages.find(page); it != pages.end()) {
                if (n == page_size) {
                    pages.erase(it);
                } else {
                    std::memset(it->second.data() + in_page, 0, n);
                }
            }
            done += n;
        }
    }

    static auto apply_truncate(Pages& pages, std::uint64_t size) -> void {
        const auto first_gone = (size + page_size - 1) / page_size;
        pages.erase(pages.lower_bound(first_gone), pages.end());
        if (size % page_size != 0) {
            if (auto it = pages.find(size / page_size); it != pages.end()) {
                std::memset(it->second.data() + (size % page_size), 0,
                            page_size - (size % page_size));
            }
        }
    }

    // Pages a write of [offset, offset + length) would add.
    [[nodiscard]] static auto new_pages(const Pages& pages, std::uint64_t offset,
                                        std::uint64_t length) -> std::uint64_t {
        if (length == 0) {
            return 0;
        }
        std::uint64_t n = 0;
        for (auto p = offset / page_size; p <= (offset + length - 1) / page_size; ++p) {
            n += pages.contains(p) ? 0 : 1;
        }
        return n;
    }

private:
    std::map<std::string, std::shared_ptr<FileState>> _files;
    std::set<std::string> _dirs;
    mutable std::mutex _faults_mu;
    std::vector<MemFault> _faults;
    std::uint64_t _ops{0};
    std::uint64_t _fail_in{0};  // 0: never
    bool _failed{false};
    std::uint64_t _capacity_pages{std::numeric_limits<std::uint64_t>::max() / page_size};
};

namespace detail {

class MemFile final : public File {
public:
    MemFile(MemFileLayer& layer, std::string path, std::shared_ptr<MemFileLayer::FileState> state)
        : _layer{&layer}, _path{std::move(path)}, _state{std::move(state)} {}

    auto pread(std::uint64_t offset, std::span<std::byte> out) -> FileResult override {
        if (auto e = _layer->fault(_path, MemOp::read, offset, out.size())) {
            return std::unexpected(*e);
        }
        std::uint64_t done = 0;
        while (done < out.size()) {
            const auto at = offset + done;
            const auto page = at / MemFileLayer::page_size;
            const auto in_page = at % MemFileLayer::page_size;
            const auto n =
                std::min<std::uint64_t>(MemFileLayer::page_size - in_page, out.size() - done);
            if (auto it = _state->current.find(page); it != _state->current.end()) {
                std::memcpy(out.data() + done, it->second.data() + in_page, n);
            } else {
                std::memset(out.data() + done, 0, n);
            }
            done += n;
        }
        return {};
    }

    auto pwrite(std::uint64_t offset, std::span<const std::byte> in) -> FileResult override {
        if (!_layer->step()) {
            return std::unexpected(EIO);
        }
        if (auto e = _layer->fault(_path, MemOp::write, offset, in.size())) {
            return std::unexpected(*e);
        }
        const auto added = MemFileLayer::new_pages(_state->current, offset, in.size());
        if (added > 0 && _layer->used_pages() + added > _layer->capacity_pages()) {
            return std::unexpected(ENOSPC);
        }
        MemFileLayer::apply_write(_state->current, offset, in);
        _state->current_size = std::max<std::uint64_t>(_state->current_size, offset + in.size());
        _state->pending.push_back({MemFileLayer::Pending::Kind::write, offset, 0,
                                   std::vector<std::byte>(in.begin(), in.end())});
        return {};
    }

    auto sync() -> FileResult override {
        if (!_layer->step()) {
            return std::unexpected(EIO);
        }
        if (auto e = _layer->fault(_path, MemOp::sync, 0, 0)) {
            return std::unexpected(*e);
        }
        _state->durable = _state->current;
        _state->durable_size = _state->current_size;
        _state->pending.clear();
        return {};
    }

    auto punch(std::uint64_t offset, std::uint64_t length) -> FileResult override {
        if (!_layer->step()) {
            return std::unexpected(EIO);
        }
        if (auto e = _layer->fault(_path, MemOp::punch, offset, length)) {
            return std::unexpected(*e);
        }
        MemFileLayer::apply_punch(_state->current, offset, length);
        _state->pending.push_back({MemFileLayer::Pending::Kind::punch, offset, length, {}});
        return {};
    }

    auto truncate(std::uint64_t size) -> FileResult override {
        if (!_layer->step()) {
            return std::unexpected(EIO);
        }
        MemFileLayer::apply_truncate(_state->current, size);
        _state->current_size = size;
        _state->pending.push_back({MemFileLayer::Pending::Kind::truncate, 0, size, {}});
        return {};
    }

    [[nodiscard]] auto size() const -> FileValue<std::uint64_t> override {
        return _state->current_size;
    }

    [[nodiscard]] auto allocated_bytes() const -> FileValue<std::uint64_t> override {
        return _state->current.size() * MemFileLayer::page_size;
    }

    [[nodiscard]] auto next_data(std::uint64_t offset) const
        -> FileValue<std::optional<std::uint64_t>> override {
        auto it = _state->current.lower_bound(offset / MemFileLayer::page_size);
        if (it == _state->current.end() ||
            it->first * MemFileLayer::page_size >= _state->current_size) {
            return std::optional<std::uint64_t>{};
        }
        return std::optional<std::uint64_t>{std::max(offset, it->first * MemFileLayer::page_size)};
    }

private:
    MemFileLayer* _layer;
    std::string _path;
    std::shared_ptr<MemFileLayer::FileState> _state;
};

}  // namespace detail

inline auto MemFileLayer::open(const std::filesystem::path& p, bool create)
    -> FileValue<std::unique_ptr<File>> {
    const auto key = p.lexically_normal().string();
    auto it = _files.find(key);
    if (it == _files.end()) {
        if (!create) {
            return std::unexpected(ENOENT);
        }
        if (!step()) {
            return std::unexpected(EIO);
        }
        if (!_dirs.contains(p.lexically_normal().parent_path().string())) {
            return std::unexpected(ENOENT);
        }
        it = _files.emplace(key, std::make_shared<FileState>()).first;
    }
    return std::make_unique<detail::MemFile>(*this, key, it->second);
}

}  // namespace kythira::khold
