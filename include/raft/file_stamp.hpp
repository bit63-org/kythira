// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

// What a poll compares to tell that a watched file changed: its mtime,
// device, inode and size. The mtime alone is not enough on filesystems whose
// timestamps only advance once per kernel tick (tmpfs among them): two atomic
// replacements in the same tick leave it unchanged, but each rename brings a
// new inode, and usually a new size. Every TLS auto-reload poll (the file
// material source, gRPC, beast, HTTP, proxygen, CoAP) compares these.

#include <sys/stat.h>

#include <cstdint>
#include <optional>
#include <string>

namespace kythira {

struct file_stamp {
    std::int64_t mtime_ns = 0;
    std::uint64_t device = 0;
    std::uint64_t inode = 0;
    std::int64_t size = 0;
    auto operator==(const file_stamp&) const -> bool = default;
};

/// The stamp of @p path, or nullopt when it is empty or cannot be stat()ed.
inline auto file_stamp_of(const std::string& path) -> std::optional<file_stamp> {
    if (path.empty()) {
        return std::nullopt;
    }
    struct ::stat st = {};
    if (::stat(path.c_str(), &st) != 0) {
        return std::nullopt;
    }
    return file_stamp{.mtime_ns = (static_cast<std::int64_t>(st.st_mtim.tv_sec) * 1'000'000'000) +
                                  st.st_mtim.tv_nsec,
                      .device = static_cast<std::uint64_t>(st.st_dev),
                      .inode = static_cast<std::uint64_t>(st.st_ino),
                      .size = static_cast<std::int64_t>(st.st_size)};
}

}  // namespace kythira
