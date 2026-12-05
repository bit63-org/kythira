// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file registry_codec.hpp
/// @brief The byte codec of the host registry's Raft commands, results and
///        snapshots (.kiro/specs/metal-host-lifecycle/ task 2).
///
/// Big-endian fixed-width integers and `u32 length + bytes` strings, as the
/// other modules' codecs. A decoder throws `registry_codec_error` on
/// truncation, a length past its bound, an out-of-range enumeration or a
/// malformed boolean, and the caller checks `expect_end` where trailing bytes
/// would be an error. Nothing depends on the host byte order, so every
/// replica encodes the same bytes.

#include <cstddef>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace kythira::metal {

/// A command, result or snapshot that cannot be decoded.
class registry_codec_error : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

namespace registry_codec {

class writer {
public:
    auto u8(std::uint8_t v) -> writer& {
        _out.push_back(static_cast<std::byte>(v));
        return *this;
    }
    auto u32(std::uint32_t v) -> writer& { return be(v, 4); }
    auto u64(std::uint64_t v) -> writer& { return be(v, 8); }
    auto i64(std::int64_t v) -> writer& { return be(static_cast<std::uint64_t>(v), 8); }
    auto boolean(bool v) -> writer& { return u8(v ? 1 : 0); }
    auto str(std::string_view s) -> writer& {
        u32(static_cast<std::uint32_t>(s.size()));
        for (const char c : s) {
            _out.push_back(static_cast<std::byte>(c));
        }
        return *this;
    }
    auto octets(std::span<const std::uint8_t> b) -> writer& {
        u32(static_cast<std::uint32_t>(b.size()));
        for (const auto c : b) {
            _out.push_back(static_cast<std::byte>(c));
        }
        return *this;
    }
    auto raw(std::span<const std::byte> b) -> writer& {
        _out.insert(_out.end(), b.begin(), b.end());
        return *this;
    }

    [[nodiscard]] auto view() const -> std::span<const std::byte> { return _out; }
    [[nodiscard]] auto take() -> std::vector<std::byte> { return std::move(_out); }

private:
    auto be(std::uint64_t v, int n) -> writer& {
        for (int i = n - 1; i >= 0; --i) {
            _out.push_back(static_cast<std::byte>((v >> (static_cast<unsigned>(i) * 8U)) & 0xFFU));
        }
        return *this;
    }
    std::vector<std::byte> _out;
};

class reader {
public:
    explicit reader(std::span<const std::byte> in) : _in(in) {}

    auto u8() -> std::uint8_t { return static_cast<std::uint8_t>(be(1)); }
    auto u32() -> std::uint32_t { return static_cast<std::uint32_t>(be(4)); }
    auto u64() -> std::uint64_t { return be(8); }
    auto i64() -> std::int64_t { return static_cast<std::int64_t>(be(8)); }
    auto boolean() -> bool {
        const auto v = u8();
        if (v > 1) {
            throw registry_codec_error("metal registry codec: bad boolean");
        }
        return v == 1;
    }
    /// A string of at most `max` bytes.
    auto str(std::size_t max) -> std::string {
        auto b = take(length(max));
        return {reinterpret_cast<const char*>(b.data()), b.size()};
    }
    /// An octet string of at most `max` bytes.
    auto octets(std::size_t max) -> std::vector<std::uint8_t> {
        auto b = take(length(max));
        std::vector<std::uint8_t> out(b.size());
        for (std::size_t i = 0; i < b.size(); ++i) {
            out[i] = static_cast<std::uint8_t>(b[i]);
        }
        return out;
    }
    /// An enumeration whose values are `min..max`.
    template<typename E> auto enumeration(std::uint8_t min, std::uint8_t max) -> E {
        const auto v = u8();
        if (v < min || v > max) {
            throw registry_codec_error("metal registry codec: enum value out of range");
        }
        return static_cast<E>(v);
    }
    /// A count of items each at least `min_item_bytes` long, refused when the
    /// input cannot hold that many or it exceeds `max`, so a corrupt count
    /// cannot make a decoder loop or reserve for billions of items.
    auto count(std::size_t min_item_bytes, std::size_t max) -> std::uint32_t {
        const auto n = u32();
        if (n > max || (min_item_bytes > 0 && n > _in.size() / min_item_bytes)) {
            throw registry_codec_error("metal registry codec: count out of range");
        }
        return n;
    }
    auto take(std::size_t n) -> std::span<const std::byte> {
        if (_in.size() < n) {
            throw registry_codec_error("metal registry codec: truncated");
        }
        auto b = _in.subspan(0, n);
        _in = _in.subspan(n);
        return b;
    }
    [[nodiscard]] auto rest() const -> std::span<const std::byte> { return _in; }
    auto expect_end(std::string_view what) const -> void {
        if (!_in.empty()) {
            throw registry_codec_error("metal registry codec: trailing bytes after " +
                                       std::string(what));
        }
    }

private:
    auto length(std::size_t max) -> std::size_t {
        const auto n = u32();
        if (n > max) {
            throw registry_codec_error("metal registry codec: field too long");
        }
        return n;
    }
    auto be(int n) -> std::uint64_t {
        auto b = take(static_cast<std::size_t>(n));
        std::uint64_t v = 0;
        for (const auto c : b) {
            v = (v << 8U) | static_cast<std::uint8_t>(c);
        }
        return v;
    }
    std::span<const std::byte> _in;
};

}  // namespace registry_codec
}  // namespace kythira::metal
