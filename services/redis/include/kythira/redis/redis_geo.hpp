// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_geo.hpp
/// Geo commands over sorted sets (.kiro/specs/redis-general-data-types/
/// task 38, Requirement 39): the 52-bit geohash scores Redis gives a
/// member, the distance on Redis's sphere, the nine-box search behind
/// `GEOSEARCH` and the `GEORADIUS` family, and their argument parsing and
/// replies.
///
/// A geo set is a sorted set: `GEOADD` is a `ZADD` of interleaved
/// longitude and latitude bits (26 each, latitude in the even bits), so
/// every `Z*` command reads it as Redis's does. Everything here follows
/// Redis 7.4's geohash and geo code step for step (the same ranges,
/// rounding, search-area estimate, neighbour boxes and filters), and every
/// expected reply in redis_geo_unit_test was taken from a redis:7.4
/// container.
///
/// Distances use `sin`, `cos`, `asin` and `sqrt`, whose last bit `libm`
/// does not promise across platforms, so none of this runs in `apply()`
/// (deviation D12): the front end computes reads where it serves them,
/// and `GEOSEARCHSTORE` / `GEORADIUS … STORE` become an explicit store of
/// the members and scores the front end found. Encoding (`GEOADD`) and
/// decoding (`GEOPOS`, `GEOHASH`) are plain IEEE arithmetic, the same
/// everywhere.

#include <kythira/redis/redis_reply.hpp>
#include <kythira/redis/redis_value.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <initializer_list>
#include <numbers>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace kythira::redis_geo {

inline constexpr double k_lon_min = -180.0;
inline constexpr double k_lon_max = 180.0;
/// Web Mercator's limits, as Redis indexes latitude.
inline constexpr double k_lat_min = -85.05112878;
inline constexpr double k_lat_max = 85.05112878;
inline constexpr std::uint8_t k_step_max = 26;
inline constexpr double k_earth_radius_m = 6372797.560856;
inline constexpr double k_mercator_max = 20037726.37;

/// A geohash of `_step` bits per coordinate, interleaved.
struct hash_bits {
    std::uint64_t _bits = 0;
    std::uint8_t _step = 0;
    /// Redis's "no box" marker (a neighbour left out of a search).
    [[nodiscard]] auto zero() const noexcept -> bool { return _bits == 0 && _step == 0; }
};

struct coord_range {
    double _min = 0;
    double _max = 0;
};

struct hash_area {
    hash_bits _hash;
    coord_range _lon;
    coord_range _lat;
};

inline constexpr coord_range k_lon_range{k_lon_min, k_lon_max};
inline constexpr coord_range k_lat_range{k_lat_min, k_lat_max};

[[nodiscard]] constexpr auto deg_rad(double deg) noexcept -> double {
    return deg * (std::numbers::pi / 180.0);
}
[[nodiscard]] constexpr auto rad_deg(double rad) noexcept -> double {
    return rad / (std::numbers::pi / 180.0);
}

/// `x` in the even bits and `y` in the odd bits.
[[nodiscard]] constexpr auto interleave64(std::uint32_t xlo, std::uint32_t ylo) noexcept
    -> std::uint64_t {
    constexpr std::array<std::uint64_t, 5> b{0x5555555555555555ULL, 0x3333333333333333ULL,
                                             0x0F0F0F0F0F0F0F0FULL, 0x00FF00FF00FF00FFULL,
                                             0x0000FFFF0000FFFFULL};
    constexpr std::array<unsigned, 5> s{1, 2, 4, 8, 16};
    std::uint64_t x = xlo;
    std::uint64_t y = ylo;
    for (std::size_t i = 5; i-- > 0;) {
        x = (x | (x << s[i])) & b[i];
        y = (y | (y << s[i])) & b[i];
    }
    return x | (y << 1U);
}

/// The inverse: the even bits in the low 32, the odd bits in the high 32.
[[nodiscard]] constexpr auto deinterleave64(std::uint64_t interleaved) noexcept -> std::uint64_t {
    constexpr std::array<std::uint64_t, 6> b{0x5555555555555555ULL, 0x3333333333333333ULL,
                                             0x0F0F0F0F0F0F0F0FULL, 0x00FF00FF00FF00FFULL,
                                             0x0000FFFF0000FFFFULL, 0x00000000FFFFFFFFULL};
    constexpr std::array<unsigned, 6> s{0, 1, 2, 4, 8, 16};
    std::uint64_t x = interleaved;
    std::uint64_t y = interleaved >> 1U;
    for (std::size_t i = 0; i < 6; ++i) {
        x = (x | (x >> s[i])) & b[i];
        y = (y | (y >> s[i])) & b[i];
    }
    return x | (y << 32U);
}

/// Redis's `geohashEncode`: refuses a point outside the indexable area or
/// outside the given ranges.
[[nodiscard]] inline auto encode(coord_range lon_range, coord_range lat_range, double lon,
                                 double lat, std::uint8_t step) -> std::optional<hash_bits> {
    if (step > 32 || step == 0) {
        return std::nullopt;
    }
    if (lon > k_lon_max || lon < k_lon_min || lat > k_lat_max || lat < k_lat_min) {
        return std::nullopt;
    }
    if (lat < lat_range._min || lat > lat_range._max || lon < lon_range._min ||
        lon > lon_range._max) {
        return std::nullopt;
    }
    double lat_offset = (lat - lat_range._min) / (lat_range._max - lat_range._min);
    double lon_offset = (lon - lon_range._min) / (lon_range._max - lon_range._min);
    const auto scale = static_cast<double>(1ULL << step);
    lat_offset *= scale;
    lon_offset *= scale;
    return hash_bits{interleave64(static_cast<std::uint32_t>(lat_offset),
                                  static_cast<std::uint32_t>(lon_offset)),
                     step};
}

[[nodiscard]] inline auto encode_wgs84(double lon, double lat, std::uint8_t step)
    -> std::optional<hash_bits> {
    return encode(k_lon_range, k_lat_range, lon, lat, step);
}

/// The box a hash stands for.
[[nodiscard]] inline auto decode(coord_range lon_range, coord_range lat_range, hash_bits hash)
    -> hash_area {
    hash_area area;
    area._hash = hash;
    const auto sep = deinterleave64(hash._bits);
    const double lat_scale = lat_range._max - lat_range._min;
    const double lon_scale = lon_range._max - lon_range._min;
    const auto ilato = static_cast<std::uint32_t>(sep);
    const auto ilono = static_cast<std::uint32_t>(sep >> 32U);
    const auto cells = static_cast<double>(1ULL << hash._step);
    area._lat._min = lat_range._min + (ilato * 1.0 / cells) * lat_scale;
    area._lat._max = lat_range._min + ((ilato + 1U) * 1.0 / cells) * lat_scale;
    area._lon._min = lon_range._min + (ilono * 1.0 / cells) * lon_scale;
    area._lon._max = lon_range._min + ((ilono + 1U) * 1.0 / cells) * lon_scale;
    return area;
}

struct lon_lat {
    double _lon = 0;
    double _lat = 0;
};

/// A box's centre, clamped to the indexable area.
[[nodiscard]] inline auto centre(const hash_area& area) -> lon_lat {
    lon_lat p;
    p._lon = std::clamp((area._lon._min + area._lon._max) / 2, k_lon_min, k_lon_max);
    p._lat = std::clamp((area._lat._min + area._lat._max) / 2, k_lat_min, k_lat_max);
    return p;
}

/// Where a member's score puts it (Redis's `decodeGeohash`).
[[nodiscard]] inline auto decode_score(double score) -> lon_lat {
    return centre(
        decode(k_lon_range, k_lat_range, hash_bits{static_cast<std::uint64_t>(score), k_step_max}));
}

/// The score `GEOADD` gives a point; `nullopt` outside the indexable area.
[[nodiscard]] inline auto score_of(double lon, double lat) -> std::optional<double> {
    auto h = encode_wgs84(lon, lat, k_step_max);
    if (!h) {
        return std::nullopt;
    }
    return static_cast<double>(h->_bits);
}

[[nodiscard]] inline auto lat_distance(double lat1, double lat2) -> double {
    return k_earth_radius_m * std::fabs(deg_rad(lat2) - deg_rad(lat1));
}

/// The haversine distance in metres on Redis's sphere.
[[nodiscard]] inline auto distance(double lon1, double lat1, double lon2, double lat2) -> double {
    const double lon1r = deg_rad(lon1);
    const double lon2r = deg_rad(lon2);
    const double v = std::sin((lon2r - lon1r) / 2);
    // Same longitude: only the latitude matters, with no trigonometry.
    if (v == 0.0) {
        return lat_distance(lat1, lat2);
    }
    const double lat1r = deg_rad(lat1);
    const double lat2r = deg_rad(lat2);
    const double u = std::sin((lat2r - lat1r) / 2);
    const double a = u * u + std::cos(lat1r) * std::cos(lat2r) * v * v;
    return 2.0 * k_earth_radius_m * std::asin(std::sqrt(a));
}

/// The geohash string of a score, as `GEOHASH` answers it: the point
/// re-encoded on the standard -90..90 latitude range, 11 base-32
/// characters of which the last is always `0` (52 bits fill ten).
[[nodiscard]] inline auto geohash_text(double score) -> std::string {
    static constexpr std::string_view alphabet = "0123456789bcdefghjkmnpqrstuvwxyz";
    const auto p = decode_score(score);
    const auto h = encode(coord_range{-180, 180}, coord_range{-90, 90}, p._lon, p._lat, k_step_max);
    const std::uint64_t bits = h ? h->_bits : 0;
    std::string out(11, '0');
    for (std::size_t i = 0; i < 10; ++i) {
        out[i] = alphabet[(bits >> (52 - ((i + 1) * 5))) & 0x1FU];
    }
    return out;
}

/// A coordinate as Redis's "human" long double text: 17 decimals, then
/// trailing zeros and a bare point dropped. The double converts to long
/// double exactly, so printing it as a double gives the same digits.
[[nodiscard]] inline auto human_text(double v) -> std::string {
    std::array<char, 512> buf{};
    const int n = std::snprintf(buf.data(), buf.size(), "%.17f", v);
    std::string out(buf.data(), n > 0 ? static_cast<std::size_t>(n) : 0U);
    if (out.find('.') != std::string::npos) {
        while (!out.empty() && out.back() == '0') {
            out.pop_back();
        }
        if (!out.empty() && out.back() == '.') {
            out.pop_back();
        }
    }
    if (out == "-0") {
        out = "0";
    }
    return out;
}

/// A distance as Redis replies one: four decimals.
[[nodiscard]] inline auto distance_text(double v) -> std::string {
    std::array<char, 512> buf{};
    const int n = std::snprintf(buf.data(), buf.size(), "%.4f", v);
    return {buf.data(), n > 0 ? static_cast<std::size_t>(n) : 0U};
}

/// What a search covers: a circle of `_radius` or a `_width` x `_height`
/// box around a point, in the unit whose metres are `_conversion`.
struct shape {
    bool _box = false;
    lon_lat _centre;
    double _radius = 0;
    double _width = 0;
    double _height = 0;
    double _conversion = 1;
};

/// min lon, min lat, max lon, max lat (Redis's `geohashBoundingBox`).
[[nodiscard]] inline auto bounding_box(const shape& s) -> std::array<double, 4> {
    const double lon = s._centre._lon;
    const double lat = s._centre._lat;
    const double height = s._conversion * (s._box ? s._height / 2 : s._radius);
    const double width = s._conversion * (s._box ? s._width / 2 : s._radius);
    const double lat_delta = rad_deg(height / k_earth_radius_m);
    const double lon_delta_top =
        rad_deg(width / k_earth_radius_m / std::cos(deg_rad(lat + lat_delta)));
    const double lon_delta_bottom =
        rad_deg(width / k_earth_radius_m / std::cos(deg_rad(lat - lat_delta)));
    // The hemispheres widen towards opposite edges.
    const bool south = lat < 0;
    return {south ? lon - lon_delta_bottom : lon - lon_delta_top, lat - lat_delta,
            south ? lon + lon_delta_bottom : lon + lon_delta_top, lat + lat_delta};
}

[[nodiscard]] inline auto estimate_steps(double range_m, double lat) -> std::uint8_t {
    if (range_m == 0) {
        return 26;
    }
    int step = 1;
    while (range_m < k_mercator_max) {
        range_m *= 2;
        step++;
    }
    step -= 2;
    // Boxes narrow towards the poles.
    if (lat > 66 || lat < -66) {
        step--;
        if (lat > 80 || lat < -80) {
            step--;
        }
    }
    return static_cast<std::uint8_t>(std::clamp(step, 1, 26));
}

namespace detail {

inline auto move_x(hash_bits& h, int d) -> void {
    if (d == 0) {
        return;
    }
    std::uint64_t x = h._bits & 0xAAAAAAAAAAAAAAAAULL;
    const std::uint64_t y = h._bits & 0x5555555555555555ULL;
    const std::uint64_t zz = 0x5555555555555555ULL >> (64U - h._step * 2U);
    if (d > 0) {
        x = x + (zz + 1);
    } else {
        x = x | zz;
        x = x - (zz + 1);
    }
    x &= (0xAAAAAAAAAAAAAAAAULL >> (64U - h._step * 2U));
    h._bits = x | y;
}

inline auto move_y(hash_bits& h, int d) -> void {
    if (d == 0) {
        return;
    }
    const std::uint64_t x = h._bits & 0xAAAAAAAAAAAAAAAAULL;
    std::uint64_t y = h._bits & 0x5555555555555555ULL;
    const std::uint64_t zz = 0xAAAAAAAAAAAAAAAAULL >> (64U - h._step * 2U);
    if (d > 0) {
        y = y + (zz + 1);
    } else {
        y = y | zz;
        y = y - (zz + 1);
    }
    y &= (0x5555555555555555ULL >> (64U - h._step * 2U));
    h._bits = x | y;
}

[[nodiscard]] inline auto moved(hash_bits h, int dx, int dy) -> hash_bits {
    move_x(h, dx);
    move_y(h, dy);
    return h;
}

}  // namespace detail

/// The boxes a search scans, in Redis's order: the centre's, then north,
/// south, east, west, north-east, north-west, south-east, south-west. A
/// box the search cannot reach is zero.
[[nodiscard]] inline auto search_boxes(const shape& s) -> std::array<hash_bits, 9> {
    const auto bounds = bounding_box(s);
    const double min_lon = bounds[0];
    const double min_lat = bounds[1];
    const double max_lon = bounds[2];
    const double max_lat = bounds[3];
    const double lon = s._centre._lon;
    const double lat = s._centre._lat;
    // A box search reaches as far as its corners.
    double radius_m =
        s._box ? std::sqrt((s._width / 2) * (s._width / 2) + (s._height / 2) * (s._height / 2))
               : s._radius;
    radius_m *= s._conversion;
    auto steps = estimate_steps(radius_m, lat);

    std::array<hash_bits, 9> boxes{};
    hash_area area;
    const auto fill = [&] {
        const auto h = encode_wgs84(lon, lat, steps).value_or(hash_bits{0, steps});
        boxes = {h,
                 detail::moved(h, 0, 1),
                 detail::moved(h, 0, -1),
                 detail::moved(h, 1, 0),
                 detail::moved(h, -1, 0),
                 detail::moved(h, 1, 1),
                 detail::moved(h, -1, 1),
                 detail::moved(h, 1, -1),
                 detail::moved(h, -1, -1)};
        area = decode(k_lon_range, k_lat_range, h);
    };
    fill();
    // Near a box's edge the estimated step can be too coarse for the
    // neighbours to cover the whole search: one step coarser then.
    const auto north = decode(k_lon_range, k_lat_range, boxes[1]);
    const auto south = decode(k_lon_range, k_lat_range, boxes[2]);
    const auto east = decode(k_lon_range, k_lat_range, boxes[3]);
    const auto west = decode(k_lon_range, k_lat_range, boxes[4]);
    const bool decrease = north._lat._max < max_lat || south._lat._min > min_lat ||
                          east._lon._max < max_lon || west._lon._min > min_lon;
    if (steps > 1 && decrease) {
        --steps;
        fill();
    }
    // Leave out the neighbours the search area does not reach.
    if (steps >= 2) {
        const auto drop = [&](std::initializer_list<std::size_t> which) {
            for (const auto i : which) {
                boxes[i] = hash_bits{};
            }
        };
        if (area._lat._min < min_lat) {
            drop({2, 8, 7});
        }
        if (area._lat._max > max_lat) {
            drop({1, 5, 6});
        }
        if (area._lon._min < min_lon) {
            drop({4, 8, 6});
        }
        if (area._lon._max > max_lon) {
            drop({3, 7, 5});
        }
    }
    return boxes;
}

struct point {
    std::string _member;
    double _score = 0;
    lon_lat _at;
    /// Metres until the reply divides by the unit.
    double _dist = 0;
};

/// Whether the point of `score` is in `s`, and its distance from the
/// centre if so.
[[nodiscard]] inline auto within(const shape& s, double score, lon_lat& at, double& dist) -> bool {
    at = decode_score(score);
    const auto& c = s._centre;
    if (!s._box) {
        dist = distance(c._lon, c._lat, at._lon, at._lat);
        return dist <= s._radius * s._conversion;
    }
    // Latitude first: it costs no trigonometry.
    if (lat_distance(at._lat, c._lat) > s._height * s._conversion / 2) {
        return false;
    }
    if (distance(at._lon, at._lat, c._lon, at._lat) > s._width * s._conversion / 2) {
        return false;
    }
    dist = distance(c._lon, c._lat, at._lon, at._lat);
    return true;
}

/// The members of `z` in `s`, box by box and in score order within each,
/// stopping once `limit` are found (0: no limit), as Redis collects them.
[[nodiscard]] inline auto search(const redis_zset& z, const shape& s, std::size_t limit)
    -> std::vector<point> {
    std::vector<point> out;
    const auto boxes = search_boxes(s);
    std::size_t last = 0;
    for (std::size_t i = 0; i < boxes.size(); ++i) {
        const auto& box = boxes[i];
        if (box.zero()) {
            continue;
        }
        // A huge radius can make neighbours the same box.
        if (last != 0 && box._bits == boxes[last]._bits && box._step == boxes[last]._step) {
            continue;
        }
        if (limit != 0 && out.size() >= limit) {
            break;
        }
        const unsigned shift = 52U - box._step * 2U;
        const auto min = static_cast<double>(box._bits << shift);
        const auto max = static_cast<double>((box._bits + 1) << shift);
        // min <= score < max.
        const auto first = z.partition([&](const redis_zset_entry& e) { return e._score < min; });
        if (first < z.size()) {
            z.visit(first, z.size() - 1, [&](std::size_t, const redis_zset_entry& e) {
                if (e._score >= max) {
                    return false;
                }
                point p;
                if (within(s, e._score, p._at, p._dist)) {
                    p._member = e._member;
                    p._score = e._score;
                    out.push_back(std::move(p));
                    if (limit != 0 && out.size() >= limit) {
                        return false;
                    }
                }
                return true;
            });
        }
        last = i;
    }
    return out;
}

// ---- argument parsing and replies

enum class order : std::uint8_t {
    none,
    asc,
    desc
};

/// A parsed `GEOSEARCH`, `GEOSEARCHSTORE` or `GEORADIUS*` call.
struct query {
    shape _shape;
    bool _with_dist = false;
    bool _with_hash = false;
    bool _with_coord = false;
    bool _any = false;
    order _order = order::none;
    std::int64_t _count = 0;
    /// The destination of a store (`GEOSEARCHSTORE`, `STORE`, `STOREDIST`).
    std::optional<std::string> _store;
    bool _store_dist = false;
};

/// The searches: which form the arguments take.
enum class search_form : std::uint8_t {
    radius,        ///< GEORADIUS key lon lat radius unit ...
    radius_ro,     ///< GEORADIUS_RO
    by_member,     ///< GEORADIUSBYMEMBER key member radius unit ...
    by_member_ro,  ///< GEORADIUSBYMEMBER_RO
    search,        ///< GEOSEARCH key ...
    search_store,  ///< GEOSEARCHSTORE dst src ...
};

namespace detail {

[[nodiscard]] inline auto upper(std::string_view s) -> std::string {
    std::string out(s);
    for (auto& ch : out) {
        if (ch >= 'a' && ch <= 'z') {
            ch = static_cast<char>(ch - 'a' + 'A');
        }
    }
    return out;
}

/// Redis's `getDoubleFromObject`: strtod's text, no leading space, no
/// NaN, no overflow.
[[nodiscard]] inline auto parse_double(std::string_view text) -> std::optional<double> {
    if (text.empty() || text.find('\0') != std::string_view::npos) {
        return std::nullopt;
    }
    const std::string s(text);
    if (s[0] == ' ' || (s[0] >= '\t' && s[0] <= '\r')) {
        return std::nullopt;
    }
    errno = 0;
    char* end = nullptr;
    const double v = std::strtod(s.c_str(), &end);
    if (end != s.c_str() + s.size() || std::isnan(v) ||
        (errno == ERANGE && (std::isinf(v) || v == 0))) {
        return std::nullopt;
    }
    return v;
}

[[nodiscard]] inline auto parse_i64(std::string_view text) -> std::optional<std::int64_t> {
    if (text.empty() || text.size() > 20) {
        return std::nullopt;
    }
    std::int64_t v = 0;
    const auto* first = text.data();
    const auto* last = text.data() + text.size();
    const auto [p, ec] = std::from_chars(first, last, v);
    if (ec != std::errc{} || p != last || (text[0] == '0' && text.size() > 1) ||
        (text.size() > 1 && text[0] == '-' && text[1] == '0')) {
        return std::nullopt;
    }
    return v;
}

[[nodiscard]] inline auto error(std::string text) -> redis_reply {
    return redis_reply::error(std::move(text));
}

[[nodiscard]] inline auto float_error(std::string_view what = {}) -> redis_reply {
    return error(what.empty() ? "ERR value is not a valid float" : "ERR " + std::string(what));
}

}  // namespace detail

/// A point's coordinates from two arguments, or the error Redis answers.
[[nodiscard]] inline auto parse_lon_lat(std::string_view lon, std::string_view lat)
    -> std::variant<lon_lat, redis_reply> {
    const auto x = detail::parse_double(lon);
    if (!x) {
        return detail::float_error();
    }
    const auto y = detail::parse_double(lat);
    if (!y) {
        return detail::float_error();
    }
    if (*x < k_lon_min || *x > k_lon_max || *y < k_lat_min || *y > k_lat_max) {
        std::array<char, 800> buf{};
        (void)std::snprintf(buf.data(), buf.size(), "ERR invalid longitude,latitude pair %f,%f", *x,
                            *y);
        return detail::error(buf.data());
    }
    return lon_lat{*x, *y};
}

/// Metres per unit: `m`, `km`, `ft`, `mi`, any case.
[[nodiscard]] inline auto parse_unit(std::string_view unit) -> std::variant<double, redis_reply> {
    const auto u = detail::upper(unit);
    if (u == "M") {
        return 1.0;
    }
    if (u == "KM") {
        return 1000.0;
    }
    if (u == "FT") {
        return 0.3048;
    }
    if (u == "MI") {
        return 1609.34;
    }
    return detail::error("ERR unsupported unit provided. please use M, KM, FT, MI");
}

/// A member's score, if the set exists and holds it.
[[nodiscard]] inline auto zset_score(const redis_zset* z, std::string_view member)
    -> std::optional<double> {
    return z != nullptr ? z->score(member) : std::nullopt;
}

/// Parses a search's arguments (`argv` with the command name first) as
/// Redis does: `z` is the source set, or null when the key does not
/// exist (which still parses every argument, so the right reply follows).
/// Redis checks the source key's type before this.
[[nodiscard]] inline auto parse_query(search_form form, std::span<const std::string> argv,
                                      const redis_zset* z) -> std::variant<query, redis_reply> {
    query q;
    const auto argc = argv.size();
    std::size_t base = 0;
    const auto member_error = [] {
        return detail::error("ERR could not decode requested zset member");
    };
    const auto distance_of = [&](std::size_t at, double& radius) -> std::optional<redis_reply> {
        const auto d = detail::parse_double(argv[at]);
        if (!d) {
            return detail::float_error("need numeric radius");
        }
        if (*d < 0) {
            return detail::error("ERR radius cannot be negative");
        }
        radius = *d;
        auto unit = parse_unit(argv[at + 1]);
        if (auto* e = std::get_if<redis_reply>(&unit)) {
            return std::move(*e);
        }
        q._shape._conversion = std::get<double>(unit);
        return std::nullopt;
    };
    const bool is_search = form == search_form::search || form == search_form::search_store;
    const bool no_store = form == search_form::radius_ro || form == search_form::by_member_ro;
    switch (form) {
        case search_form::radius:
        case search_form::radius_ro: {
            base = 6;
            auto at = parse_lon_lat(argv[2], argv[3]);
            if (auto* e = std::get_if<redis_reply>(&at)) {
                return std::move(*e);
            }
            q._shape._centre = std::get<lon_lat>(at);
            if (auto e = distance_of(4, q._shape._radius)) {
                return std::move(*e);
            }
            break;
        }
        case search_form::by_member:
        case search_form::by_member_ro:
            base = 5;
            // No source: parse on, so the reply fits STORE or not.
            if (z != nullptr) {
                const auto score = zset_score(z, argv[2]);
                if (!score) {
                    return member_error();
                }
                q._shape._centre = decode_score(*score);
                if (auto e = distance_of(3, q._shape._radius)) {
                    return std::move(*e);
                }
            }
            break;
        case search_form::search:
            base = 2;
            break;
        case search_form::search_store:
            base = 3;
            q._store = argv[1];
            break;
    }

    bool from_member = false;
    bool from_lon_lat = false;
    bool by_radius = false;
    bool by_box = false;
    const auto syntax = [] { return detail::error("ERR syntax error"); };
    if (argc > base) {
        const auto remaining = argc - base;
        for (std::size_t i = 0; i < remaining; ++i) {
            const auto arg = detail::upper(argv[base + i]);
            const auto more = [&](std::size_t n) { return i + n < remaining; };
            if (arg == "WITHDIST") {
                q._with_dist = true;
            } else if (arg == "WITHHASH") {
                q._with_hash = true;
            } else if (arg == "WITHCOORD") {
                q._with_coord = true;
            } else if (arg == "ANY") {
                q._any = true;
            } else if (arg == "ASC") {
                q._order = order::asc;
            } else if (arg == "DESC") {
                q._order = order::desc;
            } else if (arg == "COUNT" && more(1)) {
                const auto n = detail::parse_i64(argv[base + i + 1]);
                if (!n) {
                    return detail::error("ERR value is not an integer or out of range");
                }
                if (*n <= 0) {
                    return detail::error("ERR COUNT must be > 0");
                }
                q._count = *n;
                ++i;
            } else if ((arg == "STORE" || arg == "STOREDIST") && more(1) && !no_store &&
                       !is_search) {
                q._store = argv[base + i + 1];
                q._store_dist = arg == "STOREDIST";
                ++i;
            } else if (arg == "STOREDIST" && form == search_form::search_store) {
                q._store_dist = true;
            } else if (arg == "FROMMEMBER" && more(1) && is_search && !from_lon_lat) {
                if (z != nullptr) {
                    const auto score = zset_score(z, argv[base + i + 1]);
                    if (!score) {
                        return member_error();
                    }
                    q._shape._centre = decode_score(*score);
                }
                from_member = true;
                ++i;
            } else if (arg == "FROMLONLAT" && more(2) && is_search && !from_member) {
                auto at = parse_lon_lat(argv[base + i + 1], argv[base + i + 2]);
                if (auto* e = std::get_if<redis_reply>(&at)) {
                    return std::move(*e);
                }
                q._shape._centre = std::get<lon_lat>(at);
                from_lon_lat = true;
                i += 2;
            } else if (arg == "BYRADIUS" && more(2) && is_search && !by_box) {
                if (auto e = distance_of(base + i + 1, q._shape._radius)) {
                    return std::move(*e);
                }
                q._shape._box = false;
                by_radius = true;
                i += 2;
            } else if (arg == "BYBOX" && more(3) && is_search && !by_radius) {
                const auto w = detail::parse_double(argv[base + i + 1]);
                if (!w) {
                    return detail::float_error("need numeric width");
                }
                const auto h = detail::parse_double(argv[base + i + 2]);
                if (!h) {
                    return detail::float_error("need numeric height");
                }
                if (*h < 0 || *w < 0) {
                    return detail::error("ERR height or width cannot be negative");
                }
                auto unit = parse_unit(argv[base + i + 3]);
                if (auto* e = std::get_if<redis_reply>(&unit)) {
                    return std::move(*e);
                }
                q._shape._conversion = std::get<double>(unit);
                q._shape._width = *w;
                q._shape._height = *h;
                q._shape._box = true;
                by_box = true;
                i += 3;
            } else {
                return syntax();
            }
        }
    }
    if (q._store && (q._with_dist || q._with_hash || q._with_coord)) {
        return detail::error(
            std::string("ERR ") +
            (form == search_form::search_store ? "GEOSEARCHSTORE" : "STORE option in GEORADIUS") +
            " is not compatible with WITHDIST, WITHHASH and WITHCOORD options");
    }
    if (is_search && !(from_member || from_lon_lat)) {
        return detail::error("ERR exactly one of FROMMEMBER or FROMLONLAT can be specified for " +
                             std::string(argv[0]));
    }
    if (is_search && !(by_radius || by_box)) {
        return detail::error("ERR exactly one of BYRADIUS and BYBOX can be specified for " +
                             std::string(argv[0]));
    }
    if (q._any && q._count == 0) {
        return detail::error("ERR the ANY argument requires COUNT argument");
    }
    // COUNT wants the closest, so it sorts, unless ANY takes any N.
    if (q._count != 0 && q._order == order::none && !q._any) {
        q._order = order::asc;
    }
    return q;
}

/// Runs `q` on `z`: the points it returns, sorted and cut to COUNT.
[[nodiscard]] inline auto run_query(const redis_zset& z, const query& q) -> std::vector<point> {
    auto found = search(z, q._shape, q._any ? static_cast<std::size_t>(q._count) : 0U);
    if (q._order == order::asc) {
        std::ranges::stable_sort(found, {}, &point::_dist);
    } else if (q._order == order::desc) {
        std::ranges::stable_sort(found, std::ranges::greater{}, &point::_dist);
    }
    if (q._count != 0 && found.size() > static_cast<std::size_t>(q._count)) {
        found.resize(static_cast<std::size_t>(q._count));
    }
    for (auto& p : found) {
        p._dist /= q._shape._conversion;
    }
    return found;
}

/// A coordinate pair as `GEOPOS` and `WITHCOORD` reply it (doubles in
/// RESP3, bulk strings in RESP2).
[[nodiscard]] inline auto coord_reply(lon_lat p) -> redis_reply {
    return redis_reply::array({redis_reply::double_value(human_text(p._lon)),
                               redis_reply::double_value(human_text(p._lat))});
}

/// The reply of a search that stores nothing.
[[nodiscard]] inline auto search_reply(const query& q, const std::vector<point>& found)
    -> redis_reply {
    const bool options = q._with_dist || q._with_hash || q._with_coord;
    std::vector<redis_reply> out;
    out.reserve(found.size());
    for (const auto& p : found) {
        if (!options) {
            out.push_back(redis_reply::bulk(p._member));
            continue;
        }
        std::vector<redis_reply> e{redis_reply::bulk(p._member)};
        if (q._with_dist) {
            e.push_back(redis_reply::bulk(distance_text(p._dist)));
        }
        if (q._with_hash) {
            e.push_back(redis_reply::integer(static_cast<std::int64_t>(p._score)));
        }
        if (q._with_coord) {
            e.push_back(coord_reply(p._at));
        }
        out.push_back(redis_reply::array(std::move(e)));
    }
    return redis_reply::array(std::move(out));
}

/// What a store writes: (score, member) per returned point.
[[nodiscard]] inline auto store_entries(const query& q, const std::vector<point>& found)
    -> std::vector<redis_zset_entry> {
    std::vector<redis_zset_entry> out;
    out.reserve(found.size());
    for (const auto& p : found) {
        out.push_back({q._store_dist ? p._dist : p._score, p._member});
    }
    return out;
}

/// `GEOADD key [NX|XX] [CH] lon lat member ...` as the `ZADD` arguments it
/// stands for (`ZADD key [NX|XX] [CH] score member ...`), or Redis's error.
[[nodiscard]] inline auto zadd_argv_of_geoadd(std::span<const std::string> argv)
    -> std::variant<std::vector<std::string>, redis_reply> {
    std::size_t at = 2;
    bool nx = false;
    bool xx = false;
    std::vector<std::string> out{"ZADD", argv[1]};
    while (at < argv.size()) {
        const auto opt = detail::upper(argv[at]);
        if (opt == "NX") {
            nx = true;
        } else if (opt == "XX") {
            xx = true;
        } else if (opt == "CH") {
        } else {
            break;
        }
        out.push_back(opt);
        ++at;
    }
    if ((argv.size() - at) % 3 != 0 || (nx && xx)) {
        return detail::error("ERR syntax error");
    }
    for (; at < argv.size(); at += 3) {
        auto p = parse_lon_lat(argv[at], argv[at + 1]);
        if (auto* e = std::get_if<redis_reply>(&p)) {
            return std::move(*e);
        }
        const auto& c = std::get<lon_lat>(p);
        const auto score = score_of(c._lon, c._lat);
        if (!score) {
            return detail::error("ERR invalid longitude,latitude pair");
        }
        out.push_back(std::to_string(static_cast<std::uint64_t>(*score)));
        out.push_back(argv[at + 2]);
    }
    return out;
}

/// `GEOPOS`: a coordinate pair, or a null array, per member.
[[nodiscard]] inline auto geopos_reply(const redis_zset* z, std::span<const std::string> members)
    -> redis_reply {
    std::vector<redis_reply> out;
    out.reserve(members.size());
    for (const auto& m : members) {
        const auto score = zset_score(z, m);
        out.push_back(score ? coord_reply(decode_score(*score)) : redis_reply::null_array());
    }
    return redis_reply::array(std::move(out));
}

/// `GEOHASH`: an 11-character geohash, or nil, per member.
[[nodiscard]] inline auto geohash_reply(const redis_zset* z, std::span<const std::string> members)
    -> redis_reply {
    std::vector<redis_reply> out;
    out.reserve(members.size());
    for (const auto& m : members) {
        const auto score = zset_score(z, m);
        out.push_back(score ? redis_reply::bulk(geohash_text(*score)) : redis_reply::null());
    }
    return redis_reply::array(std::move(out));
}

/// `GEODIST key a b [unit]`: the unit is checked first (before the key's
/// type), so `parse_geodist_unit` runs before the key is looked up.
[[nodiscard]] inline auto parse_geodist_unit(std::span<const std::string> argv)
    -> std::variant<double, redis_reply> {
    if (argv.size() == 5) {
        return parse_unit(argv[4]);
    }
    if (argv.size() > 5) {
        return detail::error("ERR syntax error");
    }
    return 1.0;
}

[[nodiscard]] inline auto geodist_reply(const redis_zset* z, std::span<const std::string> argv,
                                        double to_meter) -> redis_reply {
    const auto a = zset_score(z, argv[2]);
    const auto b = zset_score(z, argv[3]);
    if (!a || !b) {
        return redis_reply::null();
    }
    const auto p = decode_score(*a);
    const auto q = decode_score(*b);
    return redis_reply::bulk(distance_text(distance(p._lon, p._lat, q._lon, q._lat) / to_meter));
}

/// The store key of a `GEORADIUS`/`GEORADIUSBYMEMBER` call (Redis's
/// `georadiusGetKeys`: the last `STORE`/`STOREDIST` from argument 5 on),
/// as an index into `argv`.
[[nodiscard]] inline auto radius_store_key(std::span<const std::string> argv)
    -> std::optional<std::size_t> {
    const auto is = [](std::string_view arg, std::string_view word) {
        return std::ranges::equal(arg, word, [](char x, char y) {
            return (x >= 'a' && x <= 'z' ? static_cast<char>(x - 'a' + 'A') : x) == y;
        });
    };
    std::optional<std::size_t> at;
    for (std::size_t i = 5; i < argv.size(); ++i) {
        if ((is(argv[i], "STORE") || is(argv[i], "STOREDIST")) && i + 1 < argv.size()) {
            at = i + 1;
            ++i;
        }
    }
    return at;
}

}  // namespace kythira::redis_geo
