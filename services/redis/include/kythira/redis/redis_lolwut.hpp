// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_lolwut.hpp
/// @brief `LOLWUT [VERSION v] [args...]` (.kiro/specs/
///        redis-general-data-types/ task 45, Requirement 45.6): Redis 7's
///        computer art, ported by algorithm from lolwut.c, lolwut5.c and
///        lolwut6.c.
///
/// Version 5 draws Georg Nees's "Schotter" in Braille characters, version
/// 6 a city skyline in terminal colours, and any other version prints only
/// the version line, as Redis 7 does for its own (unstable) version. Both
/// pictures are random in Redis (`rand()`); here the caller supplies the
/// generator, so a test can pin the picture.

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <optional>
#include <numbers>
#include <random>
#include <string>
#include <string_view>
#include <vector>

namespace kythira::redis_lolwut {

/// A canvas of small integer colours, (0, 0) at the top left; writes
/// outside it are dropped, reads outside it answer 0 (lwCanvas).
class canvas {
public:
    canvas(int width, int height, int background)
        : _width(width),
          _height(height),
          _pixels(static_cast<std::size_t>(width) * static_cast<std::size_t>(height),
                  static_cast<std::uint8_t>(background)) {}

    [[nodiscard]] auto width() const noexcept -> int { return _width; }
    [[nodiscard]] auto height() const noexcept -> int { return _height; }

    auto draw_pixel(int x, int y, int color) -> void {
        if (x < 0 || x >= _width || y < 0 || y >= _height) {
            return;
        }
        _pixels[index(x, y)] = static_cast<std::uint8_t>(color);
    }

    [[nodiscard]] auto pixel(int x, int y) const -> int {
        if (x < 0 || x >= _width || y < 0 || y >= _height) {
            return 0;
        }
        return _pixels[index(x, y)];
    }

    /// Bresenham's line from (x1, y1) to (x2, y2).
    auto draw_line(int x1, int y1, int x2, int y2, int color) -> void {
        const int dx = std::abs(x2 - x1);
        const int dy = std::abs(y2 - y1);
        const int sx = x1 < x2 ? 1 : -1;
        const int sy = y1 < y2 ? 1 : -1;
        int err = dx - dy;
        while (true) {
            draw_pixel(x1, y1, color);
            if (x1 == x2 && y1 == y2) {
                break;
            }
            const int e2 = err * 2;
            if (e2 > -dy) {
                err -= dy;
                x1 += sx;
            }
            if (e2 < dx) {
                err += dx;
                y1 += sy;
            }
        }
    }

    /// A square centred at (x, y), `size` wide, turned by `angle`
    /// (lwDrawSquare, single precision as Redis computes it).
    auto draw_square(int x, int y, float size, float angle, int color) -> void {
        std::array<int, 4> px{};
        std::array<int, 4> py{};
        // C's promotions: each step is computed in double and stored in
        // float, and sin/cos/round take doubles.
        size = static_cast<float>(static_cast<double>(size) / 1.4142135623);
        size = static_cast<float>(std::round(static_cast<double>(size)));
        auto k = static_cast<float>((std::numbers::pi / 4) + static_cast<double>(angle));
        for (std::size_t j = 0; j < 4; ++j) {
            px[j] = static_cast<int>(
                std::round((std::sin(static_cast<double>(k)) * static_cast<double>(size)) + x));
            py[j] = static_cast<int>(
                std::round((std::cos(static_cast<double>(k)) * static_cast<double>(size)) + y));
            k = static_cast<float>(static_cast<double>(k) + (std::numbers::pi / 2));
        }
        for (std::size_t j = 0; j < 4; ++j) {
            draw_line(px[j], py[j], px[(j + 1) % 4], py[(j + 1) % 4], color);
        }
    }

private:
    [[nodiscard]] auto index(int x, int y) const -> std::size_t {
        return static_cast<std::size_t>(x) +
               (static_cast<std::size_t>(y) * static_cast<std::size_t>(_width));
    }

    int _width;
    int _height;
    std::vector<std::uint8_t> _pixels;
};

/// The random source both pictures draw from: Redis's `rand()` as a
/// uniform integer in [0, `k_max`]. Any type with `roll()` and `k_max`
/// will do (a test drives the pictures with libc's `rand()` itself).
class dice {
public:
    explicit dice(std::uint32_t seed) : _engine(seed) {}
    auto roll() -> int { return static_cast<int>(_engine() & 0x7FFFFFFFU); }
    static constexpr int k_max = 0x7FFFFFFF;

private:
    std::mt19937 _engine;
};

/// Redis's `getLongFromObjectOrReply` on an argument.
[[nodiscard]] inline auto parse_long(std::string_view s) -> std::optional<long> {
    long v = 0;
    const auto* end = s.data() + s.size();
    if (s.empty() || std::from_chars(s.data(), end, v).ptr != end) {
        return std::nullopt;
    }
    return v;
}

inline constexpr std::string_view k_not_integer = "ERR value is not an integer or out of range";

/// `lolwut`'s answer: the text to reply verbatim, or the error.
struct result {
    std::optional<std::string> _text;
    std::string _error;
};

/// Schotter, the canvas for `console_cols` terminal columns (lwDrawSchotter).
template<typename Dice>
[[nodiscard]] auto schotter(int console_cols, int squares_per_row, int squares_per_col, Dice& d)
    -> canvas {
    const int canvas_width = console_cols * 2;
    const int padding = canvas_width > 4 ? 2 : 0;
    const float square_side =
        static_cast<float>(canvas_width - (padding * 2)) / static_cast<float>(squares_per_row);
    const int canvas_height = static_cast<int>((square_side * static_cast<float>(squares_per_col)) +
                                               static_cast<float>(padding * 2));
    canvas c(canvas_width, canvas_height, 0);
    const auto unit = [&](int y) {
        return static_cast<float>(d.roll()) / static_cast<float>(Dice::k_max) /
               static_cast<float>(squares_per_col) * static_cast<float>(y);
    };
    for (int y = 0; y < squares_per_col; ++y) {
        for (int x = 0; x < squares_per_row; ++x) {
            int sx = static_cast<int>((static_cast<float>(x) * square_side) + (square_side / 2) +
                                      static_cast<float>(padding));
            int sy = static_cast<int>((static_cast<float>(y) * square_side) + (square_side / 2) +
                                      static_cast<float>(padding));
            float angle = 0;
            if (y > 1) {
                float r1 = unit(y);
                float r2 = unit(y);
                float r3 = unit(y);
                if (d.roll() % 2 != 0) {
                    r1 = -r1;
                }
                if (d.roll() % 2 != 0) {
                    r2 = -r2;
                }
                if (d.roll() % 2 != 0) {
                    r3 = -r3;
                }
                angle = r1;
                // `int += float` in C: the sum truncates, not the step.
                sx = static_cast<int>(static_cast<float>(sx) + (r2 * square_side / 3));
                sy = static_cast<int>(static_cast<float>(sy) + (r3 * square_side / 3));
            }
            c.draw_square(sx, sy, square_side, angle, 1);
        }
    }
    return c;
}

/// The canvas as Braille characters, 2x4 pixels each (lolwut5.c's
/// renderCanvas).
[[nodiscard]] inline auto render_braille(const canvas& c) -> std::string {
    std::string text;
    for (int y = 0; y < c.height(); y += 4) {
        for (int x = 0; x < c.width(); x += 2) {
            int byte = 0;
            const std::array<std::pair<int, int>, 8> dots{
                {{0, 0}, {0, 1}, {0, 2}, {1, 0}, {1, 1}, {1, 2}, {0, 3}, {1, 3}}};
            for (std::size_t bit = 0; bit < dots.size(); ++bit) {
                if (c.pixel(x + dots[bit].first, y + dots[bit].second) != 0) {
                    byte |= 1 << bit;
                }
            }
            const int code = 0x2800 + byte;
            text += static_cast<char>(0xE0 | (code >> 12));
            text += static_cast<char>(0x80 | ((code >> 6) & 0x3F));
            text += static_cast<char>(0x80 | (code & 0x3F));
        }
        if (y != c.height() - 1) {
            text += '\n';
        }
    }
    return text;
}

/// The canvas in the four greys of a colour terminal (lolwut6.c's
/// renderCanvas).
[[nodiscard]] inline auto render_colors(const canvas& c) -> std::string {
    std::string text;
    for (int y = 0; y < c.height(); ++y) {
        for (int x = 0; x < c.width(); ++x) {
            std::string_view ce;
            switch (c.pixel(x, y)) {
                case 0:
                    ce = "0;30;40m";
                    break;
                case 1:
                    ce = "0;90;100m";
                    break;
                case 2:
                    ce = "0;37;47m";
                    break;
                case 3:
                    ce = "0;97;107m";
                    break;
                default:
                    ce = "0;30;40m";
                    break;
            }
            text += "\033[";
            text += ce;
            text += " \033[0m";
        }
        if (y != c.height() - 1) {
            text += '\n';
        }
    }
    return text;
}

struct skyscraper {
    int xoff = 0;
    int width = 0;
    int height = 0;
    bool windows = false;
    int color = 0;
};

template<typename Dice> auto draw_skyscraper(canvas& c, const skyscraper& si, Dice& d) -> void {
    const int starty = c.height() - 1;
    const int endy = starty - si.height + 1;
    for (int y = starty; y >= endy; --y) {
        for (int x = si.xoff; x < si.xoff + si.width; ++x) {
            // The roof is four pixels narrower.
            if (y == endy && (x <= si.xoff + 1 || x >= si.xoff + si.width - 2)) {
                continue;
            }
            int color = si.color;
            if (si.windows && x > si.xoff + 1 && x < si.xoff + si.width - 2 && y > endy + 1 &&
                y < starty - 1) {
                const int relx = x - (si.xoff + 1);
                const int rely = y - (endy + 1);
                // Windows two pixels wide and one tall.
                if ((relx / 2 % 2) != 0 && (rely % 2) != 0) {
                    do {
                        color = 1 + (d.roll() % 2);
                    } while (color == si.color);
                    if ((relx % 2) != 0) {
                        color = c.pixel(x - 1, y);
                    }
                }
            }
            c.draw_pixel(x, y, color);
        }
    }
}

/// The skyline of 8-bit parallax backgrounds (generateSkyline).
template<typename Dice> auto draw_skyline(canvas& c, Dice& d) -> void {
    skyscraper si;
    for (int color = 2; color >= 1; --color) {
        si.color = color;
        for (int offset = -10; offset < c.width();) {
            offset += d.roll() % 8;
            si.xoff = offset;
            si.width = 10 + (d.roll() % 9);
            si.height = color == 2 ? (c.height() / 2) + (d.roll() % c.height() / 2)
                                   : (c.height() / 2) + (d.roll() % c.height() / 3);
            si.windows = false;
            draw_skyscraper(c, si, d);
            offset += color == 2 ? si.width / 2 : si.width + 1;
        }
    }
    si.color = 0;
    for (int offset = -10; offset < c.width();) {
        offset += d.roll() % 8;
        si.xoff = offset;
        si.width = 5 + (d.roll() % 14);
        if ((si.width % 4) != 0) {
            si.width += si.width % 3;
        }
        si.height = (c.height() / 3) + (d.roll() % c.height() / 2);
        si.windows = true;
        draw_skyscraper(c, si, d);
        offset += si.width + 5;
    }
}

/// `LOLWUT` with `args` (the command's arguments after its name), for a
/// server announcing `version` (`x.y.z`).
template<typename Dice>
[[nodiscard]] auto lolwut(const std::vector<std::string>& args, std::string_view version, Dice& d)
    -> result {
    const auto fail = [] {
        return result{._text = std::nullopt, ._error = std::string(k_not_integer)};
    };
    std::string v(version);
    std::size_t first = 0;
    if (args.size() >= 2) {
        std::string word = args[0];
        std::ranges::transform(word, word.begin(), [](unsigned char ch) {
            return static_cast<char>(std::tolower(ch));
        });
        if (word == "version") {
            auto ver = parse_long(args[1]);
            if (!ver) {
                return fail();
            }
            v = std::to_string(static_cast<unsigned int>(*ver)) + ".0.0";
            first = 2;
        }
    }
    // The version's own arguments, defaults where missing; false on the
    // first that is not an integer.
    const auto numbers = [&](std::vector<long>& out) {
        for (std::size_t i = 0; i < out.size() && first + i < args.size(); ++i) {
            auto n = parse_long(args[first + i]);
            if (!n) {
                return false;
            }
            out[i] = *n;
        }
        return true;
    };
    const auto is = [&](char major, bool nine) {
        return v.size() >= 3 && v[0] == major && v[1] == '.' && ((v[2] == '9') == nine);
    };
    const auto clamp = [](long n, long hi) { return static_cast<int>(std::clamp(n, 1L, hi)); };
    const auto tail = std::string(" Redis ver. ") + std::string(version) + "\n";
    if (is('5', false) || is('4', true)) {
        std::vector<long> n = {66, 8, 12};
        if (!numbers(n)) {
            return fail();
        }
        const auto c = schotter(clamp(n[0], 1000), clamp(n[1], 200), clamp(n[2], 200), d);
        return result{
            ._text = render_braille(c) + "\nGeorg Nees - schotter, plotter on paper, 1968." + tail,
            ._error = {}};
    }
    if (is('6', false) || is('5', true)) {
        std::vector<long> n = {80, 20};
        if (!numbers(n)) {
            return fail();
        }
        canvas c(clamp(n[0], 1000), clamp(n[1], 1000), 3);
        draw_skyline(c, d);
        return result{._text = render_colors(c) +
                               "\nDedicated to the 8 bit game developers of past and present.\n"
                               "Original 8 bit image from Plaguemon by hikikomori." +
                               tail,
                      ._error = {}};
    }
    return result{._text = "Redis ver. " + std::string(version) + "\n", ._error = {}};
}

}  // namespace kythira::redis_lolwut
