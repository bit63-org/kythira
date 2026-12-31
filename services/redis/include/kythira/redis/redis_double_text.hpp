// Copyright (c) 2026 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

#pragma once

/// @file redis_double_text.hpp
/// Doubles as Redis 7.2+ prints them (.kiro/specs/redis-general-data-types/
/// task 37, Requirement 38.3): sorted-set scores in `ZSCORE`, `ZRANGE …
/// WITHSCORES`, `ZINCRBY` and the rest.
///
/// Redis's `d2string` prints a double that is integral and within
/// +-(`LLONG_MAX` / 2) as that integer (`double2ll`), and any other finite
/// double with `fpconv_dtoa`: Grisu2 digits laid out by fpconv's own rules
/// (plain up to 21 places, otherwise `1.5e-7` / `1e+21`, exponent without
/// padding). Grisu2 is not always the shortest round trip: about 1 double
/// in 500 gets one digit more than `std::to_chars` would print (e.g.
/// `-5310.5999999999995` where the shortest is `-5310.599999999999`). Both
/// read back as the same double, but a client comparing text would see the
/// difference, so this is a Grisu2 of its own, step for step the algorithm
/// of Loitsch's paper as fpconv implements it (the same 87 cached powers of
/// ten, the same digit generation and rounding), not `std::to_chars`.
/// redis_double_text_unit_test pins it against replies recorded from Redis
/// 7.4.
///
/// Infinity prints as `inf` / `-inf` and negative zero as `-0`; NaN never reaches here (Redis
/// refuses NaN scores, and `ZINCRBY` refuses a NaN result).

#include <array>
#include <bit>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <algorithm>
#include <string>

namespace kythira {

namespace redis_double_text_detail {

struct diy_fp {
    std::uint64_t frac;
    int exp;
};

/// 10^k for k = -348, -340, ..., 340: the 64-bit significand rounded to
/// nearest and its binary exponent (value = frac * 2^exp). Computed exactly
/// from big rationals; the same table as Grisu's reference code.
inline constexpr std::array<diy_fp, 87> k_powers{{
    {0xfa8fd5a0081c0288ULL, -1220},  // 1e-348
    {0xbaaee17fa23ebf76ULL, -1193},  // 1e-340
    {0x8b16fb203055ac76ULL, -1166},  // 1e-332
    {0xcf42894a5dce35eaULL, -1140},  // 1e-324
    {0x9a6bb0aa55653b2dULL, -1113},  // 1e-316
    {0xe61acf033d1a45dfULL, -1087},  // 1e-308
    {0xab70fe17c79ac6caULL, -1060},  // 1e-300
    {0xff77b1fcbebcdc4fULL, -1034},  // 1e-292
    {0xbe5691ef416bd60cULL, -1007},  // 1e-284
    {0x8dd01fad907ffc3cULL, -980},   // 1e-276
    {0xd3515c2831559a83ULL, -954},   // 1e-268
    {0x9d71ac8fada6c9b5ULL, -927},   // 1e-260
    {0xea9c227723ee8bcbULL, -901},   // 1e-252
    {0xaecc49914078536dULL, -874},   // 1e-244
    {0x823c12795db6ce57ULL, -847},   // 1e-236
    {0xc21094364dfb5637ULL, -821},   // 1e-228
    {0x9096ea6f3848984fULL, -794},   // 1e-220
    {0xd77485cb25823ac7ULL, -768},   // 1e-212
    {0xa086cfcd97bf97f4ULL, -741},   // 1e-204
    {0xef340a98172aace5ULL, -715},   // 1e-196
    {0xb23867fb2a35b28eULL, -688},   // 1e-188
    {0x84c8d4dfd2c63f3bULL, -661},   // 1e-180
    {0xc5dd44271ad3cdbaULL, -635},   // 1e-172
    {0x936b9fcebb25c996ULL, -608},   // 1e-164
    {0xdbac6c247d62a584ULL, -582},   // 1e-156
    {0xa3ab66580d5fdaf6ULL, -555},   // 1e-148
    {0xf3e2f893dec3f126ULL, -529},   // 1e-140
    {0xb5b5ada8aaff80b8ULL, -502},   // 1e-132
    {0x87625f056c7c4a8bULL, -475},   // 1e-124
    {0xc9bcff6034c13053ULL, -449},   // 1e-116
    {0x964e858c91ba2655ULL, -422},   // 1e-108
    {0xdff9772470297ebdULL, -396},   // 1e-100
    {0xa6dfbd9fb8e5b88fULL, -369},   // 1e-92
    {0xf8a95fcf88747d94ULL, -343},   // 1e-84
    {0xb94470938fa89bcfULL, -316},   // 1e-76
    {0x8a08f0f8bf0f156bULL, -289},   // 1e-68
    {0xcdb02555653131b6ULL, -263},   // 1e-60
    {0x993fe2c6d07b7facULL, -236},   // 1e-52
    {0xe45c10c42a2b3b06ULL, -210},   // 1e-44
    {0xaa242499697392d3ULL, -183},   // 1e-36
    {0xfd87b5f28300ca0eULL, -157},   // 1e-28
    {0xbce5086492111aebULL, -130},   // 1e-20
    {0x8cbccc096f5088ccULL, -103},   // 1e-12
    {0xd1b71758e219652cULL, -77},    // 1e-4
    {0x9c40000000000000ULL, -50},    // 1e4
    {0xe8d4a51000000000ULL, -24},    // 1e12
    {0xad78ebc5ac620000ULL, 3},      // 1e20
    {0x813f3978f8940984ULL, 30},     // 1e28
    {0xc097ce7bc90715b3ULL, 56},     // 1e36
    {0x8f7e32ce7bea5c70ULL, 83},     // 1e44
    {0xd5d238a4abe98068ULL, 109},    // 1e52
    {0x9f4f2726179a2245ULL, 136},    // 1e60
    {0xed63a231d4c4fb27ULL, 162},    // 1e68
    {0xb0de65388cc8ada8ULL, 189},    // 1e76
    {0x83c7088e1aab65dbULL, 216},    // 1e84
    {0xc45d1df942711d9aULL, 242},    // 1e92
    {0x924d692ca61be758ULL, 269},    // 1e100
    {0xda01ee641a708deaULL, 295},    // 1e108
    {0xa26da3999aef774aULL, 322},    // 1e116
    {0xf209787bb47d6b85ULL, 348},    // 1e124
    {0xb454e4a179dd1877ULL, 375},    // 1e132
    {0x865b86925b9bc5c2ULL, 402},    // 1e140
    {0xc83553c5c8965d3dULL, 428},    // 1e148
    {0x952ab45cfa97a0b3ULL, 455},    // 1e156
    {0xde469fbd99a05fe3ULL, 481},    // 1e164
    {0xa59bc234db398c25ULL, 508},    // 1e172
    {0xf6c69a72a3989f5cULL, 534},    // 1e180
    {0xb7dcbf5354e9beceULL, 561},    // 1e188
    {0x88fcf317f22241e2ULL, 588},    // 1e196
    {0xcc20ce9bd35c78a5ULL, 614},    // 1e204
    {0x98165af37b2153dfULL, 641},    // 1e212
    {0xe2a0b5dc971f303aULL, 667},    // 1e220
    {0xa8d9d1535ce3b396ULL, 694},    // 1e228
    {0xfb9b7cd9a4a7443cULL, 720},    // 1e236
    {0xbb764c4ca7a44410ULL, 747},    // 1e244
    {0x8bab8eefb6409c1aULL, 774},    // 1e252
    {0xd01fef10a657842cULL, 800},    // 1e260
    {0x9b10a4e5e9913129ULL, 827},    // 1e268
    {0xe7109bfba19c0c9dULL, 853},    // 1e276
    {0xac2820d9623bf429ULL, 880},    // 1e284
    {0x80444b5e7aa7cf85ULL, 907},    // 1e292
    {0xbf21e44003acdd2dULL, 933},    // 1e300
    {0x8e679c2f5e44ff8fULL, 960},    // 1e308
    {0xd433179d9c8cb841ULL, 986},    // 1e316
    {0x9e19db92b4e31ba9ULL, 1013},   // 1e324
    {0xeb96bf6ebadf77d9ULL, 1039},   // 1e332
    {0xaf87023b9bf0ee6bULL, 1066},   // 1e340
}};

inline constexpr int k_first_power = -348;
inline constexpr int k_power_step = 8;
inline constexpr int k_exp_min = -60;
inline constexpr int k_exp_max = -32;
inline constexpr std::uint64_t k_hidden_bit = 0x0010000000000000ULL;
inline constexpr std::uint64_t k_frac_mask = 0x000FFFFFFFFFFFFFULL;
inline constexpr std::uint64_t k_exp_mask = 0x7FF0000000000000ULL;
inline constexpr int k_exp_bias = 1023 + 52;

inline constexpr std::array<std::uint64_t, 20> k_tens{
    10000000000000000000ULL,
    1000000000000000000ULL,
    100000000000000000ULL,
    10000000000000000ULL,
    1000000000000000ULL,
    100000000000000ULL,
    10000000000000ULL,
    1000000000000ULL,
    100000000000ULL,
    10000000000ULL,
    1000000000ULL,
    100000000ULL,
    10000000ULL,
    1000000ULL,
    100000ULL,
    10000ULL,
    1000ULL,
    100ULL,
    10ULL,
    1ULL,
};

[[nodiscard]] inline auto build(double d) noexcept -> diy_fp {
    const auto bits = std::bit_cast<std::uint64_t>(d);
    diy_fp fp{bits & k_frac_mask, static_cast<int>((bits & k_exp_mask) >> 52U)};
    if (fp.exp != 0) {
        fp.frac += k_hidden_bit;
        fp.exp -= k_exp_bias;
    } else {
        fp.exp = -k_exp_bias + 1;
    }
    return fp;
}

inline auto normalize(diy_fp& fp) noexcept -> void {
    while ((fp.frac & k_hidden_bit) == 0) {
        fp.frac <<= 1U;
        fp.exp--;
    }
    constexpr int shift = 64 - 52 - 1;
    fp.frac <<= static_cast<unsigned>(shift);
    fp.exp -= shift;
}

inline auto boundaries(const diy_fp& fp, diy_fp& lower, diy_fp& upper) noexcept -> void {
    upper.frac = (fp.frac << 1U) + 1;
    upper.exp = fp.exp - 1;
    while ((upper.frac & (k_hidden_bit << 1U)) == 0) {
        upper.frac <<= 1U;
        upper.exp--;
    }
    constexpr int u_shift = 64 - 52 - 2;
    upper.frac <<= static_cast<unsigned>(u_shift);
    upper.exp -= u_shift;
    const unsigned l_shift = fp.frac == k_hidden_bit ? 2U : 1U;
    lower.frac = (fp.frac << l_shift) - 1;
    lower.exp = fp.exp - static_cast<int>(l_shift);
    lower.frac <<= static_cast<unsigned>(lower.exp - upper.exp);
    lower.exp = upper.exp;
}

[[nodiscard]] inline auto multiply(const diy_fp& a, const diy_fp& b) noexcept -> diy_fp {
    constexpr std::uint64_t lomask = 0x00000000FFFFFFFFULL;
    const std::uint64_t ah_bl = (a.frac >> 32U) * (b.frac & lomask);
    const std::uint64_t al_bh = (a.frac & lomask) * (b.frac >> 32U);
    const std::uint64_t al_bl = (a.frac & lomask) * (b.frac & lomask);
    const std::uint64_t ah_bh = (a.frac >> 32U) * (b.frac >> 32U);
    std::uint64_t tmp = (ah_bl & lomask) + (al_bh & lomask) + (al_bl >> 32U);
    tmp += 1ULL << 31U;  // round up
    return {ah_bh + (ah_bl >> 32U) + (al_bh >> 32U) + (tmp >> 32U), a.exp + b.exp + 64};
}

[[nodiscard]] inline auto cached_power(int exp, int& k) noexcept -> diy_fp {
    constexpr double one_log_ten = 0.30102999566398114;
    const int approx = static_cast<int>(-(exp + 87) * one_log_ten);
    int idx = (approx - k_first_power) / k_power_step;
    while (true) {
        const int current = exp + k_powers[static_cast<std::size_t>(idx)].exp + 64;
        if (current < k_exp_min) {
            ++idx;
            continue;
        }
        if (current > k_exp_max) {
            --idx;
            continue;
        }
        k = k_first_power + idx * k_power_step;
        return k_powers[static_cast<std::size_t>(idx)];
    }
}

inline auto round_digit(char* digits, int ndigits, std::uint64_t delta, std::uint64_t rem,
                        std::uint64_t kappa, std::uint64_t frac) noexcept -> void {
    while (rem < frac && delta - rem >= kappa &&
           (rem + kappa < frac || frac - rem > rem + kappa - frac)) {
        digits[ndigits - 1]--;
        rem += kappa;
    }
}

[[nodiscard]] inline auto generate(const diy_fp& fp, const diy_fp& upper, const diy_fp& lower,
                                   char* digits, int& K) noexcept -> int {
    const std::uint64_t wfrac = upper.frac - fp.frac;
    std::uint64_t delta = upper.frac - lower.frac;
    const auto shift = static_cast<unsigned>(-upper.exp);
    const std::uint64_t one = 1ULL << shift;
    std::uint64_t part1 = upper.frac >> shift;
    std::uint64_t part2 = upper.frac & (one - 1);
    int idx = 0;
    int kappa = 10;
    for (std::size_t d = 10; kappa > 0; ++d) {
        const std::uint64_t div = k_tens[d];
        const auto digit = static_cast<unsigned>(part1 / div);
        if (digit != 0 || idx != 0) {
            digits[idx++] = static_cast<char>(digit + '0');
        }
        part1 -= digit * div;
        kappa--;
        const std::uint64_t tmp = (part1 << shift) + part2;
        if (tmp <= delta) {
            K += kappa;
            round_digit(digits, idx, delta, tmp, div << shift, wfrac);
            return idx;
        }
    }
    std::size_t unit = 18;
    while (true) {
        part2 *= 10;
        delta *= 10;
        kappa--;
        const auto digit = static_cast<unsigned>(part2 >> shift);
        if (digit != 0 || idx != 0) {
            digits[idx++] = static_cast<char>(digit + '0');
        }
        part2 &= one - 1;
        if (part2 < delta) {
            K += kappa;
            round_digit(digits, idx, delta, part2, one, wfrac * k_tens[unit]);
            return idx;
        }
        unit--;
    }
}

/// Grisu2's digits of `d` (finite, nonzero; sign ignored) and `K`, with
/// |d| ~ digits * 10^K.
[[nodiscard]] inline auto grisu2(double d, char* digits, int& K) noexcept -> int {
    diy_fp w = build(d);
    diy_fp lower{};
    diy_fp upper{};
    boundaries(w, lower, upper);
    normalize(w);
    int k = 0;
    const diy_fp cp = cached_power(upper.exp, k);
    w = multiply(w, cp);
    upper = multiply(upper, cp);
    lower = multiply(lower, cp);
    lower.frac++;
    upper.frac--;
    K = -k;
    return generate(w, upper, lower, digits, K);
}

/// fpconv's layout of `digits` * 10^K.
[[nodiscard]] inline auto emit(const char* digits, int ndigits, int K, bool neg) -> std::string {
    std::string out;
    const int exp = std::abs(K + ndigits - 1);
    if (K >= 0 && exp < ndigits + 7) {
        out.append(digits, static_cast<std::size_t>(ndigits));
        out.append(static_cast<std::size_t>(K), '0');
        return out;
    }
    if (K < 0 && (K > -7 || exp < 4)) {
        const int offset = ndigits - std::abs(K);
        if (offset <= 0) {
            out = "0.";
            out.append(static_cast<std::size_t>(-offset), '0');
            out.append(digits, static_cast<std::size_t>(ndigits));
        } else {
            out.append(digits, static_cast<std::size_t>(offset));
            out.push_back('.');
            out.append(digits + offset, static_cast<std::size_t>(ndigits - offset));
        }
        return out;
    }
    const int shown = std::min(ndigits, 18 - (neg ? 1 : 0));
    out.push_back(digits[0]);
    if (shown > 1) {
        out.push_back('.');
        out.append(digits + 1, static_cast<std::size_t>(shown - 1));
    }
    out.push_back('e');
    out.push_back(K + ndigits - 1 < 0 ? '-' : '+');
    out += std::to_string(exp);
    return out;
}

}  // namespace redis_double_text_detail

/// `d` as Redis's `d2string` prints it (see the file comment). `d` is not
/// NaN.
[[nodiscard]] inline auto redis_double_text(double d) -> std::string {
    if (std::isinf(d)) {
        return d > 0 ? "inf" : "-inf";
    }
    if (d == 0) {
        // A negative zero keeps its sign, as d2string prints it.
        return std::signbit(d) ? "-0" : "0";
    }
    constexpr double limit = static_cast<double>(INT64_MAX / 2);
    if (d >= -limit && d <= limit) {
        const auto ll = static_cast<long long>(d);
        if (static_cast<double>(ll) == d) {
            return std::to_string(ll);
        }
    }
    // Not integral here, so never zero.
    const bool neg = std::signbit(d);
    std::array<char, 24> digits{};
    int K = 0;
    const int n = redis_double_text_detail::grisu2(d, digits.data(), K);
    auto text = redis_double_text_detail::emit(digits.data(), n, K, neg);
    return neg ? "-" + text : text;
}

}  // namespace kythira
