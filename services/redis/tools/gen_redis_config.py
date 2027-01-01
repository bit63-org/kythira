#!/usr/bin/env python3
# Copyright (c) 2027 Clark Rawlins
# SPDX-License-Identifier: Apache-2.0

"""Generate redis_config_params.hpp from redis_config_params.yaml.

The parameter table of CONFIG GET|SET (.kiro/specs/
redis-general-data-types/ task 45, design Component 21). The YAML is a
flat subset: a `params:` list of maps whose values are scalars, "quoted
strings" (with \\\\ and \\" escapes) or [a, b] flow lists.

Usage:
    gen_redis_config.py redis_config_params.yaml redis_config_params.hpp
    gen_redis_config.py redis_config_params.yaml redis_config_params.hpp --check
"""

import sys

TYPES = ("bool", "int", "memory", "percent", "octal", "enum", "string")
CLASSES = ("mapped", "emulated", "inert")
FLAGS = ("immutable", "sensitive", "hidden", "multi-arg", "protected", "debug", "deny-loading")
KEYS = {"name", "alias", "type", "min", "max", "values", "multi", "default", "flags", "class",
        "set", "kythira"}


class ConfigError(Exception):
    pass


def unquote(text, where):
    if not text.endswith('"') or len(text) < 2:
        raise ConfigError(f"{where}: unterminated string")
    out, i, body = [], 0, text[1:-1]
    while i < len(body):
        c = body[i]
        if c == "\\":
            if i + 1 >= len(body) or body[i + 1] not in '\\"':
                raise ConfigError(f"{where}: bad escape")
            out.append(body[i + 1])
            i += 2
            continue
        if c == '"':
            raise ConfigError(f"{where}: stray quote")
        out.append(c)
        i += 1
    return "".join(out)


def value(text, where):
    text = text.strip()
    if text.startswith('"'):
        return unquote(text, where)
    if text.startswith("["):
        if not text.endswith("]"):
            raise ConfigError(f"{where}: unterminated list")
        inner = text[1:-1].strip()
        return [] if not inner else [v.strip() for v in inner.split(",")]
    return text


def parse(text):
    params, cur, in_list = [], None, False
    for n, raw in enumerate(text.splitlines(), 1):
        where = f"line {n}"
        line = raw.rstrip()
        if not line or line.lstrip().startswith("#"):
            continue
        if line == "params:":
            in_list = True
            continue
        if not in_list:
            raise ConfigError(f"{where}: expected 'params:'")
        if line.startswith("  - "):
            cur = {}
            params.append(cur)
            line = "    " + line[4:]
        if not line.startswith("    ") or cur is None:
            raise ConfigError(f"{where}: bad indentation")
        key, sep, rest = line.strip().partition(":")
        if not sep or key not in KEYS:
            raise ConfigError(f"{where}: unknown key {key!r}")
        if key in cur:
            raise ConfigError(f"{where}: duplicate key {key!r}")
        cur[key] = value(rest, where)
    return params


def validate(params):
    seen = set()
    for p in params:
        name = p.get("name")
        where = f"param {name!r}"
        for k in ("name", "type", "default", "class"):
            if k not in p:
                raise ConfigError(f"{where}: missing {k}")
        for n in [name] + ([p["alias"]] if "alias" in p else []):
            if n in seen:
                raise ConfigError(f"{where}: name {n!r} used twice")
            seen.add(n)
        if p["type"] not in TYPES:
            raise ConfigError(f"{where}: type {p['type']!r}")
        if p["class"] not in CLASSES:
            raise ConfigError(f"{where}: class {p['class']!r}")
        for f in p.get("flags", []):
            if f not in FLAGS:
                raise ConfigError(f"{where}: flag {f!r}")
        if p["type"] in ("int", "memory", "percent", "octal"):
            lo, hi = int(p.get("min", "x")), int(p.get("max", "x"))
            if lo > hi or lo < -(2**63) or hi >= 2**64:
                raise ConfigError(f"{where}: bounds")
        if p["type"] == "enum" and not p.get("values"):
            raise ConfigError(f"{where}: enum without values")
        if p.get("set", "yes") not in ("yes", "no") or p.get("multi", "no") not in ("yes", "no"):
            raise ConfigError(f"{where}: set/multi must be yes or no")


def cstr(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"') + '"'


def render(params):
    rows = []
    for p in params:
        flags = " | ".join("redis_config_flag::" + f.replace("-", "_").replace("protected", "protected_")
                           for f in p.get("flags", [])) or "0"
        numeric = p["type"] in ("int", "memory", "percent", "octal")
        lo = int(p["min"]) if numeric else 0
        hi = int(p["max"]) if numeric else 0
        rows.append(
            "    {" + ", ".join([
                cstr(p["name"]), cstr(p.get("alias", "")),
                "redis_config_type::" + {"bool": "boolean", "int": "integer", "enum": "enumeration"}
                .get(p["type"], p["type"]),
                f"{lo}LL" if lo != -(2**63) else "std::numeric_limits<std::int64_t>::min()",
                f"{hi}ULL",
                cstr(" ".join(p.get("values", []))),
                "true" if p.get("multi") == "yes" else "false",
                cstr(p["default"]), flags,
                "redis_config_class::" + p["class"],
                "false" if p.get("set") == "no" else "true",
                cstr(p.get("kythira", "")),
            ]) + "},")
    return f"""// Copyright (c) 2027 Clark Rawlins
// SPDX-License-Identifier: Apache-2.0

// GENERATED by services/redis/tools/gen_redis_config.py from
// services/redis/tools/redis_config_params.yaml. Do not edit; regenerate.
#pragma once

#include <kythira/redis/redis_config_types.hpp>

#include <array>
#include <cstdint>
#include <limits>

namespace kythira {{

// clang-format off
inline constexpr std::array<redis_config_param, {len(params)}> k_redis_config_params{{{{
{chr(10).join(rows)}
}}}};
// clang-format on

}}  // namespace kythira
"""


def main(argv):
    check = "--check" in argv[1:]
    args = [a for a in argv[1:] if a != "--check"]
    if len(args) != 2:
        sys.stderr.write(__doc__)
        return 2
    with open(args[0], encoding="utf-8") as f:
        params = parse(f.read())
    validate(params)
    out = render(params)
    if check:
        with open(args[1], encoding="utf-8") as f:
            if f.read() != out:
                sys.stderr.write(f"{args[1]} is stale: run gen_redis_config.py\n")
                return 1
        return 0
    with open(args[1], "w", encoding="utf-8") as f:
        f.write(out)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
