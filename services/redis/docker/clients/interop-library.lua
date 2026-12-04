#!lua name=kythira_interop
-- Copyright (c) 2026 Clark Rawlins
-- SPDX-License-Identifier: Apache-2.0

-- The function library phase2_check.py loads with FUNCTION LOAD on every
-- endpoint it checks (.kiro/specs/redis-general-data-types/ Requirement
-- 36.2): the same library against ElastiCache, MemoryDB and Kythira, so the
-- FCALL answers can be compared line by line. The first line must stay the
-- library's shebang; FUNCTION LOAD reads its name from there.

local function kv_set(keys, args)
    redis.call('SET', keys[1], args[1])
    return redis.call('GET', keys[1])
end

local function kv_get(keys, args)
    return redis.call('GET', keys[1])
end

local function counter(keys, args)
    return redis.call('INCRBY', keys[1], tonumber(args[1]))
end

local function hash_fill(keys, args)
    for i = 1, #args, 2 do
        redis.call('HSET', keys[1], args[i], args[i + 1])
    end
    return redis.call('HLEN', keys[1])
end

-- Lua to RESP conversion: floats truncate, true is 1, false is nil, and
-- the array stops at the first nil.
local function conversions(keys, args)
    return {1, 'two', 3.99, true, false, 'after-false'}
end

local function fails(keys, args)
    return redis.error_reply('INTEROP deliberate failure')
end

local function wrong_type(keys, args)
    redis.call('SET', keys[1], 'plain')
    return redis.call('LPUSH', keys[1], 'x')
end

redis.register_function('kv_set', kv_set)
redis.register_function{function_name = 'kv_get', callback = kv_get, flags = {'no-writes'}}
redis.register_function('counter', counter)
redis.register_function('hash_fill', hash_fill)
redis.register_function{function_name = 'conversions', callback = conversions,
                        flags = {'no-writes'}}
redis.register_function('fails', fails)
redis.register_function('wrong_type', wrong_type)
