package redis

import goredis "github.com/redis/go-redis/v9"

// createScript writes the session blob, user set member, and public-id index
// atomically. Returns 1 on success and 0 if the public-id key already exists.
var createScript = goredis.NewScript(`
if redis.call('EXISTS', KEYS[3]) == 1 then
  return 0
end
redis.call('SET', KEYS[1], ARGV[1])
redis.call('SET', KEYS[3], ARGV[2])
redis.call('SADD', KEYS[2], ARGV[2])
local ttl = tonumber(ARGV[3])
if ttl and ttl > 0 then
  redis.call('PEXPIRE', KEYS[1], ttl)
  redis.call('PEXPIRE', KEYS[3], ttl)
end
return 1
`)

// deleteScript removes a session and its indexes. Missing keys succeed.
var deleteScript = goredis.NewScript(`
local raw = redis.call('GET', KEYS[1])
if not raw then
  return 0
end
local rec = cjson.decode(raw)
redis.call('DEL', KEYS[1])
if rec.public_id and rec.public_id ~= '' then
  redis.call('DEL', ARGV[1] .. ':public:' .. rec.public_id)
end
if rec.account_id and rec.user_id then
  redis.call('SREM', ARGV[1] .. ':user:' .. rec.account_id .. ':' .. rec.user_id, ARGV[2])
end
return 1
`)

// revokeByPublicScript deletes the session pointed to by the public-id index
// only when account and user match. Cross-user ids are left untouched.
var revokeByPublicScript = goredis.NewScript(`
local hash = redis.call('GET', KEYS[1])
if not hash then
  return 0
end
local skey = ARGV[1] .. ':session:' .. hash
local raw = redis.call('GET', skey)
if not raw then
  redis.call('DEL', KEYS[1])
  return 0
end
local rec = cjson.decode(raw)
if rec.account_id ~= ARGV[2] or rec.user_id ~= ARGV[3] then
  return 0
end
redis.call('DEL', skey)
redis.call('DEL', KEYS[1])
redis.call('SREM', ARGV[1] .. ':user:' .. rec.account_id .. ':' .. rec.user_id, hash)
return 1
`)

// revokeAllScript deletes every session in a user set and the matching
// public-id indexes.
var revokeAllScript = goredis.NewScript(`
local members = redis.call('SMEMBERS', KEYS[1])
for _, hash in ipairs(members) do
  local skey = ARGV[1] .. ':session:' .. hash
  local raw = redis.call('GET', skey)
  if raw then
    local rec = cjson.decode(raw)
    redis.call('DEL', skey)
    if rec.public_id and rec.public_id ~= '' then
      redis.call('DEL', ARGV[1] .. ':public:' .. rec.public_id)
    end
  end
end
redis.call('DEL', KEYS[1])
return #members
`)

const luaDropSession = `
local function drop_session(prefix, session_key, hash, rec)
  redis.call('DEL', session_key)
  if rec.public_id and rec.public_id ~= '' then
    redis.call('DEL', prefix .. ':public:' .. rec.public_id)
  end
  if rec.account_id and rec.user_id then
    redis.call('SREM', prefix .. ':user:' .. rec.account_id .. ':' .. rec.user_id, hash)
  end
end
`

const luaTimedOut = `
local function timed_out(rec, now, idle_ms, abs_ms)
  local last = tonumber(rec.last_seen_at_ms) or 0
  local created = tonumber(rec.created_at_ms) or 0
  return (now - last) > idle_ms or (now - created) > abs_ms
end
`

const luaSaveKeepTTL = `
local function save_session(session_key, rec)
  redis.call('SET', session_key, cjson.encode(rec), 'KEEPTTL')
end
`

// compareRotationScript is one atomic EVAL of spec §10. Two connections
// cannot both promote the same pending rid.
var compareRotationScript = goredis.NewScript(luaDropSession + luaTimedOut + luaSaveKeepTTL + `
local raw = redis.call('GET', KEYS[1])
if not raw then
  return {'no_session', '0', ''}
end
local rec = cjson.decode(raw)
local now = tonumber(ARGV[4])
if timed_out(rec, now, tonumber(ARGV[5]), tonumber(ARGV[6])) then
  drop_session(ARGV[1], KEYS[1], ARGV[2], rec)
  return {'no_session', '0', ''}
end
local rid = ARGV[3]
local current = rec.current_rid or ''
local pending = rec.pending_rid or ''
local previous = rec.previous_rid or ''
local current_at = tonumber(rec.current_rid_at_ms) or 0
local previous_until = tonumber(rec.previous_rid_until_ms) or 0
if rid == current then
  if pending ~= '' then
    return {'accepted', '1', pending}
  end
  if (now - current_at) >= tonumber(ARGV[7]) then
    rec.pending_rid = ARGV[9]
    save_session(KEYS[1], rec)
    return {'accepted', '1', ARGV[9]}
  end
  return {'accepted', '0', ''}
end
if pending ~= '' and rid == pending then
  rec.previous_rid = current
  rec.previous_rid_until_ms = now + tonumber(ARGV[8])
  rec.current_rid = pending
  rec.current_rid_at_ms = now
  rec.pending_rid = nil
  save_session(KEYS[1], rec)
  return {'accepted', '0', ''}
end
if previous ~= '' and rid == previous and now <= previous_until then
  return {'accepted', '0', ''}
end
drop_session(ARGV[1], KEYS[1], ARGV[2], rec)
return {'reuse', '0', ''}
`)

// addChallengeScript appends a single-use challenge and prunes expired
// and excess values.
var addChallengeScript = goredis.NewScript(luaDropSession + luaTimedOut + luaSaveKeepTTL + `
local raw = redis.call('GET', KEYS[1])
if not raw then
  return {'no_session', ''}
end
local rec = cjson.decode(raw)
local now = tonumber(ARGV[4])
if timed_out(rec, now, tonumber(ARGV[5]), tonumber(ARGV[6])) then
  drop_session(ARGV[1], KEYS[1], ARGV[2], rec)
  return {'no_session', ''}
end
local list = rec.challenges
if type(list) ~= 'table' then
  list = {}
end
local live = {}
for _, ch in ipairs(list) do
  if now < tonumber(ch.expires_at_ms) then
    live[#live + 1] = ch
  end
end
live[#live + 1] = {value = ARGV[3], expires_at_ms = now + tonumber(ARGV[7])}
local max = tonumber(ARGV[8])
if #live > max then
  local trimmed = {}
  for i = #live - max + 1, #live do
    trimmed[#trimmed + 1] = live[i]
  end
  live = trimmed
end
rec.challenges = live
save_session(KEYS[1], rec)
return {'ok', ARGV[3]}
`)

// consumeChallengeScript removes one unused, unexpired challenge. Two
// connections cannot both consume the same value.
var consumeChallengeScript = goredis.NewScript(luaDropSession + luaTimedOut + luaSaveKeepTTL + `
local raw = redis.call('GET', KEYS[1])
if not raw then
  return {'no_session'}
end
local rec = cjson.decode(raw)
local now = tonumber(ARGV[4])
if timed_out(rec, now, tonumber(ARGV[5]), tonumber(ARGV[6])) then
  drop_session(ARGV[1], KEYS[1], ARGV[2], rec)
  return {'no_session'}
end
local want = ARGV[3]
local list = rec.challenges
if type(list) ~= 'table' then
  return {'invalid'}
end
local found = false
local expired = false
local kept = {}
for _, ch in ipairs(list) do
  if ch.value == want then
    found = true
    if now >= tonumber(ch.expires_at_ms) then
      expired = true
    end
  else
    kept[#kept + 1] = ch
  end
end
if not found then
  return {'invalid'}
end
if #kept == 0 then
  rec.challenges = nil
else
  rec.challenges = kept
end
save_session(KEYS[1], rec)
if expired then
  return {'invalid'}
end
return {'ok'}
`)

// bindDeviceScript stores the public key only when none is present.
var bindDeviceScript = goredis.NewScript(luaDropSession + luaTimedOut + luaSaveKeepTTL + `
local raw = redis.call('GET', KEYS[1])
if not raw then
  return {'no_session', ''}
end
local rec = cjson.decode(raw)
local now = tonumber(ARGV[4])
if timed_out(rec, now, tonumber(ARGV[5]), tonumber(ARGV[6])) then
  drop_session(ARGV[1], KEYS[1], ARGV[2], rec)
  return {'no_session', ''}
end
if rec.device_pubkey and rec.device_pubkey ~= '' then
  return {'present', rec.device_session_identifier or ''}
end
if ARGV[7] == rec.public_id then
  return {'retry', ''}
end
rec.device_pubkey = ARGV[3]
rec.device_bound_at_ms = now
rec.device_session_identifier = ARGV[7]
save_session(KEYS[1], rec)
return {'ok', ARGV[7]}
`)

// lastSeenScript bumps last_seen_at_ms only when it is at least ARGV[2] ms old.
var lastSeenScript = goredis.NewScript(luaSaveKeepTTL + `
local raw = redis.call('GET', KEYS[1])
if not raw then
  return {'missing'}
end
local rec = cjson.decode(raw)
local now = tonumber(ARGV[1])
local last = tonumber(rec.last_seen_at_ms) or 0
if (now - last) >= tonumber(ARGV[2]) then
  rec.last_seen_at_ms = now
  save_session(KEYS[1], rec)
  return {'updated', ARGV[1]}
end
return {'unchanged', tostring(last)}
`)
