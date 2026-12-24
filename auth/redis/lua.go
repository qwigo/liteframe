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
