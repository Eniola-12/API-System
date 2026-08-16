import redis.asyncio as aioredis
from app.core.config import REDIS_HOST, REDIS_PORT, REDIS_PASSWORD

# ─────────────────────────────────────────────
# WHY A MODULE-LEVEL CLIENT?
#
# Your current config.py creates a new Redis client
# inside get_redis() every time it's called.
# That's inefficient — creating a client object on every
# request wastes memory and time.
#
# The correct pattern is ONE persistent client created
# when the module is first imported, then reused forever.
# This is called the "singleton" pattern.
#
# Redis connections are cheap to share because the client
# manages its own internal connection pool automatically.
# ─────────────────────────────────────────────

# Build the Redis URL conditionally.
# Memurai (your local Redis) has NO password by default.
# If REDIS_PASSWORD is set in .env, we include it.
# If not, we use a simple unauthenticated URL.
# This prevents a broken URL like "redis://None:None@localhost:6379/0"
if REDIS_PASSWORD:
    REDIS_URL = f"redis://:{REDIS_PASSWORD}@{REDIS_HOST}:{REDIS_PORT}/0"
else:
    # Clean URL for Memurai with no authentication
    REDIS_URL = f"redis://{REDIS_HOST}:{REDIS_PORT}/0"

# Create the single shared Redis client.
# decode_responses=True means Redis returns Python strings ("hello")
# instead of raw bytes (b"hello") — much easier to work with.
# The /0 at the end of the URL means we're using Redis database 0
# (Redis supports 16 databases numbered 0-15; we use the default)
redis_client = aioredis.from_url(
    REDIS_URL,
    decode_responses=True,
    encoding="utf-8",
)


# ─────────────────────────────────────────────
# FASTAPI DEPENDENCY
# Inject this into any route that needs Redis directly.
#
# Usage in a route:
#   from app.core.redis_client import get_redis
#   async def my_route(redis=Depends(get_redis)):
#       await redis.set("key", "value")
# ─────────────────────────────────────────────
async def get_redis():
    return redis_client


# ─────────────────────────────────────────────
# TOKEN BLACKLIST HELPERS
#
# These two functions are the core of your logout security.
# When a user logs out, their token is blacklisted here.
# When any request comes in, we check here before trusting the token.
# ─────────────────────────────────────────────
async def blacklist_token(token: str, expires_in_seconds: int):
    """
    Adds a JWT token to the Redis blacklist on logout.

    Args:
        token: The JWT string to blacklist
        expires_in_seconds: How many seconds until the token
                            would naturally expire anyway.
                            We set this as the Redis TTL (Time To Live)
                            so Redis automatically deletes the entry
                            when it's no longer relevant.

    Example:
        If a token has 300 seconds left before it expires naturally,
        we store it with TTL=300. After 300 seconds Redis deletes it
        automatically — no cleanup needed.

    Redis key format: "blacklist:<token>"
    Redis value: "1" (just a flag, the value doesn't matter)
    """

    key = f"blacklist:{token}"
    await redis_client.setex(key, expires_in_seconds, "1")
    # setex = SET with EXpiry
    # It sets the key AND the expiry time in one atomic operation


async def is_token_blacklisted(token: str) -> bool:
    """
    Checks whether a JWT token has been blacklisted (i.e. logged out).

    Returns:
        True  → token is blacklisted, REJECT the request
        False → token is clean, proceed normally

    Called by: JWT middleware on every authenticated request
    """
    key = f"blacklist:{token}"
    result = await redis_client.exists(key)
    # exists() returns 1 if the key exists, 0 if it doesn't
    return result == 1


# ─────────────────────────────────────────────
# RATE LIMIT HELPERS
#
# These implement the "sliding window" counter pattern.
# For each user/IP, we keep a counter in Redis that tracks
# how many requests they've made in the current time window.
#
# Redis is perfect for this because:
# 1. It's in-memory → microsecond read/write speed
# 2. Keys can auto-expire → no manual cleanup needed
# 3. INCR is atomic → no race conditions under concurrent requests
# ─────────────────────────────────────────────
async def increment_request_count(identifier: str, window_seconds: int) -> int:
    """
    Increments and returns the request count for a user/IP.

    Args:
        identifier: A unique string identifying who made the request.
                    Usually: "ratelimit:user:<user_id>" or "ratelimit:ip:<ip_address>"
        window_seconds: How long the window lasts (e.g. 60 for per-minute limiting)

    Returns:
        The new request count after incrementing.
        The caller compares this against the limit to decide whether to block.

    How it works:
        First request  → key doesn't exist, INCR creates it as 0 then adds 1 → returns 1
        Second request → key exists with value 1, INCR adds 1 → returns 2
        ...and so on until the key expires after window_seconds
    """
    key = f"ratelimit:{identifier}"

    # INCR atomically increments the value by 1 and returns the new value.
    # "Atomically" means even if 100 requests come in simultaneously,
    # each one gets a unique count — no two requests get the same number.
    count = await redis_client.incr(key)

    # On the FIRST request (count == 1), set the expiry.
    # We only set it on the first request because calling EXPIRE
    # on every request would reset the window timer each time,
    # which defeats the purpose of a sliding window.
    if count == 1:
        await redis_client.expire(key, window_seconds)

    return count


async def get_request_count(identifier: str) -> int:
    """
    Returns the current request count without incrementing.
    Useful for checking remaining quota without consuming it.

    Returns 0 if no requests have been made yet (key doesn't exist).
    """
    key = f"ratelimit:{identifier}"
    count = await redis_client.get(key)
    # Redis returns None if key doesn't exist, so we default to 0
    return int(count) if count else 0