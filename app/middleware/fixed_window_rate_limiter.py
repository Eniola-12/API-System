import time
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from app.core.redis_client import redis_client

# ─────────────────────────────────────────────────────────────
# COMPARISON INSTRUMENT: fixed-window counting, NOT the production
# limiter. Exists purely to be A/B tested against AdaptiveRateLimiter
# (sliding window) so Scenario 3 (DoSAttacker + LegitimateUserDuringDoS)
# can be rerun against both and produce real numbers for the
# fixed-window-vs-sliding-window architectural comparison.
#
# Every knob (BASE_LIMIT, WINDOW_SECONDS, EXCLUDED_PATHS, adaptive
# threshold reduction, logging via app.state.log_db) is identical to
# AdaptiveRateLimiter on purpose — the ONLY variable that changes
# between the two classes is the windowing algorithm itself:
#   AdaptiveRateLimiter    -> Redis ZSET, trailing N-second window
#   FixedWindowRateLimiter -> Redis INCR/EXPIRE, clock-aligned window
# Keeping everything else identical is what makes a before/after
# comparison of the two runs mean anything.
# ─────────────────────────────────────────────────────────────
WINDOW_SECONDS = 60
BASE_LIMIT = 100

EXCLUDED_PATHS = [
    "/auth/register",
    "/auth/login",
    "/auth/refresh",
    "/health",
    "/docs",
    "/redoc",
    "/openapi.json",
    "/dashboard",
]


class FixedWindowRateLimiter(BaseHTTPMiddleware):
    """
    Fixed-Window Rate Limiting Middleware with Request Logging.

    WHY THIS EXISTS:
    AdaptiveRateLimiter (app/middleware/rate_limiter.py) implements a
    sliding window. This class implements the classic fixed-window
    alternative so the two can be run back-to-back against the same
    DoS scenario and compared on real traffic, not just described.

    THE FIXED-WINDOW ALGORITHM:
    Instead of tracking individual request timestamps in a sorted set,
    this keeps a single integer counter per user that resets on a
    clock-aligned boundary:
      - First request in a window: Redis INCR creates the key at 1,
        and EXPIRE is set for WINDOW_SECONDS. The window "starts"
        at this moment and lasts exactly WINDOW_SECONDS.
      - Every subsequent request in that window: INCR bumps the
        counter. Once it exceeds BASE_LIMIT (or the adaptive
        threshold), further requests are rejected with 429 until
        the key expires and the next request starts a fresh window.

    THE KNOWN WEAKNESS (this is what the comparison is meant to show):
    Because the window boundary is fixed to "WINDOW_SECONDS after the
    first request that created the key" rather than "the trailing
    WINDOW_SECONDS from right now", a client can send up to
    `limit` requests right before the key expires, then immediately
    send another `limit` requests the instant it does. Both bursts are
    individually within limit, but the two bursts can land within
    milliseconds of each other in real time — up to 2x the intended
    rate gets through around that boundary. AdaptiveRateLimiter's
    sliding window has no such boundary to exploit, at the cost of
    more expensive per-request Redis operations.
    """

    async def dispatch(self, request: Request, call_next):

        start_time = time.time()

        is_excluded = any(
            request.url.path.startswith(p) for p in EXCLUDED_PATHS
        )

        if is_excluded:
            response = await call_next(request)
            await self._log_request(request, response.status_code, start_time)
            return response

        user_id = getattr(request.state, "user_id", None)
        if user_id is None:
            user_id = request.client.host

        endpoint = request.url.path

        # ── Fixed window counting ─────────────────────────────────
        # Single INCR does the whole "count requests in this window"
        # job that ZSET's zremrangebyscore + zcard did in the sliding
        # window version. On the very first request in a fresh window,
        # Redis creates the key at 1 and we attach the expiry that
        # defines when this window ends.
        key = f"fixedratelimit:{user_id}"
        count = await redis_client.incr(key)
        if count == 1:
            await redis_client.expire(key, WINDOW_SECONDS)

        # Adaptive threshold — identical mechanism to AdaptiveRateLimiter,
        # kept so this isn't also a variable in the comparison.
        threshold_key = f"threshold:{user_id}"
        stored_threshold = await redis_client.get(threshold_key)
        adaptive_limit = int(stored_threshold) if stored_threshold else BASE_LIMIT

        # ── Check if limit exceeded ───────────────────────────────
        # count already includes the current request (INCR happened
        # above), so the comparison is count > adaptive_limit, not
        # >=, to keep exactly `adaptive_limit` requests getting
        # through per window — same semantics as the sliding window
        # version's `request_count >= adaptive_limit` check, which
        # runs BEFORE that version adds the current request.
        if count > adaptive_limit:

            try:
                async with request.app.state.log_db.acquire() as conn:
                    await conn.execute(
                        """
                        INSERT INTO rate_limit_violations
                        (user_id, ip_address, endpoint, limit_type)
                        VALUES ($1, $2, $3, $4)
                        """,
                        int(user_id) if str(user_id).isdigit() else None,
                        request.client.host,
                        endpoint,
                        "per_minute_fixed_window"
                    )
            except Exception:
                pass

            if count >= adaptive_limit * 2:
                new_threshold = max(adaptive_limit // 2, 10)
                await redis_client.setex(
                    threshold_key, 300, str(new_threshold)
                )

            await self._log_request(request, 429, start_time)

            # TTL on the key IS the time until this window resets —
            # this is the boundary an attacker could try to time
            # against, unlike the sliding window's rolling Retry-After.
            retry_after = await redis_client.ttl(key)
            retry_after = retry_after if retry_after and retry_after > 0 else WINDOW_SECONDS

            return JSONResponse(
                status_code=429,
                headers={
                    "Retry-After": str(retry_after),
                    "X-RateLimit-Limit": str(adaptive_limit),
                    "X-RateLimit-Remaining": "0",
                },
                content={
                    "detail": f"Rate limit exceeded. {count} requests "
                              f"in current fixed window. "
                              f"Limit: {adaptive_limit}/min.",
                    "retry_after_seconds": retry_after
                }
            )

        # ── Pass to route function ────────────────────────────────
        response = await call_next(request)

        await self._log_request(request, response.status_code, start_time)

        remaining = max(adaptive_limit - count, 0)
        response.headers["X-RateLimit-Limit"] = str(adaptive_limit)
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        response.headers["X-RateLimit-Window"] = f"{WINDOW_SECONDS}s (fixed)"

        return response

    async def _log_request(
        self,
        request: Request,
        status_code: int,
        start_time: float
    ):
        """
        Identical to AdaptiveRateLimiter._log_request(): logs to
        request_logs via app.state.log_db (the dedicated pool, not
        app.state.db), so the log_db-separation fix applies here too
        and this comparison run can't reproduce the earlier deadlock.
        """
        response_time_ms = round((time.time() - start_time) * 1000, 2)

        user_id = getattr(request.state, "user_id", None)

        try:
            async with request.app.state.log_db.acquire() as conn:
                await conn.execute(
                    """
                    INSERT INTO request_logs
                    (user_id, endpoint, method, status_code,
                     ip_address, response_time_ms)
                    VALUES ($1, $2, $3, $4, $5, $6)
                    """,
                    int(user_id) if user_id and str(user_id).isdigit()
                    else None,
                    str(request.url.path),
                    str(request.method),
                    int(status_code),
                    str(request.client.host),
                    response_time_ms
                )
        except Exception as e:
            print(f"WARNING: Request logging failed: {e}")
