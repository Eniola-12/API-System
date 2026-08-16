import time
import random
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from app.core.redis_client import redis_client

# ─────────────────────────────────────────────────────────────
# CONFIGURATION
# From Section 3.9.4 pseudocode:
# "INPUT: user_id, endpoint, window_seconds=60, base_limit=100"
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


class AdaptiveRateLimiter(BaseHTTPMiddleware):
    """
    Adaptive Sliding Window Rate Limiting Middleware with Request Logging.

    Implements two responsibilities from your project report:
    1. Algorithm AdaptiveSlidingWindowRateLimit (Section 3.9.4)
    2. Request logging to PostgreSQL (Section 3.5 Flowchart +
       Section 3.6 ER Diagram)

    WHY LOG IN THE RATE LIMITER MIDDLEWARE RATHER THAN SEPARATELY?
    The rate limiter already runs on every request and already knows:
      - who made the request (user_id from request.state)
      - what endpoint they hit (request.url.path)
      - what HTTP method they used (request.method)
      - what IP address they came from (request.client.host)

    After calling call_next(request), it also knows:
      - what status code was returned (response.status_code)
      - how long the request took (end_time - start_time)

    This makes it the perfect place to log — all information
    is already available with no extra database queries needed.
    """

    async def dispatch(self, request: Request, call_next):

        # ── Record start time for response_time_ms calculation ───
        # We record this BEFORE anything else so we capture the
        # full processing time including middleware checks.
        # time.time() returns seconds as a float — we'll convert
        # to milliseconds at the end.
        start_time = time.time()

        # ── Skip excluded paths ───────────────────────────────────
        # Auth endpoints and docs don't need rate limiting.
        # We still log them though — see logging section below.
        is_excluded = any(
            request.url.path.startswith(p) for p in EXCLUDED_PATHS
        )

        if is_excluded:
            # Pass through to route, then log
            response = await call_next(request)
            await self._log_request(request, response.status_code, start_time)
            return response

        # ── Get user identity ─────────────────────────────────────
        user_id = getattr(request.state, "user_id", None)
        if user_id is None:
            user_id = request.client.host

        endpoint = request.url.path

        # ── Sliding window logic ──────────────────────────────────
        # From pseudocode Section 3.9.4
        now_ms = int(time.time() * 1000)
        window_start_ms = now_ms - (WINDOW_SECONDS * 1000)
        key = f"ratelimit:{user_id}"

        # Remove entries outside the current window
        await redis_client.zremrangebyscore(key, 0, window_start_ms)

        # Count requests in current window
        request_count = await redis_client.zcard(key)

        # Get adaptive threshold
        threshold_key = f"threshold:{user_id}"
        stored_threshold = await redis_client.get(threshold_key)
        adaptive_limit = int(stored_threshold) if stored_threshold else BASE_LIMIT

        # ── Check if limit exceeded ───────────────────────────────
        if request_count >= adaptive_limit:

            # Log the violation to rate_limit_violations table.
            # Uses app.state.log_db (a separate, small pool) rather than
            # app.state.db — see main.py lifespan() for why: sharing the
            # request-handling pool here created a deadlock at high
            # concurrency.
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
                        "per_minute"
                    )
            except Exception:
                pass

            # Adaptive threshold reduction for flooding
            if request_count >= adaptive_limit * 2:
                new_threshold = max(adaptive_limit // 2, 10)
                await redis_client.setex(
                    threshold_key, 300, str(new_threshold)
                )

            # Log the 429 response to request_logs
            await self._log_request(request, 429, start_time)

            return JSONResponse(
                status_code=429,
                headers={
                    "Retry-After": str(WINDOW_SECONDS),
                    "X-RateLimit-Limit": str(adaptive_limit),
                    "X-RateLimit-Remaining": "0",
                    "X-RateLimit-Reset": str(
                        now_ms + WINDOW_SECONDS * 1000
                    )
                },
                content={
                    "detail": f"Rate limit exceeded. {request_count} requests "
                              f"in last {WINDOW_SECONDS}s. "
                              f"Limit: {adaptive_limit}/min.",
                    "retry_after_seconds": WINDOW_SECONDS
                }
            )

        # ── Record request in sliding window ──────────────────────
        member = f"{now_ms}:{random.randint(0, 9999)}"
        await redis_client.zadd(key, {member: now_ms})
        await redis_client.expire(key, WINDOW_SECONDS * 2)

        # ── Pass to route function ────────────────────────────────
        # call_next() runs the actual route handler and returns
        # its response. This is where your business logic executes.
        response = await call_next(request)

        # ── Log the completed request to PostgreSQL ───────────────
        # From Section 3.5 flowchart:
        # "Log request (user_id, endpoint, timestamp, response code)
        # to PostgreSQL"
        # We do this AFTER getting the response so we have the
        # actual status code and response time.
        await self._log_request(request, response.status_code, start_time)

        # ── Add rate limit headers to response ────────────────────
        remaining = max(adaptive_limit - request_count - 1, 0)
        response.headers["X-RateLimit-Limit"] = str(adaptive_limit)
        response.headers["X-RateLimit-Remaining"] = str(remaining)
        response.headers["X-RateLimit-Window"] = f"{WINDOW_SECONDS}s"

        return response

    async def _log_request(
        self,
        request: Request,
        status_code: int,
        start_time: float
    ):
        """
        Logs every API request to the request_logs PostgreSQL table.

        This implements the audit trail described in Section 3.6
        (ER Diagram) and Section 3.7 (Database Design) of your report.

        From Section 3.7:
        "Request_Logs: Stores an audit trail of all API requests,
        including those that were rejected by the rate limiter or
        authentication middleware. Attributes include:
          - log_id (auto-increment primary key)
          - user_id (FK to users, nullable for unauthenticated)
          - endpoint (VARCHAR)
          - method (GET/POST/PUT/DELETE)
          - status_code (INTEGER)
          - response_time_ms (FLOAT)
          - ip_address (VARCHAR)"

        WHY IS user_id NULLABLE?
        Unauthenticated requests (wrong token, no token) are also
        logged. These requests don't have a user_id because the JWT
        validation failed — but we still want to record them for
        security analysis. A NULL user_id means "unauthenticated".

        Args:
            request:     The incoming HTTP request
            status_code: The HTTP status code of the response
                         (200, 401, 429, etc.)
            start_time:  time.time() value recorded at request start.
                         We subtract current time to get duration.
        """
        # Calculate how long this request took in milliseconds.
        # (time.time() - start_time) gives seconds as a float.
        # Multiplying by 1000 converts to milliseconds.
        # round(..., 2) gives us 2 decimal places e.g. 45.32ms
        response_time_ms = round((time.time() - start_time) * 1000, 2)

        # Get user_id from request.state if available
        # JWTMiddleware sets this for authenticated requests.
        # For unauthenticated requests it won't exist → None → NULL in DB
        user_id = getattr(request.state, "user_id", None)

        try:
            # Dedicated logging pool (app.state.log_db), not the main
            # request-handling pool (app.state.db). See main.py lifespan()
            # for the deadlock this fixes.
            async with request.app.state.log_db.acquire() as conn:
                await conn.execute(
                    """
                    INSERT INTO request_logs
                    (user_id, endpoint, method, status_code,
                     ip_address, response_time_ms)
                    VALUES ($1, $2, $3, $4, $5, $6)
                    """,
                    # $1: user_id — integer or None
                    # We check it's actually an integer (not an IP string
                    # that we used as fallback identifier)
                    int(user_id) if user_id and str(user_id).isdigit()
                    else None,

                    # $2: endpoint — the URL path e.g. "/users/me"
                    str(request.url.path),

                    # $3: method — GET, POST, PUT, DELETE
                    str(request.method),

                    # $4: status_code — 200, 401, 429 etc.
                    int(status_code),

                    # $5: ip_address — client's IP address
                    # request.client.host is always available
                    str(request.client.host),

                    # $6: response_time_ms — full round trip in ms
                    response_time_ms
                )
        except Exception as e:
            # IMPORTANT: Never let logging failure crash the request.
            # If PostgreSQL is temporarily slow or unavailable,
            # we still want to serve the user's response.
            # We silently ignore logging errors — in production
            # you'd send these to an error monitoring service.
            print(f"WARNING: Request logging failed: {e}")