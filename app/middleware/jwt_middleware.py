import jwt
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse
from app.core.config import SECRET_KEY
from app.core.redis_client import redis_client

# ─────────────────────────────────────────────────────────────
# PUBLIC ROUTES — These endpoints do NOT require a JWT token.
#
# Why do some routes not need authentication?
# - /auth/register and /auth/login are how users GET their token
#   in the first place — they can't send a token they don't have yet
# - /auth/refresh uses a refresh token (different mechanism)
# - /health is a monitoring endpoint — blocking it would prevent
#   health checks from knowing if the server is alive
# - /docs, /redoc, /openapi.json are Swagger UI files — blocking
#   them would prevent developers from reading the API documentation
#
# Any route NOT in this list will require a valid JWT token.
# ─────────────────────────────────────────────────────────────
PUBLIC_ROUTES = [
    "/auth/register",
    "/auth/login",
    "/auth/refresh",
    "/health",
    "/docs",
    "/redoc",
    "/openapi.json",
    "/dashboard",
]


class JWTMiddleware(BaseHTTPMiddleware):
    """
    JWT Authentication Middleware — implements Algorithm ValidateJWT
    from Section 3.9.2 of the project report.

    HOW STARLETTE MIDDLEWARE WORKS:
    BaseHTTPMiddleware wraps every HTTP request/response cycle.
    The dispatch() method is called for EVERY request before it
    reaches any route function.

    Think of it like a security guard at a building entrance:
    every person (request) passes through the guard before
    reaching the offices (route functions). The guard checks
    their ID (JWT token) and only lets valid, non-revoked
    tokens through.

    The 'call_next(request)' call passes the request to the
    next layer (either the next middleware or the actual route).
    Returning a JSONResponse WITHOUT calling call_next()
    blocks the request entirely.
    """

    async def dispatch(self, request: Request, call_next):
        """
        Called automatically by FastAPI/Starlette for every HTTP request.

        Args:
            request:   The incoming HTTP request object
            call_next: A function that passes the request to the next
                       layer in the middleware stack

        Returns:
            Either a JSONResponse (if rejected) or the route's response
        """

        # ── STEP 1: Check if this is a public route ──────────────
        # We check request.url.path against our PUBLIC_ROUTES list.
        # any() returns True if at least one item in the list matches.
        # startswith() handles routes like /docs/oauth2-redirect that
        # start with /docs but aren't exactly "/docs"
        if any(request.url.path.startswith(route) for route in PUBLIC_ROUTES):
            # Skip all JWT validation for public routes
            # Just pass straight through to the route function
            return await call_next(request)

        # ── STEP 2: Extract Authorization header ─────────────────
        # From Section 3.9.2 pseudocode:
        # "auth_header = request.headers.get('Authorization')"
        # "IF auth_header IS NULL OR NOT starts_with('Bearer ') THEN"
        # "    RETURN HTTP 401"
        auth_header = request.headers.get("Authorization")

        if not auth_header or not auth_header.startswith("Bearer "):
            return JSONResponse(
                status_code=401,
                content={
                    "detail": "Missing or malformed Authorization header. "
                              "Expected format: 'Authorization: Bearer <token>'"
                }
            )

        # Extract just the token string after "Bearer "
        # "Bearer eyJhbGci..." → "eyJhbGci..."
        # split(" ", 1) splits only on the FIRST space,
        # preventing issues if the token itself contains spaces
        token = auth_header.split(" ", 1)[1]

        # ── STEP 3: Decode and validate the JWT ──────────────────
        # From Section 3.9.2 pseudocode:
        # "TRY"
        # "  payload = JWT.decode(token, SECRET_KEY, algorithms=['HS256'])"
        # "CATCH ExpiredSignatureError → RETURN HTTP 401"
        # "CATCH InvalidSignatureError → RETURN HTTP 401"
        # "CATCH DecodeError → RETURN HTTP 401"
        #
        # jwt.decode() does THREE things simultaneously:
        #   1. Verifies HMAC-SHA256 signature (was this signed by us?)
        #   2. Checks the 'exp' claim (has it expired?)
        #   3. Returns the decoded payload dict
        # If any check fails, it raises a specific exception.
        try:
            payload = jwt.decode(
                token,
                SECRET_KEY,
                algorithms=["HS256"]
            )

        except jwt.ExpiredSignatureError:
            # The token's 'exp' timestamp is in the past
            # This is normal and expected — tokens expire after 15 min
            # The client should use their refresh token to get a new one
            return JSONResponse(
                status_code=401,
                content={"detail": "Token has expired. Use /auth/refresh to get a new token."}
            )

        except jwt.InvalidSignatureError:
            # The signature doesn't match — token was tampered with
            # Someone modified the payload after it was issued
            return JSONResponse(
                status_code=401,
                content={"detail": "Invalid token signature. Token may have been tampered with."}
            )

        except jwt.DecodeError:
            # The token is not a valid JWT at all — completely malformed
            # e.g. someone sent a random string instead of a JWT
            return JSONResponse(
                status_code=401,
                content={"detail": "Malformed token. Token is not a valid JWT."}
            )

        except jwt.PyJWTError:
            # Catch-all for any other JWT-related errors
            return JSONResponse(
                status_code=401,
                content={"detail": "Token validation failed."}
            )

        # ── STEP 4: Check Redis blacklist ─────────────────────────
        # From Section 3.9.2 pseudocode:
        # "jti = payload.get('jti')"
        # "IF REDIS.EXISTS('blacklist:' + jti) THEN"
        # "    RETURN HTTP 401 'Token has been revoked'"
        #
        # WHY CHECK THE BLACKLIST?
        # A JWT is mathematically valid even after logout — the signature
        # is still correct, the expiry hasn't changed. Without blacklisting,
        # a logged-out token could still be used for up to 15 minutes.
        # On logout (POST /auth/logout), we stored "blacklist:{jti}" in Redis.
        # Here we check if that key exists — if yes, the user has logged out
        # and we must reject their token even though it's technically valid.
        jti = payload.get("jti")

        if jti:
            # redis_client.exists() returns 1 if the key exists, 0 if not
            is_blacklisted = await redis_client.exists(f"blacklist:{jti}")
            if is_blacklisted:
                return JSONResponse(
                    status_code=401,
                    content={"detail": "Token has been revoked. Please log in again."}
                )

        # ── STEP 5: Attach user data to request.state ────────────
        # From Section 3.9.2 pseudocode:
        # "request.state.user_id = payload.get('sub')"
        # "request.state.role = payload.get('role')"
        # "request.state.email = payload.get('email')"
        #
        # WHY ATTACH TO request.state?
        # request.state is a simple object that travels with the request
        # through the entire middleware stack into the route function.
        # By attaching user data here, every route function can access
        # the authenticated user's information without re-decoding the
        # token themselves.
        #
        # Usage in any route:
        #   user_id = request.state.user_id
        #   role = request.state.role
        #
        # The "sub" claim stores the user ID as a string (JWT standard),
        # so we convert it to int for database queries
        request.state.user_id = int(payload.get("sub"))
        request.state.role = payload.get("role")
        request.state.email = payload.get("email")
        request.state.jti = jti

        # ── STEP 6: Pass to next layer ────────────────────────────
        # All checks passed. Let the request through to the route function.
        # call_next() returns the route's response, which we then return
        # to the client.
        response = await call_next(request)
        return response