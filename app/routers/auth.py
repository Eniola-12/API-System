import hashlib
from datetime import datetime, timezone
from fastapi import APIRouter, Request, HTTPException, status, Depends
from starlette.concurrency import run_in_threadpool
from app.core.config import REFRESH_TOKEN_EXPIRE, ACCESS_TOKEN_EXPIRE, LOCKOUT_SECONDS
from app.core.security import (
    hash_password,
    verify_password,
    create_access_token,
    create_refresh_token,
    decode_refresh_token
)
from app.core.redis_client import (
    redis_client,
    blacklist_token,
    is_token_blacklisted
)
from app.schemas.auth import (
    RegisterRequest,
    LoginRequest,
    RefreshRequest,
    TokenResponse,
    UserResponse,
    MessageResponse
)

# ─────────────────────────────────────────────────────────────
# APIROUTER
#
# APIRouter is FastAPI's way of grouping related endpoints.
# Instead of defining everything on the main 'app' object,
# we create a router for authentication endpoints,
# a router for user endpoints, etc.
# This keeps the code organized — one file per feature.
#
# prefix="/auth" means every route here automatically gets
# that prefix: /auth/register, /auth/login, /auth/logout
#
# tags=["Authentication"] groups these endpoints together
# in the Swagger UI documentation page.
# ─────────────────────────────────────────────────────────────
router = APIRouter(prefix="/auth", tags=["Authentication"])


# ─── HELPER: get db connection from pool ─────────────────────
async def get_db_conn(request: Request):
    """
    Acquires a database connection from the pool stored on app.state.db.

    This is a FastAPI dependency — any route that needs a database
    connection declares it with: conn = Depends(get_db_conn)
    FastAPI automatically calls this function and injects the result.

    Using 'async with' ensures the connection is always returned
    to the pool when the request finishes — even if an error occurs.
    Connection leaks (not returning connections) would eventually
    exhaust the pool and make the server unable to handle requests.
    """
    async with request.app.state.db.acquire() as conn:
        yield conn


# ═════════════════════════════════════════════════════════════
# ENDPOINT 1: POST /auth/register
# ═════════════════════════════════════════════════════════════
@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user account"
)
async def register(
    body: RegisterRequest,
    request: Request,
    conn=Depends(get_db_conn)
):
    """
    Registers a new user in the system.

    FLOW:
        1. Pydantic validates the request body (auto, before this runs)
        2. Check if email already exists in the database
        3. Check if username already exists in the database
        4. Hash the password with bcrypt
        5. Insert the new user record into PostgreSQL
        6. Return the created user's data (without password)

    HTTP Responses:
        201 Created     → registration successful
        400 Bad Request → email or username already taken
        422 Unprocessable → validation failed (invalid email format etc.)
    """
    # ── STEP 1: Check email uniqueness ──────────────────────
    # We query for any existing user with this email.
    # asyncpg's fetchrow() returns one row or None if not found.
    # Using a parameterized query ($1) prevents SQL injection —
    # never use string formatting to build SQL queries.
    existing_email = await conn.fetchrow(
        "SELECT id FROM users WHERE email = $1",
        body.email
    )
    if existing_email:
        # HTTP 400 Bad Request — client sent invalid data
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="An account with this email already exists"
        )

    # ── STEP 2: Check username uniqueness ───────────────────
    existing_username = await conn.fetchrow(
        "SELECT id FROM users WHERE username = $1",
        body.username
    )
    if existing_username:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="This username is already taken"
        )

    # ── STEP 3: Hash the password ────────────────────────────
    # We NEVER store plain-text passwords.
    # hash_password() runs bcrypt — takes ~100ms intentionally.
    #
    # WHY run_in_threadpool INSTEAD OF CALLING IT DIRECTLY?
    # hash_password() is a synchronous, CPU-bound function — bcrypt
    # spends that ~100ms spinning the CPU, not awaiting I/O. This
    # route is `async def`, which means it runs on FastAPI's single
    # asyncio event loop alongside every other in-flight request.
    # Calling a blocking function directly (no `await`) freezes that
    # entire event loop for the full ~100ms — no other request, on
    # any connection, can make progress until this one call returns.
    # Under concurrent registrations, those blocks queue up and stack:
    # request 2 waits for request 1's bcrypt to finish before its own
    # even starts, request 3 waits for both, and so on.
    # run_in_threadpool() hands the call off to Starlette's worker
    # thread pool and awaits the result, so the event loop stays free
    # to service other requests while this one's bcrypt hash runs.
    hashed = await run_in_threadpool(hash_password, body.password)

    # ── STEP 4: Insert into PostgreSQL ───────────────────────
    # RETURNING * tells PostgreSQL to return the inserted row
    # immediately, so we get the auto-generated id, created_at etc.
    # without making a second SELECT query.
    new_user = await conn.fetchrow(
        """
        INSERT INTO users (username, email, hashed_password)
        VALUES ($1, $2, $3)
        RETURNING id, username, email, is_active, is_admin
        """,
        body.username,
        body.email,
        hashed
    )

    # ── STEP 5: Return the new user data ─────────────────────
    # dict(new_user) converts the asyncpg Record object into a plain
    # Python dictionary that Pydantic's UserResponse can serialize.
    return dict(new_user)


# ═════════════════════════════════════════════════════════════
# ENDPOINT 2: POST /auth/login
# ═════════════════════════════════════════════════════════════
@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Login and receive JWT tokens"
)
async def login(
    body: LoginRequest,
    request: Request,
    conn=Depends(get_db_conn)
):
    """
    Authenticates a user and returns a JWT access + refresh token pair.

    This implements Algorithm IssueTokenPair (Section 3.9.1) and
    Algorithm CheckBruteForce (Section 3.9.5) from your project report.

    FLOW:
        1. Look up the user by email in PostgreSQL
        2. Check brute force lockout (pseudocode 3.9.5)
        3. Verify the submitted password against the stored hash
        4. On failure: increment brute force counter
        5. On success: create access + refresh token pair
        6. Store refresh token hash in Redis
        7. Return both tokens to the client

    HTTP Responses:
        200 OK              → login successful, tokens returned
        401 Unauthorized    → wrong password
        404 Not Found       → email not registered
        429 Too Many Requests → account locked (brute force detected)
    """
    # ── STEP 1: Find user by email ───────────────────────────
    user = await conn.fetchrow(
        """
        SELECT id, username, email, hashed_password, is_active, is_admin
        FROM users
        WHERE email = $1
        """,
        body.email
    )

    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No account found with this email address"
        )

    if not user["is_active"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This account has been deactivated"
        )

    # ── STEP 2: Check brute force lockout (pseudocode 3.9.5) ─
    # We hash the email for the Redis key to avoid storing
    # plain email addresses as Redis keys (privacy consideration)
    email_hash = hashlib.sha256(body.email.encode()).hexdigest()[:16]
    lockout_key = f"lockout:{email_hash}"

    # Check if this email is currently locked out
    lockout_ttl = await redis_client.ttl(lockout_key)
    if lockout_ttl and lockout_ttl > 0:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "detail": f"Account temporarily locked due to too many failed attempts. "
                          f"Try again in {lockout_ttl} seconds.",
                "retry_after_seconds": lockout_ttl,
            }
        )

    # ── STEP 3: Verify password ──────────────────────────────
    # verify_password() re-hashes the submitted password with the
    # same salt from the stored hash and compares them.
    #
    # Same reasoning as hash_password() above: verify_password() is
    # synchronous, CPU-bound bcrypt work, so it must run off the event
    # loop via run_in_threadpool(), or every concurrent login request
    # serializes behind it instead of running in parallel.
    password_correct = await run_in_threadpool(
        verify_password, body.password, user["hashed_password"]
    )

    # ── STEP 4: Handle failed login (brute force tracking) ───
    if not password_correct:
        # Implementing pseudocode 3.9.5: CheckBruteForce
        failed_key = f"brute:{email_hash}"

        # INCR atomically increments the counter.
        # If the key doesn't exist, Redis creates it at 0 then adds 1.
        fail_count = await redis_client.incr(failed_key)

        if fail_count == 1:
            # First failure — set the lockout window.
            # After LOCKOUT_SECONDS, the counter resets automatically.
            await redis_client.expire(failed_key, LOCKOUT_SECONDS)

        if fail_count >= 5:
            # 5 failures within the window → lock the account
            await redis_client.setex(lockout_key, LOCKOUT_SECONDS, "1")
            # Clean up the counter since we've now locked the account
            await redis_client.delete(failed_key)
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail={
                    "detail": f"Account locked after 5 failed attempts. "
                              f"Try again in {LOCKOUT_SECONDS} seconds.",
                    "retry_after_seconds": LOCKOUT_SECONDS,
                }
            )

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Incorrect password. {5 - fail_count} attempts remaining before lockout."
        )

    # ── STEP 5: Login success — clear any brute force counter ─
    # Pseudocode 3.9.5: "ELSE REDIS.DELETE(failed_key)"
    email_hash = hashlib.sha256(body.email.encode()).hexdigest()[:16]
    await redis_client.delete(f"brute:{email_hash}")

    # ── STEP 6: Create token pair (pseudocode 3.9.1) ─────────
    access_token = create_access_token(
        user_id=user["id"],
        role="admin" if user["is_admin"] else "user",
        email=user["email"]
    )
    refresh_token = create_refresh_token(user_id=user["id"])

    # Store a hash of the refresh token in Redis.
    # We store a HASH of the token (not the token itself)
    # so that even if Redis is compromised, attackers can't
    # use the stored values directly.
    # Key: "refresh:{user_id}", TTL: 7 days
    refresh_hash = hashlib.sha256(refresh_token.encode()).hexdigest()
    await redis_client.setex(
        f"refresh:{user['id']}",
        REFRESH_TOKEN_EXPIRE,
        refresh_hash
    )

    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "expires_in": ACCESS_TOKEN_EXPIRE
    }


# ═════════════════════════════════════════════════════════════
# ENDPOINT 3: POST /auth/logout
# ═════════════════════════════════════════════════════════════
@router.post(
    "/logout",
    response_model=MessageResponse,
    summary="Logout and revoke the current access token"
)
async def logout(request: Request):
    """
    Revokes the current access token by adding it to the Redis blacklist.

    This implements Algorithm LogoutUser (Section 3.9.3) from your report.

    WHY DO WE NEED SERVER-SIDE BLACKLISTING?
    JWTs are stateless — once issued, we can't "delete" them.
    A valid token stays valid until it expires, even after logout.
    Blacklisting solves this: we store the token's unique ID (jti)
    in Redis with a TTL matching the token's remaining lifetime.
    Every incoming request checks this blacklist before proceeding.

    FLOW:
        1. Extract the token from the Authorization header
        2. Decode it to get the jti and expiry
        3. Calculate how many seconds until it expires
        4. Store "blacklist:{jti}" in Redis with that TTL
        5. Delete the refresh token from Redis
        6. Return success message

    HTTP Responses:
        200 OK           → logged out successfully
        401 Unauthorized → no token provided or token already invalid
    """
    # ── STEP 1: Extract token from Authorization header ──────
    auth_header = request.headers.get("Authorization")

    if not auth_header or not auth_header.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization header missing or malformed. Expected: Bearer <token>"
        )

    token = auth_header.split(" ")[1]

    # ── STEP 2: Decode to get jti and expiry ─────────────────
    try:
        from app.core.security import decode_access_token
        payload = decode_access_token(token)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token is invalid or already expired"
        )

    jti = payload.get("jti")
    exp = payload.get("exp")
    user_id = payload.get("sub")

    # ── STEP 3: Calculate remaining lifetime ─────────────────
    # We only keep the blacklist entry as long as the token
    # would have been valid anyway — no point keeping it after
    # it would have expired naturally.
    now = int(datetime.now(timezone.utc).timestamp())
    remaining_seconds = max(exp - now, 1)  # at least 1 second

    # ── STEP 4: Add jti to Redis blacklist ───────────────────
    # Key pattern: "blacklist:{jti}" as specified in Section 3.6
    # of your project report (Entity-Relationship Diagram)
    await redis_client.setex(f"blacklist:{jti}", remaining_seconds, "1")

    # ── STEP 5: Delete the refresh token ─────────────────────
    # Prevents the client from using the refresh token to get
    # a new access token after logging out.
    await redis_client.delete(f"refresh:{user_id}")

    return {"message": "Logged out successfully"}


# ═════════════════════════════════════════════════════════════
# ENDPOINT 4: POST /auth/refresh
# ═════════════════════════════════════════════════════════════
@router.post(
    "/refresh",
    response_model=TokenResponse,
    summary="Exchange a refresh token for a new access token"
)
async def refresh_token(
    body: RefreshRequest,
    conn=Depends(get_db_conn)
):
    """
    Issues a new access token using a valid refresh token.

    WHY THIS EXISTS:
    Access tokens expire in 15 minutes. Without refresh tokens,
    the user would have to log in again every 15 minutes.
    The client silently calls this endpoint when an access token
    expires (they detect a 401 response) to get a new one.

    SECURITY CHECKS:
        1. Decode and validate the refresh token's signature
        2. Confirm the token type is "refresh" (not an access token)
        3. Verify the refresh token hash exists in Redis
           (it was deleted on logout, so this confirms active session)
        4. Fetch user from database to confirm account is still active
        5. Issue new access token

    HTTP Responses:
        200 OK              → new access token issued
        401 Unauthorized    → invalid, expired, or already-used refresh token
    """
    # ── STEP 1: Decode and validate the refresh token ────────
    try:
        payload = decode_refresh_token(body.refresh_token)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token is invalid or expired"
        )

    # ── STEP 2: Confirm it's actually a refresh token ────────
    if payload.get("type") != "refresh":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token type. Expected a refresh token."
        )

    user_id = payload.get("sub")

    # ── STEP 3: Verify refresh token is still in Redis ───────
    # If the user logged out, we deleted this key.
    # If it's missing, the session has been terminated.
    stored_hash = await redis_client.get(f"refresh:{user_id}")
    if not stored_hash:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token has been revoked. Please log in again."
        )

    # Verify the hash matches (confirms this exact token, not a reused one)
    submitted_hash = hashlib.sha256(body.refresh_token.encode()).hexdigest()
    if submitted_hash != stored_hash:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token mismatch. Please log in again."
        )

    # ── STEP 4: Fetch user from database ────────────────────
    user = await conn.fetchrow(
        "SELECT id, email, is_active, is_admin FROM users WHERE id = $1",
        int(user_id)
    )

    if not user or not user["is_active"]:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account not found or deactivated"
        )

    # ── STEP 5: Issue a new access token ─────────────────────
    new_access_token = create_access_token(
        user_id=user["id"],
        role="admin" if user["is_admin"] else "user",
        email=user["email"]
    )

    return {
        "access_token": new_access_token,
        "refresh_token": body.refresh_token,  # Refresh token stays the same
        "token_type": "bearer",
        "expires_in": ACCESS_TOKEN_EXPIRE
    }