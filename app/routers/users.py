from fastapi import APIRouter, Request, HTTPException, status, Depends
from app.schemas.auth import UserResponse

# ─────────────────────────────────────────────────────────────
# USERS ROUTER
# These endpoints require authentication — they are PROTECTED.
# The JWTMiddleware runs before any of these functions execute.
# By the time request reaches here, we already know:
#   - The token is valid and not expired
#   - The token is not blacklisted
#   - request.state.user_id, role, email are all populated
#
# This router handles user profile and account management.
# ─────────────────────────────────────────────────────────────
router = APIRouter(prefix="/users", tags=["Users"])


# ── HELPER: get db connection ─────────────────────────────────
async def get_db_conn(request: Request):
    """
    Acquires a database connection from the pool on app.state.db.
    Yields it to the route function, then returns it to the pool.
    This is the same pattern used in the auth router.
    """
    async with request.app.state.db.acquire() as conn:
        yield conn


# ═════════════════════════════════════════════════════════════
# ENDPOINT: GET /users/me
# ═════════════════════════════════════════════════════════════
@router.get(
    "/me",
    response_model=UserResponse,
    summary="Get current authenticated user's profile"
)
async def get_my_profile(
    request: Request,
    conn=Depends(get_db_conn)
):
    """
    Returns the profile of the currently authenticated user.

    HOW IT KNOWS WHO 'ME' IS:
    It doesn't read anything from the request body.
    The JWTMiddleware already decoded the token and stored
    the user's ID on request.state.user_id before this
    function was even called.

    So we just read request.state.user_id and query the
    database for that user's record.

    This is the standard pattern for authenticated endpoints —
    the middleware handles identity, the route handles logic.

    HTTP Responses:
        200 OK        → returns user profile data
        401           → caught by middleware before reaching here
        404 Not Found → user ID from token not found in DB
                        (shouldn't happen normally, but handles
                         edge case where user was deleted after
                         token was issued)
    """
    # request.state.user_id was set by JWTMiddleware
    # It's already an int (we converted it in the middleware)
    user_id = request.state.user_id

    # Query PostgreSQL for this user's full profile
    # We exclude hashed_password — never send it to the client
    user = await conn.fetchrow(
        """
        SELECT id, username, email, is_active, is_admin
        FROM users
        WHERE id = $1
        """,
        user_id
    )

    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User account not found"
        )

    return dict(user)


# ═════════════════════════════════════════════════════════════
# ENDPOINT: GET /users/me/status
# ═════════════════════════════════════════════════════════════
@router.get(
    "/me/status",
    summary="Check authentication status and token info"
)
async def get_auth_status(request: Request):
    """
    Returns information about the current authenticated session.

    This endpoint is particularly useful for:
    1. Testing that the JWT middleware is working correctly
    2. Letting the client check if their token is still valid
    3. Demonstrating what data the middleware extracts from tokens

    Since this is a protected route, reaching here at all
    proves the token passed all middleware checks.

    Notice we don't need a database connection here —
    all the information comes directly from request.state,
    which was populated by the middleware from the JWT payload.
    """
    return {
        "authenticated": True,
        "user_id": request.state.user_id,
        "email": request.state.email,
        "role": request.state.role,
        "message": "Token is valid and not blacklisted"
    }