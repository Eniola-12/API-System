import uuid
import jwt
from datetime import datetime, timedelta, timezone
from passlib.context import CryptContext
from app.core.config import SECRET_KEY, REFRESH_SECRET, ACCESS_TOKEN_EXPIRE, REFRESH_TOKEN_EXPIRE

# ─────────────────────────────────────────────────────────────
# PASSWORD HASHING CONTEXT
#
# CryptContext is Passlib's way of managing hashing algorithms.
# schemes=["bcrypt"] tells it to use bcrypt as the algorithm.
#
# WHY BCRYPT SPECIFICALLY?
# Unlike a simple hash like MD5 or SHA256, bcrypt is designed
# to be deliberately slow — it has a "work factor" (cost factor)
# that makes it take ~100ms to hash one password.
# That sounds bad, but it's intentional:
#   - Your server: 100ms per login is perfectly acceptable
#   - An attacker with a stolen database: trying 1 billion
#     passwords via brute force would take centuries instead
#     of hours. The slowness is the security.
#
# deprecated="auto" means if we ever switch algorithms in
# the future, Passlib automatically detects and re-hashes
# old passwords on their next successful login.
# ─────────────────────────────────────────────────────────────
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


def hash_password(plain_password: str) -> str:
    """
    Converts a plain-text password into an irreversible bcrypt hash.

    Example:
        hash_password("mypassword123")
        → "$2b$12$EixZaYVK1fsbw1ZfbX3OXePaWxn96p36WQoeG6Lruj3vjPGga31lW"

    The hash contains:
        $2b$   → bcrypt algorithm identifier
        $12$   → work factor (2^12 = 4096 iterations)
        EixZ.. → 22-char random salt (different every time)
        Lruj.. → the actual hash

    WHY IS THE HASH DIFFERENT EVERY TIME FOR THE SAME PASSWORD?
    Bcrypt generates a random "salt" before hashing.
    This means even if two users have the same password,
    their stored hashes will look completely different.
    This defeats "rainbow table" attacks (pre-computed hash lookups).
    """
    return pwd_context.hash(plain_password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """
    Checks whether a plain-text password matches a stored bcrypt hash.

    Returns True if they match, False otherwise.

    We NEVER decrypt the hash (bcrypt is one-way).
    Instead, we re-hash the input with the same salt that's embedded
    in the stored hash, then compare. If they match → correct password.

    Called during login to validate the user's submitted password
    against what's stored in the database.
    """
    return pwd_context.verify(plain_password, hashed_password)


# ─────────────────────────────────────────────────────────────
# JWT TOKEN CREATION
# Direct implementation of pseudocode 3.9.1 (IssueTokenPair)
# from your project report.
# ─────────────────────────────────────────────────────────────

def create_access_token(user_id: int, role: str, email: str) -> str:
    """
    Creates a short-lived JWT access token (15 minutes).

    This implements Algorithm IssueTokenPair from Section 3.9.1
    of your project report.

    ANATOMY OF THE PAYLOAD:
        "sub" (subject)  → WHO the token belongs to (user's ID)
                           "sub" is a standard JWT claim name
        "role"           → "user" or "admin" — controls what they can access
        "email"          → for display/identification purposes
        "jti"            → JWT ID: a unique UUID for THIS specific token
                           Critical for blacklisting — when the user logs
                           out, we store "blacklist:{jti}" in Redis.
                           Without jti, we'd have no way to blacklist a
                           specific token while leaving others valid.
        "iat" (issued at) → when the token was created (Unix timestamp)
        "exp" (expires)  → when the token stops being valid
                           PyJWT automatically rejects tokens past this time

    WHY datetime.now(timezone.utc)?
    JWT standard requires UTC timestamps. Using local time would
    cause authentication failures if your server's timezone changes.

    Args:
        user_id: The user's integer primary key from PostgreSQL
        role:    "user" or "admin"
        email:   The user's email address

    Returns:
        A JWT string like: "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
    """
    # Generate a universally unique identifier for this specific token
    # uuid4() generates a random UUID — collision probability is negligible
    jti = str(uuid.uuid4())

    now = datetime.now(timezone.utc)

    payload = {
        "sub": str(user_id),                               # Subject: user ID
        "role": role,                                       # User's role
        "email": email,                                     # User's email
        "jti": jti,                                        # Unique token ID
        "iat": now,                                        # Issued at
        "exp": now + timedelta(seconds=ACCESS_TOKEN_EXPIRE) # Expires at
    }

    # jwt.encode() signs the payload using HMAC-SHA256 (HS256)
    # This produces: base64(header).base64(payload).HMAC_SHA256_signature
    # The signature mathematically ties the payload to our SECRET_KEY
    # Any modification to the payload invalidates the signature
    return jwt.encode(payload, SECRET_KEY, algorithm="HS256")


def create_refresh_token(user_id: int) -> str:
    """
    Creates a long-lived JWT refresh token (7 days).

    Refresh tokens are intentionally simpler — they contain minimal
    data (just user_id and type) because their only purpose is to
    generate new access tokens, not to authorize resource access.

    WHY A SEPARATE REFRESH TOKEN?
    Access tokens expire in 15 minutes — short enough that a stolen
    token has limited damage window. But making the user log in every
    15 minutes would be terrible UX. The refresh token solves this:
    the client silently uses the refresh token to get a new access
    token without asking the user to log in again.

    WHY A DIFFERENT SECRET (REFRESH_SECRET)?
    Defense in depth. If SECRET_KEY is compromised, attackers can
    forge access tokens but NOT refresh tokens because they need a
    different secret key.

    Note: No "jti" here because refresh tokens are blacklisted
    differently — we store one refresh token per user in Redis
    under "refresh:{user_id}" and delete it on logout.

    Args:
        user_id: The user's integer primary key from PostgreSQL

    Returns:
        A JWT refresh token string
    """
    now = datetime.now(timezone.utc)

    payload = {
        "sub": str(user_id),
        "type": "refresh",   # Distinguishes this from an access token
        "iat": now,
        "exp": now + timedelta(seconds=REFRESH_TOKEN_EXPIRE)
    }

    # Note: uses REFRESH_SECRET, not SECRET_KEY
    return jwt.encode(payload, REFRESH_SECRET, algorithm="HS256")


# ─────────────────────────────────────────────────────────────
# JWT TOKEN VALIDATION
# Direct implementation of pseudocode 3.9.2 (ValidateJWT)
# from your project report.
# ─────────────────────────────────────────────────────────────

def decode_access_token(token: str) -> dict:
    """
    Validates and decodes an access token.

    jwt.decode() does THREE things automatically:
        1. Verifies the signature (was this token signed by us?)
        2. Checks expiry (is "exp" still in the future?)
        3. Returns the payload if both pass

    Raises:
        jwt.ExpiredSignatureError → token is past its "exp" time
        jwt.InvalidSignatureError → token was tampered with
        jwt.DecodeError           → token is malformed (not a valid JWT)

    These exceptions are caught in the middleware (auth_middleware.py)
    and converted into appropriate HTTP 401 responses.

    Returns:
        The decoded payload dict, e.g.:
        {
            "sub": "42",
            "role": "user",
            "email": "user@example.com",
            "jti": "550e8400-e29b-41d4-a716-446655440000",
            "iat": 1234567890,
            "exp": 1234568790
        }
    """
    return jwt.decode(token, SECRET_KEY, algorithms=["HS256"])


def decode_refresh_token(token: str) -> dict:
    """
    Validates and decodes a refresh token.

    Uses REFRESH_SECRET — if you accidentally pass an access token
    here, it will fail because it was signed with a different key.
    This acts as an extra layer of type safety for tokens.
    """
    return jwt.decode(token, REFRESH_SECRET, algorithms=["HS256"])