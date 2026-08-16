from pydantic import BaseModel, EmailStr, field_validator

# ─────────────────────────────────────────────────────────────
# WHAT ARE PYDANTIC SCHEMAS?
#
# Pydantic schemas are Python classes that define what incoming
# request data must look like AND what outgoing response data
# will look like. FastAPI uses them to:
#
#   1. VALIDATE incoming JSON — if a required field is missing
#      or the wrong type, FastAPI automatically returns HTTP 422
#      (Unprocessable Entity) with a clear error message,
#      before your route function even runs.
#
#   2. SERIALIZE outgoing data — they control exactly which
#      fields are included in the JSON response.
#      This is how we ensure hashed_password is NEVER
#      accidentally returned to the client in a response.
#
#   3. DOCUMENT the API — Swagger UI reads these schemas and
#      displays exactly what fields each endpoint expects/returns.
#
# Think of schemas as contracts:
#   Request schema → contract for what the CLIENT must send
#   Response schema → contract for what the SERVER will return
# ─────────────────────────────────────────────────────────────


# ─── REQUEST SCHEMAS (what clients send to us) ───────────────

class RegisterRequest(BaseModel):
    """
    Validates the body of POST /auth/register

    EmailStr is a special Pydantic type that validates the email
    format — it checks for an @ symbol and valid domain structure.
    Without this, users could register with "notanemail" as their
    email and cause problems later.

    Example valid request body:
    {
        "username": "john_doe",
        "email": "john@example.com",
        "password": "SecurePass123!"
    }
    """
    username: str
    email: EmailStr     # Pydantic validates email format automatically
    password: str

    @field_validator("password")
    @classmethod
    def password_must_be_strong(cls, value: str) -> str:
        """
        Enforces password strength before the route function runs.

        Why enforce here in the schema instead of in the route?
        Separation of concerns — the schema handles validation,
        the route handles business logic. Also, this validation
        is automatically documented in Swagger UI.
        """
        if len(value) < 8:
            raise ValueError("Password must be at least 8 characters long")
        return value

    @field_validator("username")
    @classmethod
    def username_must_be_valid(cls, value: str) -> str:
        """
        Strips whitespace and enforces minimum length.
        Prevents registrations like username="   " (blank spaces).
        """
        value = value.strip()
        if len(value) < 3:
            raise ValueError("Username must be at least 3 characters long")
        return value


class LoginRequest(BaseModel):
    """
    Validates the body of POST /auth/login

    We use email + password (not username + password) because:
    1. Email is guaranteed unique in the database
    2. Users are more likely to remember their email than their username
    3. Email is the standard for web application logins

    Example valid request body:
    {
        "email": "john@example.com",
        "password": "SecurePass123!"
    }
    """
    email: EmailStr
    password: str


class RefreshRequest(BaseModel):
    """
    Validates the body of POST /auth/refresh

    The client sends their refresh token to get a new access token.
    This happens automatically in the client app when the access
    token expires (HTTP 401 with "Token has expired" message).

    Example valid request body:
    {
        "refresh_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
    }
    """
    refresh_token: str


# ─── RESPONSE SCHEMAS (what we return to clients) ────────────

class UserResponse(BaseModel):
    """
    Controls which user fields are returned in API responses.

    CRITICAL: hashed_password is NOT included here.
    This means even if someone queries the /users/me endpoint,
    they will NEVER see the password hash in the response.
    FastAPI enforces this at the serialization layer.

    The 'from_attributes = True' in Config tells Pydantic it can
    read from an object's attributes (like an asyncpg Record object)
    not just from a plain dictionary.
    """
    id: int
    username: str
    email: str
    is_active: bool
    is_admin: bool

    class Config:
        from_attributes = True


class TokenResponse(BaseModel):
    """
    The response body returned after successful login or token refresh.

    access_token:  Short-lived JWT for authorizing API requests
                   Client includes this in every request:
                   Authorization: Bearer <access_token>

    refresh_token: Long-lived JWT for getting new access tokens
                   Client stores this securely and uses it only
                   when the access token expires

    token_type:    Always "bearer" — tells clients how to use the token.
                   "Bearer" means whoever presents the token gets access,
                   like a concert ticket — no ID verification needed.
                   This is the standard OAuth2 token type.

    expires_in:    Access token lifetime in seconds (900 = 15 minutes)
                   Tells the client when to request a new access token.
    """
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int = 900


class MessageResponse(BaseModel):
    """
    A simple single-message response.
    Used for logout confirmations and other simple operations
    that don't need to return data — just a success/failure message.

    Example response:
    {"message": "Logged out successfully"}
    """
    message: str