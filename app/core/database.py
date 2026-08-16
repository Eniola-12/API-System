# WHY THIS FILE EXISTS:
# Since we're using asyncpg directly (no ORM like SQLAlchemy),
# we write raw SQL to define our tables.
# The create_tables() function runs once when the server starts,
# creating any tables that don't already exist.
# "IF NOT EXISTS" means it's safe to run on every startup —
# it won't crash or duplicate tables that are already there.

# ─────────────────────────────────────────────
# TABLE 1: users
# Stores every registered user account.
# Column breakdown:
#   id               → Auto-incrementing primary key (SERIAL = PostgreSQL's auto-increment)
#   username         → Must be unique — no two users share a username
#   email            → Must be unique — used for login identification
#   hashed_password  → We NEVER store plain passwords — only the bcrypt hash
#   is_active        → False = account disabled/banned, True = can log in
#   is_admin         → True = has elevated privileges (admin endpoints)
#   created_at       → Automatically set to current time when row is inserted
#   updated_at       → Automatically set to current time when row is inserted
#                      (your code must manually update this on changes)
# ─────────────────────────────────────────────
CREATE_USERS_TABLE = """
CREATE TABLE IF NOT EXISTS users (
    id               SERIAL PRIMARY KEY,
    username         VARCHAR(50)  UNIQUE NOT NULL,
    email            VARCHAR(100) UNIQUE NOT NULL,
    hashed_password  VARCHAR(255) NOT NULL,
    is_active        BOOLEAN DEFAULT TRUE,
    is_admin         BOOLEAN DEFAULT FALSE,
    created_at       TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    updated_at       TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);
"""

# ─────────────────────────────────────────────
# TABLE 2: token_blacklist
# Stores JWT tokens that have been explicitly revoked.
#
# WHY THIS IS NEEDED:
# JWTs are stateless — the server doesn't store them anywhere.
# When a user logs out, we can't "delete" their token because
# we never held it. But if someone still has that token, they
# could keep using it until it naturally expires (up to 15 mins).
#
# Solution: on logout, we put the token HERE.
# Every incoming request checks this table —
# if the token is blacklisted, we reject it even if it's valid.
#
# Column breakdown:
#   token           → The actual JWT string being blacklisted
#   blacklisted_at  → When the logout happened
#   expires_at      → When the token would have naturally expired anyway.
#                     We use this to clean up old entries — no point keeping
#                     a blacklisted token after it would have expired anyway.
# ─────────────────────────────────────────────
CREATE_TOKEN_BLACKLIST_TABLE = """
CREATE TABLE IF NOT EXISTS token_blacklist (
    id              SERIAL PRIMARY KEY,
    token           TEXT NOT NULL,
    blacklisted_at  TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    expires_at      TIMESTAMP WITH TIME ZONE NOT NULL
);
"""

# ─────────────────────────────────────────────
# TABLE 3: request_logs
# Records every API request made to the system.
#
# WHY THIS IS NEEDED:
# This is your audit trail — critical for a security-focused project.
# It lets you see who called what, when, and whether it succeeded.
# Also feeds into your adaptive rate limiting analysis:
# you can query this table to detect abuse patterns.
#
# Column breakdown:
#   user_id         → Which user made the request (NULL if unauthenticated)
#                     ON DELETE SET NULL means if user is deleted, log is kept
#                     but user_id becomes NULL — we preserve the audit history
#   endpoint        → The URL path e.g. "/auth/login" or "/users/me"
#   method          → HTTP method: GET, POST, PUT, DELETE
#   status_code     → What we responded with: 200, 401, 429 (rate limited) etc.
#   ip_address      → Client's IP — important for IP-based rate limiting
#   request_time    → When the request arrived
#   response_time_ms → How long it took to process (performance monitoring)
# ─────────────────────────────────────────────
CREATE_REQUEST_LOGS_TABLE = """
CREATE TABLE IF NOT EXISTS request_logs (
    id               SERIAL PRIMARY KEY,
    user_id          INTEGER REFERENCES users(id) ON DELETE SET NULL,
    endpoint         VARCHAR(255) NOT NULL,
    method           VARCHAR(10)  NOT NULL,
    status_code      INTEGER,
    ip_address       VARCHAR(45),
    request_time     TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    response_time_ms FLOAT
);
"""

# ─────────────────────────────────────────────
# TABLE 4: rate_limit_violations
# Specifically tracks when users hit rate limits.
#
# WHY SEPARATE FROM request_logs?
# request_logs records everything.
# This table only records violations — making it fast and cheap
# to query "how many times has this user been rate-limited recently?"
# which is exactly what adaptive rate limiting needs to decide
# whether to tighten or relax limits for a specific user.
# ─────────────────────────────────────────────
CREATE_RATE_LIMIT_VIOLATIONS_TABLE = """
CREATE TABLE IF NOT EXISTS rate_limit_violations (
    id           SERIAL PRIMARY KEY,
    user_id      INTEGER REFERENCES users(id) ON DELETE SET NULL,
    ip_address   VARCHAR(45),
    endpoint     VARCHAR(255) NOT NULL,
    violated_at  TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    limit_type   VARCHAR(50)  -- e.g. 'per_minute', 'per_hour', 'per_day'
);
"""


# ─────────────────────────────────────────────
# MAIN FUNCTION: create_tables()
#
# This is called ONCE during server startup (in main.py lifespan).
# It receives the asyncpg connection pool that was created in main.py,
# acquires one connection from the pool temporarily,
# and runs all four CREATE TABLE statements in order.
#
# ORDER MATTERS:
# users must be created before request_logs and rate_limit_violations
# because those tables have FOREIGN KEY references to users.id.
# PostgreSQL will throw an error if you try to create a table that
# references another table that doesn't exist yet.
# ─────────────────────────────────────────────
async def create_tables(db_pool):
    """
    Creates all system tables in PostgreSQL if they don't already exist.

    Args:
        db_pool: The asyncpg connection pool from app.state.db

    Called by: main.py lifespan() on startup
    """
    # "async with db_pool.acquire() as conn" temporarily borrows
    # one connection from the pool for this operation,
    # then automatically returns it when the block ends.
    async with db_pool.acquire() as conn:
        # async with conn.transaction() groups all 4 statements
        # into a single atomic operation.
        # ATOMIC means: either ALL tables are created, or NONE are.
        # If table 3 fails, tables 1 and 2 are also rolled back.
        # This prevents a half-initialized database state.
        async with conn.transaction():
            await conn.execute(CREATE_USERS_TABLE)
            print("✅ Table 'users' ready")

            await conn.execute(CREATE_TOKEN_BLACKLIST_TABLE)
            print("✅ Table 'token_blacklist' ready")

            await conn.execute(CREATE_REQUEST_LOGS_TABLE)
            print("✅ Table 'request_logs' ready")

            await conn.execute(CREATE_RATE_LIMIT_VIOLATIONS_TABLE)
            print("✅ Table 'rate_limit_violations' ready")