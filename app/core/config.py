import os

import redis.asyncio as redis
from dotenv import load_dotenv
from fastapi import Request

load_dotenv()

DB_HOST = os.getenv("DB_HOST")
DB_USER = os.getenv("DB_USER")
DB_PASSWORD = os.getenv("DB_PASSWORD")
DB_NAME = os.getenv("DB_NAME")
DB_PORT = os.getenv("DB_PORT")
DB_URL = os.getenv("DATABASE_URL")

REDIS_HOST = os.getenv("REDIS_HOST")
REDIS_PASSWORD = os.getenv("REDIS_PASSWORD")
REDIS_PORT = os.getenv("REDIS_PORT")
REDIS_USER = os.getenv("REDIS_USER")

redis_url = f"redis://{REDIS_USER}:{REDIS_PASSWORD}@{REDIS_HOST}:{REDIS_PORT}/0"


def get_connection_uri() -> str:
    db_settings = {
        "DB_HOST": DB_HOST,
        "DB_USER": DB_USER,
        "DB_PASSWORD": DB_PASSWORD,
        "DB_NAME": DB_NAME,
        "DB_PORT": DB_PORT,
    }
    missing = [name for name, value in db_settings.items() if not value]
    if missing:
        raise RuntimeError(
            "Missing required database environment variables: "
            + ", ".join(missing)
        )

    return f"postgresql://{DB_USER}:{DB_PASSWORD}@{DB_HOST}:{DB_PORT}/{DB_NAME}"


async def get_db(request: Request):
    async with request.app.state.db.acquire() as conn:
        yield conn


async def get_redis():
    return redis.from_url(
        redis_url,
        decode_responses=True,
        encoding="utf-8",
    )

# ─────────────────────────────────────────────────────────────
# JWT CONFIGURATION
# These three variables are the foundation of your entire authentication system.
# SECRET_KEY:
#   Used to SIGN and VERIFY access tokens.
#   "Signing" means we use this key to generate the token's
#   signature — the third part of a JWT (header.payload.SIGNATURE)
#   If anyone tampers with the token's payload, the signature
#   won't match when we try to verify it, and we reject the request.
#   NEVER expose this key. If it leaks, attackers can forge tokens.
#
# REFRESH_SECRET:
#   A SEPARATE key used only for refresh tokens.
#   Why separate? Defense in depth — if an access token is
#   compromised, the attacker still can't forge refresh tokens
#   because they need a different secret.
#
# ACCESS_TOKEN_EXPIRE and REFRESH_TOKEN_EXPIRE:
#   From your project report Section 1.5.2:
#   "short-lived access tokens (15-minute expiry) and
#    longer-lived refresh tokens (7-day expiry)"
#   900 seconds = 15 minutes
#   604800 seconds = 7 days
# ─────────────────────────────────────────────────────────────
SECRET_KEY = os.getenv("SECRET_KEY")
REFRESH_SECRET = os.getenv("REFRESH_SECRET")
ACCESS_TOKEN_EXPIRE = int(os.getenv("ACCESS_TOKEN_EXPIRE", 900))
REFRESH_TOKEN_EXPIRE = int(os.getenv("REFRESH_TOKEN_EXPIRE", 604800))

# Brute-force lockout duration (Section 3.9.5 of the project report).
# Defaults to the real 15-minute production value. Override to something
# short (e.g. 30) in the .env used for live demos so the lockout
# countdown shown on the dashboard actually finishes on stage.
LOCKOUT_SECONDS = int(os.getenv("LOCKOUT_SECONDS", 900))

