"""
reset_demo_state.py

Clears Redis state for the two fixed demo accounts used by the dashboard's
brute-force (Section 3) and DoS (Section 4) demos, so a rehearsal or the
live defense always starts from a clean 0/100 quota and an unlocked
account — independent of whatever a previous run left behind.

Run this once before each rehearsal, and again right before the live
defense.

USAGE:
    1. Start the API server (uvicorn / python -m app.main)
    2. python reset_demo_state.py
"""
import asyncio
import hashlib

import asyncpg

from app.core.config import DB_URL
from app.core.redis_client import redis_client

ATTACKER_EMAIL = "loadtest001@example.com"
BRUTE_TARGET_EMAIL = "loadtest002@example.com"


async def reset() -> None:
    conn = await asyncpg.connect(DB_URL)
    try:
        attacker = await conn.fetchrow(
            "SELECT id FROM users WHERE email = $1", ATTACKER_EMAIL
        )
    finally:
        await conn.close()

    if attacker:
        user_id = attacker["id"]
        await redis_client.delete(
            f"ratelimit:{user_id}",
            f"fixedratelimit:{user_id}",
            f"threshold:{user_id}",
        )
        print(f"Cleared rate-limit state for {ATTACKER_EMAIL} (id={user_id})")
    else:
        print(f"WARNING: {ATTACKER_EMAIL} not found — run seed_users.py first")

    email_hash = hashlib.sha256(BRUTE_TARGET_EMAIL.encode()).hexdigest()[:16]
    await redis_client.delete(f"lockout:{email_hash}", f"brute:{email_hash}")
    print(f"Cleared brute-force lockout state for {BRUTE_TARGET_EMAIL}")

    await redis_client.aclose()


if __name__ == "__main__":
    asyncio.run(reset())