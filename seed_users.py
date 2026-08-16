"""
seed_users.py

Creates the 50 dedicated load-test accounts used by Scenario 1
(NormalUser) in locustfile.py.

WHY THROUGH POST /auth/register INSTEAD OF A DIRECT DB INSERT?
Inserting rows straight into PostgreSQL would skip:
  - the bcrypt hashing path in app/core/security.py
  - the username/email uniqueness checks in the route
  - Pydantic validation in RegisterRequest (schemas/auth.py)
A direct insert could silently create accounts whose password hash
doesn't match what /auth/login expects (wrong bcrypt cost factor,
wrong column, etc.), which would only surface as mysterious 401s
during the load test. Calling the real endpoint guarantees every
seeded account can actually log in through the real auth flow —
the exact path Locust is about to exercise.

USAGE:
    1. Start the API server (uvicorn / python -m app.main)
    2. python seed_users.py
    3. locust -f locustfile.py NormalUser

Safe to re-run: accounts that already exist (HTTP 400 from the
uniqueness check) are treated as already-seeded and reused, so
running this twice does not fail or duplicate accounts.
"""
import json
import sys
from pathlib import Path

import httpx

BASE_URL = "http://127.0.0.1:8003"
NUM_USERS = 50
PASSWORD = "LoadTest123!"  # 12 chars — clears RegisterRequest's 8-char minimum
OUTPUT_FILE = Path(__file__).parent / "locust_users.json"


def seed() -> None:
    created = []

    with httpx.Client(base_url=BASE_URL, timeout=10.0) as client:
        for i in range(1, NUM_USERS + 1):
            # Deterministic naming (loadtest001..loadtest050) is what makes
            # this script idempotent — reruns generate the exact same
            # usernames/emails, so the uniqueness check in /auth/register
            # tells us "already seeded" instead of creating duplicates.
            suffix = f"{i:03d}"
            email = f"loadtest{suffix}@example.com"
            username = f"loadtest{suffix}"

            try:
                resp = client.post(
                    "/auth/register",
                    json={
                        "username": username,
                        "email": email,
                        "password": PASSWORD,
                    },
                )
            except httpx.ConnectError:
                print(
                    f"Could not reach {BASE_URL}. "
                    "Is the API server running? (uvicorn / python -m app.main)"
                )
                sys.exit(1)

            if resp.status_code == 201:
                created.append({"email": email, "password": PASSWORD})
                print(f"  created  {email}")
            elif resp.status_code == 400:
                # Already exists from a previous run of this script.
                # We know the password because we control the naming
                # scheme and PASSWORD is constant, so it's safe to reuse.
                created.append({"email": email, "password": PASSWORD})
                print(f"  exists   {email}")
            else:
                print(f"  FAILED   {email}: {resp.status_code} {resp.text}")

    if len(created) < NUM_USERS:
        print(
            f"\nWARNING: only {len(created)}/{NUM_USERS} accounts are usable. "
            "locustfile.py will cycle through fewer unique accounts than "
            "expected — some simulated users will share a rate-limit bucket."
        )

    OUTPUT_FILE.write_text(json.dumps(created, indent=2))
    print(f"\nWrote {len(created)} credential pairs to {OUTPUT_FILE}")


if __name__ == "__main__":
    seed()
