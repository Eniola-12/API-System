import itertools
import json
import random
import string
import threading
from pathlib import Path

from locust import HttpUser, task, between, constant_pacing
from locust.exception import StopUser

# ─────────────────────────────────────────────────────────────
# CREDENTIALS — must match a user already in your database
# ─────────────────────────────────────────────────────────────
LEGITIMATE_EMAIL = "test@example.com"
LEGITIMATE_PASSWORD = "SecurePass123"
BASE_URL = "http://127.0.0.1:8003"

# ─────────────────────────────────────────────────────────────
# PER-USER CREDENTIAL POOL FOR SCENARIO 1 (NormalUser)
#
# Run `python seed_users.py` first — it creates 50 real accounts
# via POST /auth/register and writes their email/password pairs
# here. Each simulated NormalUser calls _next_credentials() once,
# in on_start(), to claim one account for the lifetime of that
# simulated user, so 50 simulated users end up with 50 distinct
# JWTs (50 distinct "sub" claims) instead of one shared token.
#
# WHY A LOCK AROUND A SIMPLE itertools.cycle?
# Locust runs simulated users as gevent greenlets cooperatively
# scheduled on one OS thread — a plain `next()` call with no I/O
# inside it can't actually be interrupted mid-step, so in today's
# implementation the lock is not strictly load-bearing. It's kept
# anyway because "each greenlet gets a distinct index" is a
# concurrency correctness claim, and that claim should not silently
# depend on gevent's current scheduling internals never changing.
# The lock makes the guarantee explicit and self-contained.
# ─────────────────────────────────────────────────────────────
SEED_FILE = Path(__file__).parent / "locust_users.json"

try:
    with open(SEED_FILE) as f:
        _SEEDED_USERS = json.load(f)
except FileNotFoundError:
    raise SystemExit(
        f"{SEED_FILE.name} not found. Run `python seed_users.py` "
        "(with the API server running) before starting Locust — it "
        "creates the 50 dedicated accounts NormalUser logs in as."
    )

if not _SEEDED_USERS:
    raise SystemExit(
        f"{SEED_FILE.name} is empty. Re-run `python seed_users.py`."
    )

_credential_pool = itertools.cycle(_SEEDED_USERS)
_pool_lock = threading.Lock()


def _next_credentials():
    """Hands out one {email, password} dict per call, round-robin."""
    with _pool_lock:
        return next(_credential_pool)


# ═════════════════════════════════════════════════════════════
# SCENARIO 1: NORMAL TRAFFIC
# Section 3.10.2: "50 concurrent users, 2 requests per second
# per user, over a 5-minute test window"
#
# Run with:
# locust -f locustfile.py NormalUser
# Settings: 50 users, ramp 5, runtime 5m
# ═════════════════════════════════════════════════════════════
class NormalUser(HttpUser):
    """
    Simulates a legitimate authenticated user making normal
    API requests. Each simulated user logs in as its OWN
    dedicated account (see _next_credentials() above), so each
    gets its own JWT with a distinct "sub" claim.

    wait_time = between(0.4, 0.6) means each user waits
    between 0.4 and 0.6 seconds between tasks, averaging
    0.5 seconds = approximately 2 requests per second.
    This matches the report's "2 requests per second per user".
    """
    host = BASE_URL
    wait_time = between(0.4, 0.6)
    token = None

    def on_start(self):
        """
        Logs in once, as a dedicated per-user account, before this
        simulated user starts sending timed requests.

        WHY EACH SIMULATED USER NEEDS ITS OWN ACCOUNT:
        AdaptiveRateLimiter (app/middleware/rate_limiter.py) keys its
        Redis sliding-window counter as f"ratelimit:{user_id}", where
        user_id comes straight from the JWT's "sub" claim (set by
        JWTMiddleware from the decoded token — see
        app/middleware/jwt_middleware.py line 195). That "sub" is the
        database user id baked into the token at login time, in
        create_access_token() (app/core/security.py) — it is NOT
        derived from the TCP connection, the Locust client, or
        anything else that would naturally differ between simulated
        users. Two requests carrying the same JWT are therefore
        indistinguishable to the rate limiter, no matter which
        simulated user or which HTTP connection sent them.

        With one SHARED_TOKEN, all 50 simulated users wrote into the
        exact same Redis key. BASE_LIMIT = 100 requests per 60s
        window is a PER-KEY limit, not a per-request-source limit —
        so 50 users each firing ~2 req/s all counted against that one
        100/60s allowance. The bucket saturated within roughly the
        first second of the test, and the other ~49 users spent the
        rest of the run receiving 429s — hence the ~97% failure rate.

        Logging in per simulated user makes each one mint its own
        token with its own "sub", so each gets routed to its own
        "ratelimit:{user_id}" key with its own independent 100/60s
        budget — exactly what "50 concurrent users" in Section 3.10.2
        is meant to model: 50 independent people, not one person
        sending 50x traffic through one login.

        WHY STILL LOGIN-ONCE-THEN-REUSE, NOT LOGIN-PER-REQUEST:
        The bcrypt-cost argument for avoiding per-request logins
        still holds — bcrypt is intentionally slow (~100ms/hash) and
        a real user logs in once, then makes many requests with a
        cached token. That part of the original design was correct;
        the bug was WHO the one cached token belonged to (one shared
        identity) rather than WHEN it was obtained (once, up front).
        This fix keeps "once, up front" and fixes "one shared identity"
        by giving every simulated user its own identity to cache.

        If login fails (e.g. seed_users.py wasn't run, or the account
        was somehow deactivated), raise StopUser() rather than
        continuing with self.token = None. Continuing silently would
        make this simulated user hammer the API unauthenticated,
        produce a wall of 401s indistinguishable from a real bug, and
        quietly corrupt the throughput/latency numbers Scenario 1 is
        supposed to measure. Failing loudly keeps bad data out of the
        report.
        """
        creds = _next_credentials()
        response = self.client.post(
            "/auth/login",
            json={
                "email": creds["email"],
                "password": creds["password"],
            },
            name="/auth/login [Normal on_start]",
        )
        if response.status_code == 200:
            self.token = response.json()["access_token"]
        else:
            print(
                f"[NormalUser] login failed for {creds['email']}: "
                f"{response.status_code} {response.text}"
            )
            raise StopUser()

    def _headers(self):
        """Returns Authorization header with the stored JWT token."""
        return {"Authorization": f"Bearer {self.token}"} \
            if self.token else {}

    @task(3)
    def get_status(self):
        """
        Most frequent task — hits the protected status endpoint.
        @task(3) means this runs 3x more often than @task(1).
        This is the primary endpoint we're measuring throughput on.
        """
        self.client.get(
            "/users/me/status",
            headers=self._headers(),
            name="/users/me/status [Normal]"
        )

    @task(2)
    def get_profile(self):
        """
        Second most frequent — fetches user profile.
        Simulates a user checking their account information.
        """
        self.client.get(
            "/users/me",
            headers=self._headers(),
            name="/users/me [Normal]"
        )

    @task(1)
    def health_check(self):
        """
        Least frequent — hits the public health endpoint.
        No token needed. Simulates monitoring pings.
        """
        self.client.get("/health", name="/health [Normal]")


# ═════════════════════════════════════════════════════════════
# SCENARIO 2: BRUTE FORCE ATTACK
# Section 3.10.2: "10 attacker clients, 20 requests per second
# per attacker, POST /auth/login with invalid credentials"
#
# Run with:
# locust -f locustfile.py BruteForceAttacker
# Settings: 10 users, ramp 2, runtime 3m
# ═════════════════════════════════════════════════════════════
class BruteForceAttacker(HttpUser):
    """
    Simulates a brute force attacker guessing passwords against
    a known email address. Tests Algorithm CheckBruteForce
    from Section 3.9.5 of your project report.

    constant_pacing(0.05) = exactly 20 requests per second.
    Expected: after 5 wrong attempts, attacker gets locked out
    with HTTP 429 for 15 minutes.
    """
    host = BASE_URL
    wait_time = constant_pacing(0.05)

    @task
    def brute_force_login(self):
        """
        Sends a login request with a randomly generated wrong password.
        The email is known (simulating a targeted attack).

        Expected response progression:
          Attempts 1-4: HTTP 401 (wrong password, counting failures)
          Attempt 5:    HTTP 429 (account locked — brute force detected)
          All after:    HTTP 429 (still locked for 15 minutes)

        catch_response=True lets us manually mark 429 as "success"
        from Locust's perspective — the system working as designed
        should not count as a test failure.
        """
        wrong_password = ''.join(
            random.choices(string.ascii_letters + string.digits, k=12)
        )

        with self.client.post(
            "/auth/login",
            json={
                "email": LEGITIMATE_EMAIL,
                "password": wrong_password
            },
            catch_response=True,
            name="/auth/login [BruteForce]"
        ) as response:
            if response.status_code in [401, 429]:
                # Both are expected — 401 = wrong pass, 429 = locked
                response.success()
            else:
                response.failure(
                    f"Unexpected status: {response.status_code}"
                )


# ═════════════════════════════════════════════════════════════
# SCENARIO 3: DoS ATTACK
# Section 3.10.2: "100 attacker clients, 10 requests per second
# per client, flooding a rate-limited endpoint"
#
# Run with:
# locust -f locustfile.py DoSAttacker LegitimateUserDuringDoS
# Settings: 100 users (90 DoS + 10 Legitimate), ramp 10, runtime 3m
# ═════════════════════════════════════════════════════════════
class DoSAttacker(HttpUser):
    """
    Simulates a DoS attacker flooding the rate-limited endpoint.
    Each attacker authenticates once then sends 10 req/sec.

    Expected behaviour from adaptive rate limiter:
    - First 100 requests: HTTP 200 (within window limit)
    - Requests 101+: HTTP 429 (rate limit exceeded)
    - If flooding at 2x limit: threshold halved (adaptive reduction)
    """
    host = BASE_URL
    wait_time = constant_pacing(0.1)
    token = None

    def on_start(self):
        """Each DoS attacker logs in with the test account."""
        response = self.client.post(
            "/auth/login",
            json={
                "email": LEGITIMATE_EMAIL,
                "password": LEGITIMATE_PASSWORD
            }
        )
        if response.status_code == 200:
            self.token = response.json().get("access_token")

    @task
    def flood_endpoint(self):
        """
        Rapidly hits the protected endpoint to trigger rate limiting.
        catch_response=True lets us mark 429 as success —
        the rate limiter SHOULD be blocking these requests.
        """
        headers = {"Authorization": f"Bearer {self.token}"} \
            if self.token else {}

        with self.client.get(
            "/users/me/status",
            headers=headers,
            catch_response=True,
            name="/users/me/status [DoS]"
        ) as response:
            if response.status_code in [200, 429]:
                response.success()
            else:
                response.failure(
                    f"Unexpected: {response.status_code}"
                )


class LegitimateUserDuringDoS(HttpUser):
    """
    Simulates a legitimate user accessing the API during a DoS
    attack. Makes requests at a normal slow pace (1 req/5 sec).

    PURPOSE: Measure false positives — legitimate users incorrectly
    blocked by the rate limiter during a DoS attack.

    False Positive Rate = (429 responses here) / (total requests here)

    Run alongside DoSAttacker to see the impact on real users.

    IMPORTANT: This user must NOT share DoSAttacker's account
    (LEGITIMATE_EMAIL/LEGITIMATE_PASSWORD). AdaptiveRateLimiter keys
    its window on ratelimit:{user_id} (rate_limiter.py ~line 84), so
    sharing an account with the attacker would put this "legitimate"
    traffic in the exact same bucket as the flood — any 429 it saw
    would just be correct enforcement against a user who IS over
    their own limit, not a false positive. This user gets its own
    seeded identity instead, same as NormalUser in Scenario 1, so its
    429s (if any) reflect genuine collateral impact from someone
    else's DoS, not bucket collision.
    """
    host = BASE_URL
    wait_time = between(4, 6)
    token = None

    def on_start(self):
        """Legitimate user logs in with its own dedicated account."""
        creds = _next_credentials()
        response = self.client.post(
            "/auth/login",
            json={
                "email": creds["email"],
                "password": creds["password"]
            }
        )
        if response.status_code == 200:
            self.token = response.json().get("access_token")

    @task
    def normal_request(self):
        """
        Makes one slow, normal request every 4-6 seconds.
        If this gets a 429, it's a FALSE POSITIVE — the rate
        limiter incorrectly blocked a legitimate user.
        We mark 429 here as FAILURE so Locust counts it as an error.
        """
        headers = {"Authorization": f"Bearer {self.token}"} \
            if self.token else {}

        with self.client.get(
            "/users/me/status",
            headers=headers,
            catch_response=True,
            name="/users/me/status [Legitimate]"
        ) as response:
            if response.status_code == 200:
                response.success()
            elif response.status_code == 429:
                # FALSE POSITIVE — legitimate user was blocked
                response.failure(
                    "False positive: legitimate user rate limited"
                )
            else:
                response.failure(
                    f"Unexpected: {response.status_code}"
                )



