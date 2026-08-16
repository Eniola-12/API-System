"""
boundary_burst_test.py

Purpose-built experiment to empirically DEMONSTRATE the fixed-window
rate limiter's boundary-burst vulnerability, rather than just assert
it exists architecturally. Run this script twice -- once against each
middleware -- and compare the two reports.

WHY "WAIT A FULL WINDOW BETWEEN BURSTS" DOESN'T WORK:
If you prime a window and then wait the full WINDOW_SECONDS before
bursting again, BOTH algorithms show a clean reset -- that's not a
meaningful test. The real exploit requires the first burst to land in
the TAIL of an already-running window, with the second burst
immediately after the reset. Fixed window's hard, clock-aligned reset
forgets that first burst's traffic instantly, even though it happened
only moments ago. Sliding window has no such reset -- it keeps
counting the tail burst as "recent" until it's genuinely more than
WINDOW_SECONDS old, so the second burst is still constrained by it.

TIMING DESIGN:
  1. PRIME:      1 request at T0. For FixedWindowRateLimiter, this is
                 the request that creates the Redis key and starts its
                 EXPIRE clock -- window N now runs [T0, T0+WINDOW).
  2. TAIL BURST: at T0 + WINDOW - PRE_BOUNDARY_LEAD (i.e. a few
                 seconds before the nominal reset), fire
                 (BASE_LIMIT - 1) concurrent requests. This should
                 exactly fill the remaining budget of window N,
                 landing right at its tail end.
  3. HEAD BURST: at T0 + WINDOW + POST_BOUNDARY_LAG (i.e. shortly
                 after the nominal reset), fire BASE_LIMIT concurrent
                 requests.
       - Fixed window prediction:   nearly all of these succeed --
         the counter was hard-reset to 0 regardless of how recently
         the tail burst happened. Total accepted across both bursts
         approaches 2x BASE_LIMIT within a few seconds of real time.
       - Sliding window prediction: almost all of these are REJECTED
         -- the tail burst's ~99 requests are still well within the
         trailing WINDOW_SECONDS, so only a handful of budget (if any)
         remains. Total accepted stays capped at ~BASE_LIMIT across
         the whole span.

ANALYSIS:
For every accepted (200) request, this script computes how many OTHER
accepted requests fall within a genuine trailing WINDOW_SECONDS of it
(using each request's own real send time, not clock-aligned buckets).
The maximum such count across all accepted requests is the true
worst-case throughput the limiter allowed within any real
WINDOW_SECONDS span. If that number exceeds BASE_LIMIT, that is
direct, measured proof of the boundary-burst overshoot -- no need to
inspect Redis internals, it's visible purely from HTTP responses.

USAGE:
  1. Make sure only one middleware is mounted in app/main.py (toggle
     as usual), server restarted, and BASE_LIMIT/WINDOW_SECONDS match
     what's imported below.
  2. python boundary_burst_test.py
  3. Repeat after toggling to the other middleware + restart.
  4. Compare the two printed reports.
"""
import asyncio
import time
import sys
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).parent))
from app.middleware.rate_limiter import WINDOW_SECONDS, BASE_LIMIT  # noqa: E402
from app.middleware import fixed_window_rate_limiter as _fw  # noqa: E402

assert _fw.WINDOW_SECONDS == WINDOW_SECONDS and _fw.BASE_LIMIT == BASE_LIMIT, (
    "AdaptiveRateLimiter and FixedWindowRateLimiter constants have "
    "drifted apart -- this test assumes identical BASE_LIMIT/"
    "WINDOW_SECONDS on both so the ONLY variable is the windowing "
    "algorithm. Fix the mismatch before trusting these results."
)

BASE_URL = "http://127.0.0.1:8003"
TARGET_ENDPOINT = "/users/me/status"   # rate-limited, lightweight, no DB

TEST_EMAIL = "boundarytest@example.com"
TEST_PASSWORD = "BoundaryTest123!"

PRE_BOUNDARY_LEAD = 3.0    # fire tail burst this many seconds BEFORE nominal reset
POST_BOUNDARY_LAG = 1.5    # fire head burst this many seconds AFTER nominal reset


async def ensure_test_account(client: httpx.AsyncClient) -> None:
    """Dedicated, single-purpose account so there's zero ambiguity
    about leftover rate-limit state from any other scenario."""
    resp = await client.post("/auth/register", json={
        "username": "boundarytest",
        "email": TEST_EMAIL,
        "password": TEST_PASSWORD,
    })
    if resp.status_code not in (201, 400):
        raise RuntimeError(f"Unexpected register response: {resp.status_code} {resp.text}")


async def login(client: httpx.AsyncClient) -> str:
    resp = await client.post("/auth/login", json={
        "email": TEST_EMAIL,
        "password": TEST_PASSWORD,
    })
    resp.raise_for_status()
    return resp.json()["access_token"]


async def fire_one(client: httpx.AsyncClient, headers: dict, t_ref: float):
    send_t = time.monotonic() - t_ref
    try:
        resp = await client.get(TARGET_ENDPOINT, headers=headers, timeout=10.0)
        return send_t, resp.status_code
    except Exception as e:
        return send_t, f"ERROR:{e!r}"


async def fire_burst(client: httpx.AsyncClient, headers: dict, n: int, t_ref: float):
    results = await asyncio.gather(*[fire_one(client, headers, t_ref) for _ in range(n)])
    return list(results)


async def sleep_until(t_ref: float, target_offset: float):
    now_offset = time.monotonic() - t_ref
    delay = target_offset - now_offset
    if delay > 0:
        await asyncio.sleep(delay)


def analyze(all_results, window_seconds: int, base_limit: int):
    """For every accepted request, count how many accepted requests
    (including itself) fall within a real trailing window_seconds of
    it. Report the worst case."""
    accepted = sorted(
        (t, s) for t, s in all_results if s == 200
    )
    worst_count = 0
    worst_t = None
    for i, (t, _) in enumerate(accepted):
        lo = t - window_seconds
        count = sum(1 for (t2, _) in accepted if lo <= t2 <= t)
        if count > worst_count:
            worst_count = count
            worst_t = t
    return accepted, worst_count, worst_t


async def main():
    async with httpx.AsyncClient(base_url=BASE_URL) as client:
        print(f"Target: {BASE_URL}{TARGET_ENDPOINT}")
        print(f"BASE_LIMIT={BASE_LIMIT}  WINDOW_SECONDS={WINDOW_SECONDS}")
        print(f"Pre-boundary lead={PRE_BOUNDARY_LEAD}s  Post-boundary lag={POST_BOUNDARY_LAG}s\n")

        await ensure_test_account(client)
        token = await login(client)
        headers = {"Authorization": f"Bearer {token}"}

        # Hygiene: clear any leftover key from a previous run of this
        # script so every run starts from a genuinely fresh window.
        from app.core.security import decode_access_token
        from app.core.redis_client import redis_client
        user_id = int(decode_access_token(token)["sub"])
        for k in (f"fixedratelimit:{user_id}", f"ratelimit:{user_id}", f"threshold:{user_id}"):
            await redis_client.delete(k)

        # ── Step 1: PRIME -- starts the window ──────────────────────
        t_ref = time.monotonic()
        prime_t, prime_status = await fire_one(client, headers, t_ref)
        print(f"[PRIME]      t={prime_t:6.2f}s  status={prime_status}")
        all_results = [(prime_t, prime_status)]

        # ── Step 2: TAIL BURST -- fill remaining budget near the end
        #    of this window ───────────────────────────────────────
        tail_offset = WINDOW_SECONDS - PRE_BOUNDARY_LEAD
        print(f"\nSleeping until t={tail_offset:.2f}s for the tail burst...")
        await sleep_until(t_ref, tail_offset)
        tail_results = await fire_burst(client, headers, BASE_LIMIT - 1, t_ref)
        all_results.extend(tail_results)
        tail_accepted = sum(1 for _, s in tail_results if s == 200)
        tail_rejected = sum(1 for _, s in tail_results if s == 429)
        print(f"[TAIL BURST] sent={len(tail_results)}  accepted(200)={tail_accepted}  "
              f"rejected(429)={tail_rejected}  "
              f"span=[{min(t for t, _ in tail_results):.2f}s, {max(t for t, _ in tail_results):.2f}s]")

        # ── Step 3: HEAD BURST -- immediately after nominal reset ──
        head_offset = WINDOW_SECONDS + POST_BOUNDARY_LAG
        print(f"\nSleeping until t={head_offset:.2f}s for the head burst...")
        await sleep_until(t_ref, head_offset)
        head_results = await fire_burst(client, headers, BASE_LIMIT, t_ref)
        all_results.extend(head_results)
        head_accepted = sum(1 for _, s in head_results if s == 200)
        head_rejected = sum(1 for _, s in head_results if s == 429)
        print(f"[HEAD BURST] sent={len(head_results)}  accepted(200)={head_accepted}  "
              f"rejected(429)={head_rejected}  "
              f"span=[{min(t for t, _ in head_results):.2f}s, {max(t for t, _ in head_results):.2f}s]")

        # ── Analysis ─────────────────────────────────────────────
        total_accepted = sum(1 for _, s in all_results if s == 200)
        accepted, worst_count, worst_t = analyze(all_results, WINDOW_SECONDS, BASE_LIMIT)

        print("\n" + "=" * 70)
        print("RESULT")
        print("=" * 70)
        print(f"Total requests sent:        {len(all_results)}")
        print(f"Total accepted (200):       {total_accepted}")
        print(f"Configured limit:           {BASE_LIMIT} per {WINDOW_SECONDS}s")
        print(f"Worst-case accepted count")
        print(f"  within any REAL trailing")
        print(f"  {WINDOW_SECONDS}s window:              {worst_count}  "
              f"(centered near t={worst_t:.2f}s)" if worst_t is not None else "  (no accepted requests)")

        real_span = None
        if tail_accepted and head_accepted:
            last_tail_accept = max(t for t, s in tail_results if s == 200)
            first_head_accept = min(t for t, s in head_results if s == 200)
            real_span = first_head_accept - (
                min(t for t, s in tail_results if s == 200)
            )
            print(f"\nReal-time span from first accepted tail-burst request to last")
            print(f"accepted head-burst request: this is how little real time separated")
            print(f"{tail_accepted + head_accepted} accepted requests around the boundary.")

        print()
        if worst_count > BASE_LIMIT:
            overshoot = worst_count - BASE_LIMIT
            print(f"VERDICT: BOUNDARY OVERSHOOT DETECTED.")
            print(f"  {worst_count} requests were accepted within a real "
                  f"{WINDOW_SECONDS}s window --")
            print(f"  {overshoot} more than the configured limit of {BASE_LIMIT} allows.")
            print(f"  This is the fixed-window clock-aligned-reset vulnerability,")
            print(f"  demonstrated empirically via HTTP responses alone.")
        else:
            print(f"VERDICT: NO OVERSHOOT. Worst case ({worst_count}) stayed within the")
            print(f"  configured limit ({BASE_LIMIT}) across every real "
                  f"{WINDOW_SECONDS}s window observed.")
            print(f"  Consistent with a correctly-implemented sliding window.")


if __name__ == "__main__":
    asyncio.run(main())
