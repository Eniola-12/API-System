function decodeJwt(token) {
  const b64 = token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
  return JSON.parse(atob(padded));
}

// track:true (default) updates the shared header/gauge/last-request state —
// used for the presenter's own actions. track:false is used for calls made
// under a different identity (brute-force target, simulated attacker) so
// those don't overwrite what the audience sees for the logged-in presenter.
async function apiFetch(path, { method = "GET", body, token, track = true } = {}) {
  const authToken = token !== undefined ? token : state.token;
  const headers = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (authToken) headers["Authorization"] = `Bearer ${authToken}`;

  const res = await fetch(path, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });

  if (track) {
    state.lastRequest = {
      method,
      path,
      authToken,
      status: res.status,
      time: new Date().toLocaleTimeString(),
    };

    const limit = res.headers.get("X-RateLimit-Limit");
    if (limit !== null) {
      state.rateLimit = {
        limit: Number(limit),
        remaining: Number(res.headers.get("X-RateLimit-Remaining")),
        window: res.headers.get("X-RateLimit-Window"),
      };
    }

    notify();
  }

  return res;
}