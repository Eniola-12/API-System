const registerForm = document.getElementById("form-register");
const loginForm = document.getElementById("form-login");
const jwtPanel = document.getElementById("jwt-panel");
const lastRequestEl = document.getElementById("last-request");

function formData(form) {
  return Object.fromEntries(new FormData(form).entries());
}

registerForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const statusEl = document.getElementById("register-status");
  const data = formData(registerForm);
  const res = await apiFetch("/auth/register", { method: "POST", body: data, token: null });
  const body = await res.json().catch(() => ({}));
  statusEl.textContent = res.ok
    ? `Registered ${body.username}. Now log in on the right.`
    : `${res.status}: ${JSON.stringify(body.detail)}`;
  if (res.ok) registerForm.reset();
});

loginForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  const statusEl = document.getElementById("login-status");
  const data = formData(loginForm);
  const res = await apiFetch("/auth/login", { method: "POST", body: data, token: null });
  const body = await res.json().catch(() => ({}));

  if (!res.ok) {
    statusEl.textContent = `${res.status}: ${JSON.stringify(body.detail)}`;
    return;
  }

  statusEl.textContent = "";
  loginForm.reset();
  state.token = body.access_token;
  state.claims = decodeJwt(body.access_token);
  state.email = state.claims.email;
  notify();
  showJwtPanel();
});

document.getElementById("btn-logout").addEventListener("click", async () => {
  await apiFetch("/auth/logout", { method: "POST" });
  state.token = null;
  state.claims = null;
  state.email = null;
  state.rateLimit = { limit: 100, remaining: 100, window: "60s" };
  notify();
  jwtPanel.classList.add("hidden");
});

function showJwtPanel() {
  jwtPanel.classList.remove("hidden");
  document.getElementById("claim-sub").textContent = state.claims.sub;
  document.getElementById("claim-email").textContent = state.claims.email;
  document.getElementById("claim-role").textContent = state.claims.role;
  document.getElementById("claim-jti").textContent = state.claims.jti;
  document.getElementById("claim-exp").textContent = new Date(state.claims.exp * 1000).toLocaleTimeString();
}

subscribe((s) => {
  if (!s.lastRequest) return;
  const r = s.lastRequest;
  const authPart = r.authToken ? `Authorization: Bearer ${r.authToken.slice(0, 24)}...` : "(no token)";
  lastRequestEl.textContent = `[${r.time}] ${r.method} ${r.path} -> ${r.status}   ${authPart}`;
});