const ATTACKER_EMAIL = "loadtest001@example.com";
const ATTACKER_PASSWORD = "LoadTest123!";
const BATCHES = 15;
const BATCH_SIZE = 10;
const BATCH_DELAY_MS = 150;

let accepted = 0;
let blocked = 0;

const dosBtn = document.getElementById("btn-dos");
const acceptedEl = document.getElementById("tally-accepted");
const blockedEl = document.getElementById("tally-blocked");
const barAccepted = document.getElementById("bar-accepted");
const barBlocked = document.getElementById("bar-blocked");

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

// Logs in fresh on every click rather than caching the token across
// clicks: a cached token silently goes stale after ACCESS_TOKEN_EXPIRE
// (900s default), and every request would then come back 401 instead
// of 200/429 - which the tally below would otherwise miscount.
async function getAttackerToken() {
  const res = await apiFetch("/auth/login", {
    method: "POST",
    body: { email: ATTACKER_EMAIL, password: ATTACKER_PASSWORD },
    token: null,
    track: false,
  });
  const body = await res.json();
  return body.access_token;
}

function renderTally() {
  acceptedEl.textContent = accepted;
  blockedEl.textContent = blocked;
  const total = Math.max(accepted + blocked, 1);
  barAccepted.style.width = `${(accepted / total) * 100}%`;
  barBlocked.style.width = `${(blocked / total) * 100}%`;
}

dosBtn.addEventListener("click", async () => {
  dosBtn.disabled = true;
  accepted = 0;
  blocked = 0;
  renderTally();

  const token = await getAttackerToken();

  for (let b = 0; b < BATCHES; b++) {
    const batch = [];
    for (let i = 0; i < BATCH_SIZE; i++) {
      batch.push(
        apiFetch("/users/me/status", { method: "GET", token, track: false }).then((res) => {
          // Only a genuine 2xx counts as accepted, and only 429 counts as
          // blocked - anything else (e.g. a 401 from an unexpectedly
          // invalid/expired token) is neither, and logged rather than
          // silently folded into "accepted".
          if (res.ok) accepted += 1;
          else if (res.status === 429) blocked += 1;
          else console.error(`Unexpected status ${res.status} during flood burst`, res);
          renderTally();
        })
      );
    }
    await Promise.all(batch);
    await sleep(BATCH_DELAY_MS);
  }

  dosBtn.disabled = false;
});