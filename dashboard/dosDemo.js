const ATTACKER_EMAIL = "loadtest001@example.com";
const ATTACKER_PASSWORD = "LoadTest123!";
const BATCHES = 15;
const BATCH_SIZE = 10;
const BATCH_DELAY_MS = 150;

let attackerToken = null;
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

async function getAttackerToken() {
  if (attackerToken) return attackerToken;
  const res = await apiFetch("/auth/login", {
    method: "POST",
    body: { email: ATTACKER_EMAIL, password: ATTACKER_PASSWORD },
    token: null,
    track: false,
  });
  const body = await res.json();
  attackerToken = body.access_token;
  return attackerToken;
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
          if (res.status === 429) blocked += 1;
          else accepted += 1;
          renderTally();
        })
      );
    }
    await Promise.all(batch);
    await sleep(BATCH_DELAY_MS);
  }

  dosBtn.disabled = false;
});