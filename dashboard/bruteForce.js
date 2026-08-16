const BRUTE_EMAIL = "loadtest002@example.com";
const WRONG_PASSWORD = "definitely-wrong-pw";

const timelineEl = document.getElementById("bruteforce-timeline");
const countdownEl = document.getElementById("bruteforce-countdown");
const bruteBtn = document.getElementById("btn-bruteforce");

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function addTimelineEntry(attempt, status, body) {
  const li = document.createElement("li");
  li.className = status === 429 ? "blocked" : "rejected";
  const message = status === 429 ? body.detail?.detail : body.detail;
  li.textContent = `Attempt ${attempt}: ${status} — ${message ?? ""}`;
  timelineEl.appendChild(li);
}

function startCountdown(seconds) {
  countdownEl.classList.remove("hidden");
  let remaining = seconds;
  const tick = () => {
    if (remaining <= 0) {
      countdownEl.textContent = "🔓 Lockout expired — account usable again.";
      return;
    }
    countdownEl.textContent = `🔒 Account locked. Unlocks in ${remaining}s`;
    remaining -= 1;
    setTimeout(tick, 1000);
  };
  tick();
}

bruteBtn.addEventListener("click", async () => {
  bruteBtn.disabled = true;
  timelineEl.innerHTML = "";
  countdownEl.classList.add("hidden");

  for (let attempt = 1; attempt <= 5; attempt++) {
    const res = await apiFetch("/auth/login", {
      method: "POST",
      body: { email: BRUTE_EMAIL, password: WRONG_PASSWORD },
      token: null,
      track: false,
    });
    const body = await res.json().catch(() => ({}));
    addTimelineEntry(attempt, res.status, body);

    if (res.status === 429) {
      const retryAfter = body.detail?.retry_after_seconds;
      if (retryAfter) startCountdown(retryAfter);
      break;
    }

    await sleep(400);
  }

  bruteBtn.disabled = false;
});
