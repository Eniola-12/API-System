const gaugeLabel = document.getElementById("gauge-label");
const gaugeFill = document.getElementById("gauge-fill");
const gaugeFillBig = document.getElementById("gauge-fill-big");
const gaugeTextBig = document.getElementById("gauge-text-big");

function renderGauge(s) {
  if (!s.token) {
    gaugeLabel.textContent = "Not logged in";
    gaugeFill.style.width = "0%";
    gaugeFillBig.style.width = "0%";
    gaugeTextBig.textContent = "Log in above to see your live quota.";
    return;
  }

  const { limit, remaining, window: win } = s.rateLimit;
  const used = limit - remaining;
  const pct = Math.min(100, Math.round((used / limit) * 100));
  const text = `${used}/${limit} requests used in this ${win} window`;

  gaugeLabel.textContent = text;
  gaugeTextBig.textContent = text;
  gaugeFill.style.width = `${pct}%`;
  gaugeFillBig.style.width = `${pct}%`;
  gaugeFill.classList.toggle("danger", pct >= 80);
  gaugeFillBig.classList.toggle("danger", pct >= 80);
}

subscribe(renderGauge);

// Keeps the gauge fresh even when the presenter isn't actively clicking
// anything. Negligible against the 100/60s budget.
setInterval(() => {
  if (state.token) apiFetch("/users/me/status", { method: "GET" });
}, 4000);