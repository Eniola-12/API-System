const state = {
  token: null,
  claims: null,
  email: null,
  lastRequest: null,
  rateLimit: { limit: 100, remaining: 100, window: "60s" },
};

const listeners = [];

function subscribe(fn) {
  listeners.push(fn);
}

function notify() {
  listeners.forEach((fn) => fn(state));
}