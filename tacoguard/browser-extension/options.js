// Options: the port TacoGuard listens on (kept in this browser's add-on storage, nothing else is).
"use strict";

const api = globalThis.browser ?? globalThis.chrome;
const DEFAULT_PORT = 8799;

const field = document.getElementById("port");
const status = document.getElementById("status");

function validPort(value) {
  const n = Number(value);
  return Number.isInteger(n) && n >= 1024 && n <= 65535 ? n : null;
}

async function show() {
  try {
    const got = await api.storage.local.get("port");
    field.value = validPort(got.port) ?? DEFAULT_PORT;
  } catch {
    field.value = DEFAULT_PORT;
  }
}

document.getElementById("save").addEventListener("click", async () => {
  const port = validPort(field.value);
  if (port === null) {
    status.textContent = "The port must be a whole number from 1024 to 65535.";
    return;
  }
  try {
    await api.storage.local.set({ port });
    status.textContent = "Saved.";
  } catch {
    status.textContent = "The browser could not save this.";
  }
});

// What the background part (the one that checks each page you open) says about itself.
async function backgroundReport() {
  let r = null;
  try {
    r = await api.runtime.sendMessage({ type: "selftest" });
  } catch (e) {
    return "But the add-on's background part did not answer (" + (e && e.message) + "): reload the add-on.";
  }
  if (!r) return "But the add-on's background part did not answer: reload the add-on.";
  const counts = "Pages opened since it woke up " + r.awake + " s ago: " + r.opens + "; questions sent: " +
    r.asked + ", answered: " + r.answered + ", failed: " + r.failed +
    (r.problem ? " (last problem: " + r.problem + ")" : "") + ".";
  if (r.test === "ok") return "The background part reaches TacoGuard too. " + counts;
  return "But the background part, which checks each page, does NOT reach it: " + r.test + ". " + counts;
}

// Asks about a made-up name that can never be a real site, to see whether TacoGuard answers.
document.getElementById("test").addEventListener("click", async () => {
  const port = validPort(field.value);
  if (port === null) {
    status.textContent = "The port must be a whole number from 1024 to 65535.";
    return;
  }
  status.textContent = "Asking TacoGuard...";
  const stop = new AbortController();
  const timer = setTimeout(() => stop.abort(), 2000);
  try {
    const resp = await fetch(`http://127.0.0.1:${port}/ext/check?host=connection-test.invalid`, {
      headers: { "X-TacoGuard-Ext": "1" },
      cache: "no-store",
      credentials: "omit",
      redirect: "error",
      referrerPolicy: "no-referrer",
      signal: stop.signal,
    });
    if (!resp.ok) throw new Error("refused");
    const data = await resp.json();
    if (typeof data.blocked !== "boolean") throw new Error("odd answer");
    status.textContent = "TacoGuard answered on port " + port + ". " + (await backgroundReport());
  } catch {
    status.textContent =
      "No answer on port " + port + ". Is TacoGuard running, and is the browser add-on's check " +
      "switched on in its settings? Websites open as usual until it answers.";
  } finally {
    clearTimeout(timer);
  }
});

show();
