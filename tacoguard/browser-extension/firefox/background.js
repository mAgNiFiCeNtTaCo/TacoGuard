// TacoGuard website check: the background part.
//
// On each top-level http/https navigation it asks the TacoGuard program on this PC
// (127.0.0.1, the port from the options, 8799 unless changed) whether the HOST NAME is on a
// list. Listed: the tab is sent to this add-on's own warning page. The page is never held back
// while the add-on asks; no answer within 2 seconds, or any error: nothing happens.
//
// It talks to 127.0.0.1 only, sends the host name only, and writes nothing about your browsing
// to disk. The answers it remembers (5 minutes, at most 500) live in this script's memory; the
// "open it anyway" choices live in the browser's session storage, which is memory only and is
// emptied when the browser closes.
"use strict";

const api = globalThis.browser ?? globalThis.chrome;

const DEFAULT_PORT = 8799;
// 2 seconds, the same as the options page's test: the page is never held back while this script
// asks, so a short wait would only throw answers away.
const TIMEOUT_MS = 2000;
const ANSWER_KEEP_MS = 5 * 60 * 1000;
const ANSWER_MAX = 500;
const QUIET_AFTER_FAIL_MS = 15 * 1000; // TacoGuard is not there: don't ask again for a moment
const QUIET_AFTER_SLOW_MS = 2 * 1000; // it was only slow: try again soon
const BLOCKED_PAGE = api.runtime.getURL("blocked.html");
const LISTS = new Set(["phishing", "malware"]);

const answers = new Map(); // host -> {blocked, list, at}
const asking = new Map(); // host -> Promise, so one host is asked once at a time
const heading = new Map(); // tabId -> the address the tab's main frame last went for
const committed = new Map(); // tabId -> the address the tab's main frame last showed
let port = null; // read from storage when first needed
let allows = null; // {tabId: host}, a copy of session storage
let quietUntil = 0;
// Counts for the options page's "Test the connection" (no site names, memory only).
const seen = { since: Date.now(), opens: 0, asked: 0, answered: 0, failed: 0, problem: "" };

function hostOf(url) {
  try {
    const u = new URL(url);
    if (u.protocol !== "http:" && u.protocol !== "https:") return "";
    return u.hostname.toLowerCase().replace(/\.$/, "");
  } catch {
    return "";
  }
}

// Names TacoGuard would never list anyway: not worth a question.
function worthAsking(host) {
  if (!host || host.length > 253 || !host.includes(".")) return false;
  if (host.startsWith("[") || /^[0-9.]+$/.test(host)) return false;
  return true;
}

function validPort(value) {
  const n = Number(value);
  return Number.isInteger(n) && n >= 1024 && n <= 65535 ? n : null;
}

async function getPort() {
  if (port === null) {
    try {
      const got = await api.storage.local.get("port");
      port = validPort(got.port) ?? DEFAULT_PORT;
    } catch {
      port = DEFAULT_PORT;
    }
  }
  return port;
}

api.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes.port) {
    port = validPort(changes.port.newValue) ?? DEFAULT_PORT;
    answers.clear();
    quietUntil = 0;
  }
});

function remember(host, answer) {
  answers.delete(host);
  answers.set(host, { blocked: answer.blocked, list: answer.list, at: Date.now() });
  while (answers.size > ANSWER_MAX) {
    answers.delete(answers.keys().next().value); // the oldest
  }
}

// The one place this add-on uses the network: TacoGuard on this PC, about a host name.
async function send(host, signal) {
  const usePort = await getPort();
  const url = `http://127.0.0.1:${usePort}/ext/check?host=${encodeURIComponent(host)}`;
  return fetch(url, {
    method: "GET",
    headers: { "X-TacoGuard-Ext": "1" },
    cache: "no-store",
    credentials: "omit",
    redirect: "error",
    referrerPolicy: "no-referrer",
    signal,
  });
}

async function fetchAnswer(host) {
  seen.asked += 1;
  const stop = new AbortController();
  const timer = setTimeout(() => stop.abort(), TIMEOUT_MS);
  try {
    const resp = await send(host, stop.signal);
    if (!resp.ok) throw new Error("no answer");
    const data = await resp.json();
    const answer = {
      blocked: data.blocked === true,
      list: LISTS.has(data.list) ? data.list : "",
    };
    remember(host, answer);
    seen.answered += 1;
    return answer;
  } catch (e) {
    seen.failed += 1;
    seen.problem = stop.signal.aborted ? "no answer within 2 seconds" : `${e && e.name}: ${e && e.message}`;
    quietUntil = Date.now() + (stop.signal.aborted ? QUIET_AFTER_SLOW_MS : QUIET_AFTER_FAIL_MS);
    return null; // TacoGuard is not running, slow, or switched off: let the page load
  } finally {
    clearTimeout(timer);
  }
}

// {blocked, list}, or null when TacoGuard gave no answer.
function ask(host) {
  const known = answers.get(host);
  if (known && Date.now() - known.at < ANSWER_KEEP_MS) return Promise.resolve(known);
  if (Date.now() < quietUntil) return Promise.resolve(null);
  let running = asking.get(host);
  if (!running) {
    running = fetchAnswer(host).finally(() => asking.delete(host));
    asking.set(host, running);
  }
  return running;
}

// ---- "Open it anyway (this time)": one tab, one site, memory only ----

async function loadAllows() {
  if (allows === null) {
    try {
      const got = await api.storage.session.get("allows");
      allows = got.allows && typeof got.allows === "object" ? got.allows : {};
    } catch {
      allows = {};
    }
  }
  return allows;
}

async function saveAllows() {
  try {
    await api.storage.session.set({ allows });
  } catch {
    // session storage not available: the choice still holds while this script stays awake
  }
}

async function isAllowed(tabId, host) {
  return (await loadAllows())[tabId] === host;
}

async function setAllowed(tabId, host) {
  (await loadAllows())[tabId] = host;
  await saveAllows();
}

async function dropAllowed(tabId, unlessHost) {
  const all = await loadAllows();
  if (tabId in all && all[tabId] !== unlessHost) {
    delete all[tabId];
    await saveAllows();
  }
}

// ---- navigations ----

async function look(details, hasCommitted) {
  if (details.frameId !== 0 || details.tabId < 0) return; // the tab's own page only, no frames
  seen.opens += 1;
  if (details.documentLifecycle && details.documentLifecycle !== "active") {
    // A page the browser loads ahead of time, out of sight. Ask now so the answer is ready,
    // but leave the tab alone: it is still showing something else.
    const early = hostOf(details.url);
    if (worthAsking(early)) await ask(early);
    return;
  }
  const { tabId, url } = details;
  const host = hostOf(url);
  heading.set(tabId, url);
  if (hasCommitted) {
    committed.set(tabId, url);
    await dropAllowed(tabId, host); // the tab moved on to another site: the choice is used up
  }
  if (!worthAsking(host)) return;
  const answer = await ask(host);
  if (!answer || !answer.blocked) return;
  if (heading.get(tabId) !== url) return; // the tab went somewhere else meanwhile
  if (await isAllowed(tabId, host)) return;
  const info = new URLSearchParams({
    h: host,
    l: answer.list,
    u: url,
    c: committed.get(tabId) === url ? "1" : "0",
  });
  try {
    await api.tabs.update(tabId, { url: `${BLOCKED_PAGE}#${info.toString()}` });
  } catch {
    // the tab was closed
  }
}

const WEB_ONLY = { url: [{ schemes: ["http", "https"] }] };

// As early as the browser tells us: usually before anything of the site is shown.
api.webNavigation.onBeforeNavigate.addListener((d) => {
  look(d, false);
}, WEB_ONLY);

// Again when the page is really there: this sees the final address after redirects.
api.webNavigation.onCommitted.addListener((d) => {
  look(d, true);
}, WEB_ONLY);

api.tabs.onRemoved.addListener((tabId) => {
  heading.delete(tabId);
  committed.delete(tabId);
  dropAllowed(tabId, null);
});

// The warning page's "Open it anyway (this time)" button. Only this add-on's own warning page,
// shown in a tab, may ask; the address must be a web address of the site the warning was about.
// The options page's test: this background part asks TacoGuard itself and reports its counts.
async function selfTest() {
  const out = { ...seen, awake: Math.round((Date.now() - seen.since) / 1000), test: "" };
  const stop = new AbortController();
  const timer = setTimeout(() => stop.abort(), TIMEOUT_MS);
  try {
    const resp = await send("connection-test.invalid", stop.signal);
    out.test = resp.ok ? "ok" : `TacoGuard answered ${resp.status}`;
  } catch (e) {
    out.test = stop.signal.aborted ? "no answer within 2 seconds" : `${e && e.name}: ${e && e.message}`;
  } finally {
    clearTimeout(timer);
  }
  return out;
}

api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (msg && msg.type === "selftest" && sender.id === api.runtime.id) {
    selfTest().then(sendResponse, () => sendResponse(null));
    return true;
  }
  if (!msg || msg.type !== "allow") return false;
  const fromWarning =
    sender.id === api.runtime.id &&
    sender.tab &&
    typeof sender.tab.id === "number" &&
    typeof sender.url === "string" &&
    sender.url.split("#")[0] === BLOCKED_PAGE;
  const host = typeof msg.url === "string" ? hostOf(msg.url) : "";
  if (!fromWarning || !host || host !== msg.host) {
    sendResponse({ ok: false });
    return false;
  }
  setAllowed(sender.tab.id, host).then(
    () => sendResponse({ ok: true }),
    () => sendResponse({ ok: false })
  );
  return true; // the answer comes a moment later
});
