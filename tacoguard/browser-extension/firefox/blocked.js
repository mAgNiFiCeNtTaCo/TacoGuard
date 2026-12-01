// The warning page. Everything it shows comes from the part after "#" in its own address,
// written there by background.js, and is put on the page as plain text only.
"use strict";

const api = globalThis.browser ?? globalThis.chrome;

const WHY = {
  phishing:
    "It is on TacoGuard's phishing list: websites that pretend to be a bank, a shop or a " +
    "sign-in page to steal passwords and card numbers.",
  malware:
    "It is on TacoGuard's malware-site list: websites that have been handing out harmful programs.",
};

const info = new URLSearchParams(location.hash.slice(1));
const host = info.get("h") || "";
const list = info.get("l") || "";
const cameFrom = info.get("c") === "1" ? 2 : 1; // steps back to the page before the bad one

// The address to open on "anyway": only a web address of the very site the warning is about.
let target = "";
try {
  const u = new URL(info.get("u") || "");
  const name = u.hostname.toLowerCase().replace(/\.$/, "");
  if ((u.protocol === "http:" || u.protocol === "https:") && name === host) target = u.href;
} catch {
  target = "";
}

const note = document.getElementById("note");
function say(text) {
  note.textContent = text;
  note.hidden = false;
}

if (host) {
  document.getElementById("site").textContent = host;
  document.title = "TacoGuard stopped " + host;
}
if (WHY[list]) document.getElementById("why").textContent = WHY[list];

document.getElementById("back").addEventListener("click", () => {
  history.go(-cameFrom);
  // Still here a moment later: this tab has no earlier page.
  setTimeout(() => say("There is no earlier page in this tab. You can close the tab."), 700);
});

const anyway = document.getElementById("anyway");
if (!target) anyway.disabled = true;
anyway.addEventListener("click", async () => {
  anyway.disabled = true;
  try {
    const answer = await api.runtime.sendMessage({ type: "allow", host, url: target });
    if (answer && answer.ok) {
      location.replace(target);
      return;
    }
  } catch {
    // falls through to the message below
  }
  anyway.disabled = false;
  say("That did not work. Close this tab and try the site again.");
});
