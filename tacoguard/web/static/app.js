// TacoGuard local page. No inline script (the page's Content-Security-Policy forbids it);
// every value from the server is put on the page with textContent, never as HTML.
"use strict";
(function () {
  const TOKEN = document.querySelector('meta[name="tacoguard-token"]').content;
  const $ = (id) => document.getElementById(id);
  const VIEWS = ["home", "protection", "scan", "detections", "quarantine", "trusted", "settings"];
  const TITLES = { home: "Home", protection: "Protection", scan: "Scan", detections: "Detections",
                   quarantine: "Quarantine", trusted: "Trusted list", settings: "Settings" };
  const SECTIONS = ["realtime", "scans", "web", "key", "updates", "app", "about"];
  const OLD_ANCHORS = { more: "app" };     // links from before Settings had sections
  // where #protection/<arg> and #home/<arg> scroll to
  const SPOTS = { "protection/web": "card-web", "protection/copies": "prot-rollback", "protection/history": "prot-history-box",
                  "protection/outdated": "prot-outdated", "home/updates": "card-updates" };

  const state = {
    view: "home", status: null, jobId: null, jobSig: "", targets: [], browsePath: "",
    quickLoaded: false, setupWatch: false, timer: null, settingsLoaded: false,
    notCheckedShown: 0,
    prot: null, protTimer: null, protSig: "", p3: null,
    dash: null, dashTimer: null, webTimer: null, settingsAnchor: "", modes: null,
  };

  // ---- small helpers -------------------------------------------------------------------
  function el(tag, attrs, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === "class") n.className = v;
      else if (k === "text") n.textContent = v;
      else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v === true ? "" : v);
    }
    for (const kid of kids.flat()) {
      if (kid === null || kid === undefined || kid === false) continue;
      n.appendChild(typeof kid === "string" || typeof kid === "number" ? document.createTextNode(String(kid)) : kid);
    }
    return n;
  }
  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); return n; }

  // Line icons, drawn as SVG elements (never from an HTML string).
  const ICONS = {
    check: ["M5 12.5l4.5 4.5L19 7.5"],
    shieldok: ["M12 3l7 3v5.5c0 4.4-3 8.1-7 9.5-4-1.4-7-5.1-7-9.5V6l7-3z", "M8.8 12.2l2.2 2.2 4.4-4.6"],
    shieldwarn: ["M12 3l7 3v5.5c0 4.4-3 8.1-7 9.5-4-1.4-7-5.1-7-9.5V6l7-3z", "M12 8v5M12 16v.01"],
    shieldoff: ["M12 3l7 3v5.5c0 4.4-3 8.1-7 9.5-4-1.4-7-5.1-7-9.5V6l7-3z", "M9.5 10v4.5M14.5 10v4.5"],
    alert: ["M12 7v6M12 16.5v.01"],
    scan: ["M11 4.5a6.5 6.5 0 110 13 6.5 6.5 0 010-13z", "M16 16l4.5 4.5"],
    down: ["M12 4v11M7.5 10.5L12 15l4.5-4.5M5 20h14"],
    globe: ["M12 3.5a8.5 8.5 0 110 17 8.5 8.5 0 010-17z", "M3.5 12h17"],
    lock: ["M5 10h14v10H5z", "M8 10V7a4 4 0 018 0v3"],
    usb: ["M9 3h6v6H9z", "M7 9h10v8a3 3 0 01-3 3h-4a3 3 0 01-3-3z"],
    start: ["M5 12h14M13 6l6 6-6 6"],
    dot: ["M12 11.5v1"],
  };
  function icon(name) {
    const NS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("aria-hidden", "true");
    for (const d of ICONS[name] || ICONS.dot) {
      const p = document.createElementNS(NS, "path");
      p.setAttribute("d", d);
      svg.appendChild(p);
    }
    return svg;
  }
  function ago(t) {
    if (!t) return "";
    const s = Math.max(0, Date.now() / 1000 - t);
    if (s < 90) return "just now";
    if (s < 3600) return Math.round(s / 60) + " min ago";
    if (s < 86400 * 2) return plural(Math.round(s / 3600), "hour") + " ago";
    return plural(Math.round(s / 86400), "day") + " ago";
  }
  function fmtDay(t) {
    if (!t) return "";
    const d = new Date(t * 1000), now = new Date();
    const time = d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
    if (d.toDateString() === now.toDateString()) return "Today, " + time;
    const y = new Date(now); y.setDate(now.getDate() - 1);
    if (d.toDateString() === y.toDateString()) return "Yesterday, " + time;
    const t2 = new Date(now); t2.setDate(now.getDate() + 1);
    if (d.toDateString() === t2.toDateString()) return "Tomorrow, " + time;
    return d.toLocaleDateString(undefined, { weekday: "short", day: "numeric", month: "short" }) + ", " + time;
  }
  function plural(n, one, many) { return n + " " + (n === 1 ? one : (many || one + "s")); }
  function fmtBytes(b) {
    b = Number(b) || 0;
    if (b < 1024) return b + " bytes";
    const u = ["KB", "MB", "GB", "TB"]; let i = -1;
    do { b /= 1024; i++; } while (b >= 1024 && i < u.length - 1);
    return (b >= 100 ? b.toFixed(0) : b.toFixed(1)) + " " + u[i];
  }
  function fmtTime(t) {
    if (!t) return "";
    const d = new Date(t * 1000);
    return d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
  }
  function fmtClock(t) {
    if (!t) return "";
    const d = new Date(t * 1000);
    if (d.toDateString() !== new Date().toDateString()) return fmtTime(t);
    return d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
  }
  function fmtDuration(s) {
    s = Math.max(0, Math.round(s));
    if (s < 60) return plural(s, "second");
    const m = Math.floor(s / 60);
    if (m < 10 && s % 60) return plural(m, "minute") + " " + plural(s % 60, "second");
    if (m < 60) return plural(m, "minute");
    return plural(Math.floor(m / 60), "hour") + " " + plural(m % 60, "minute");
  }

  async function api(path, body) {
    const opts = { method: body === undefined ? "GET" : "POST", cache: "no-store", credentials: "same-origin",
                   headers: { "X-TacoGuard-Token": TOKEN } };
    if (body !== undefined) {
      opts.headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(body);
    }
    let resp;
    try { resp = await fetch(path, opts); }
    catch (e) { $("offline").hidden = false; throw new Error("TacoGuard's page lost contact with the program."); }
    $("offline").hidden = true;
    let data = {};
    try { data = await resp.json(); } catch (e) { data = {}; }
    if (!resp.ok) throw new Error(data.error || ("Something went wrong (" + resp.status + ")."));
    return data;
  }

  let toastTimer = null;
  function toast(msg, kind) {
    const t = $("toast");
    t.textContent = msg;
    t.className = "toast" + (kind ? " " + kind : "");
    t.hidden = false;
    clearTimeout(toastTimer);
    const ms = Math.max(kind === "warn" ? 9000 : 6000, String(msg).length * 70);   // long messages stay longer
    toastTimer = setTimeout(() => { t.hidden = true; }, ms);
  }
  async function act(fn) {
    try { return await fn(); }
    catch (e) { toast(e.message, "warn"); return null; }
  }

  // A plain-words confirm box. Resolves {ok, checked}.
  function confirmBox(opt) {
    const d = $("dialog");
    $("dialog-title").textContent = opt.title;
    const text = clear($("dialog-text"));
    for (const p of opt.text) text.appendChild(el("p", { text: p }));
    const row = $("dialog-check-row");
    row.hidden = !opt.check;
    $("dialog-check").checked = false;
    if (opt.check) $("dialog-check-label").textContent = opt.check;
    const ok = $("dialog-ok");
    ok.textContent = opt.ok || "OK";
    ok.className = "btn " + (opt.danger ? "danger" : "primary");
    $("dialog-cancel").textContent = opt.cancel || "Cancel";
    return new Promise((resolve) => {
      d.returnValue = "cancel";
      d.addEventListener("close", function onClose() {
        d.removeEventListener("close", onClose);
        resolve({ ok: d.returnValue === "ok", checked: $("dialog-check").checked });
      });
      d.showModal();
      $("dialog-cancel").focus();
    });
  }

  // ---- views -----------------------------------------------------------------------------
  function showView(hash) {
    let [name, arg] = String(hash || "").split("/");
    if (!VIEWS.includes(name)) name = "home";
    if (name === "scan" && /^\d+$/.test(arg || "") && Number(arg) !== state.jobId) {
      state.jobId = Number(arg); state.jobSig = "";
    }
    const changed = state.view !== name;
    state.view = name;
    for (const v of VIEWS) $("view-" + v).hidden = v !== name;
    for (const a of document.querySelectorAll(".nav a")) {
      if (a.dataset.view === name) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    }
    $("view-title").textContent = TITLES[name];
    document.title = name === "home" ? "TacoGuard" : TITLES[name] + " - TacoGuard";
    if (changed) $("main").scrollTop = 0;
    if (name === "home" || name === "protection") scheduleDash(0);
    if (name === "protection") { state.protSig = ""; if (state.prot) renderProtection(state.prot); scheduleProt(0); loadPhase5(); }
    if (name === "home") loadPhase5();
    if (name === "scan") { loadQuick(); renderScan(true); }
    if (name === "detections") loadDetections();
    if (name === "quarantine") loadQuarantine();
    if (name === "trusted") loadTrusted();
    if (name === "settings") {
      let sec = OLD_ANCHORS[arg] || arg;
      if (!SECTIONS.includes(sec)) sec = state.section || "realtime";
      showSection(sec);
      if (changed) loadSettings();      // switching sections keeps what you typed in the others
    }
    const spot = SPOTS[name + "/" + (arg || "")];
    if (spot) {
      const target = $(spot);
      if (target.tagName === "DETAILS") target.open = true;
      setTimeout(() => target.scrollIntoView({ block: "start", behavior: "smooth" }), 60);
    }
  }
  function showSection(sec) {
    state.section = sec;
    for (const s of document.querySelectorAll(".set-section")) s.hidden = s.dataset.section !== sec;
    for (const a of document.querySelectorAll("#settings-nav a")) {
      if (a.dataset.section === sec) a.setAttribute("aria-current", "true");
      else a.removeAttribute("aria-current");
    }
  }
  window.addEventListener("hashchange", () => showView(location.hash.slice(1)));

  // ---- polling -----------------------------------------------------------------------------
  function schedule(ms) { clearTimeout(state.timer); state.timer = setTimeout(tick, ms); }
  async function tick() {
    let busy = false;
    try {
      const st = await api("/api/status");
      state.status = st;
      const up = st.updates || {};
      busy = st.busy || up.checking || !!(up.app && up.app.state && up.app.state.running);
      const ready = !!(st.modes && st.modes.lookup_ready);
      if (ready !== state.lookupReady) {        // the "Look up" buttons appear or go away
        const first = state.lookupReady === undefined;
        state.lookupReady = ready;
        if (!first || ready) {
          if (state.view === "detections") loadDetections();
          if (state.view === "protection" && state.prot) { state.protSig = ""; renderProtection(state.prot); }
          if (state.view === "scan") state.jobSig = "";
        }
      }
      renderModes(st.modes);
      renderHome();
      if (state.view === "scan") await renderScan(false);
      if (st.setup.running || state.setupWatch) await refreshSetup();
    } catch (e) { /* offline banner is shown by api() */ }
    if (state.restartWatch) return;          // watchRestart() polls while the page restarts
    schedule(busy || state.setupWatch ? 1500 : 10000);
  }

  // ---- Home ----------------------------------------------------------------------------------
  const SIG_NAMES = { hash: "Known-bad file lists", bazaar: "MalwareBazaar's list", yara: "YARA rules", ml: "Machine-learning model", clamav: "ClamAV signatures" };
  const STATUS_WORDS = { queued: "Waiting to start", running: "Scanning", paused: "Paused", done: "Finished",
                         cancelled: "Stopped", failed: "Failed", interrupted: "Cut off when TacoGuard closed" };

  function renderHome() {
    const st = state.status; if (!st) return;
    // notes from start-up
    const notes = clear($("notes"));
    for (const n of st.notes || []) notes.appendChild(el("p", { class: "banner info", text: n }));

    const c = st.counts || {};
    const df = st.defender || {};
    $("defender-line").textContent = df.message || "";
    $("defender-advice").textContent = df.advice || "";
    $("defender-dot").className = "dot " + ({ ok: "ok", warn: "warn", off: "warn" }[df.level] || "none");
    const bits = [];
    if (df.signature_updated) bits.push("Definitions updated " + fmtTime(df.signature_updated));
    if (df.signature_version) bits.push("version " + df.signature_version);
    $("defender-detail").textContent = bits.join(", ");

    renderSignatures(st.signatures || {});
    $("btn-setup").disabled = !!st.setup.running;
    renderUpdates(st.updates || {}, st);

    $("data-dir").textContent = st.data_dir || "";

    const badge = $("badge-detections");
    badge.hidden = !c.open_detections;
    badge.textContent = c.open_detections || "";
    badge.className = "badge" + (c.open_malware ? " bad" : " warn");
    renderSide(st);
    renderOverview();
  }

  // ---- Home: status, tiles, activity, at a glance -----------------------------------------------------
  // Drawn from what is loaded so far: /api/status (state.status), /api/dashboard (state.dash),
  // /api/phase5 (state.p5) and /api/protection (state.prot). Each one calls this when it arrives.
  function renderSide(st) {
    $("side-version").textContent = "TacoGuard " + (st.version || "");
    const app = (st.updates && st.updates.app) || {};
    const side = $("side-update");
    side.textContent = app.offer ? "Update available: " + app.offer.version : "";
    side.className = app.offer ? "warn-text" : "";
    const ho = clear($("home-offer"));
    if (app.offer && app.installed && !(app.state && app.state.running)) {
      ho.appendChild(el("div", { class: "banner mode" },
        el("span", { text: "TacoGuard " + app.offer.version + " is available." }),
        el("a", { class: "btn primary", href: "#home/updates", text: "See the update" })));
    }
  }

  function heroState() {
    const st = state.status || {}, d = state.dash || {};
    const c = st.counts || {}, pr = st.protection || {};
    const p = d.protection || {}, m = d.modes || st.modes || {};
    const df = st.defender || {};
    const detections = c.open_detections || 0, malware = c.open_malware || 0;
    const alerts = pr.attention || 0;
    const total = detections + alerts;
    if (malware) {
      return { cls: "bad", icon: "shieldwarn", title: "Malware found",
        text: "TacoGuard found malware in " + plural(malware, "file") + ". It hasn't touched " + (malware === 1 ? "it" : "them") +
          ": you decide whether to quarantine " + (malware === 1 ? "it" : "them") + ".",
        go: "#detections", goLabel: "Review it" };
    }
    if (total) {
      const bits = [];
      if (detections) bits.push(plural(detections, "suspicious file") + " from a scan");
      if (alerts) bits.push(plural(alerts, "alert") + " from real-time protection");
      return { cls: "warn", icon: "shieldwarn", title: plural(total, "thing needs", "things need") + " you",
        text: bits.join(" and ") + ". " + (detections ? "Suspicious means a weaker match: many turn out to be safe. " : "") +
          "Nothing happens until you decide.",
        go: detections ? "#detections" : "#protection", goLabel: "Review " + (total === 1 ? "it" : "them") };
    }
    if (m.paused_until) {
      return { cls: "off", icon: "shieldoff", title: "Protection is paused",
        text: "Real-time protection starts again by itself at " + fmtClock(m.paused_until) + ". Scans you start yourself still work, and Microsoft Defender keeps running.",
        action: "resume", goLabel: "Resume now" };
    }
    const rtOn = pr.alive && (p.state === undefined || p.state === "on" || p.state === "warn");
    if (!rtOn && (p.state || pr.state) === "starting") {
      return { cls: "off", icon: "shieldoff", title: "Starting protection...",
        text: "Real-time protection is starting. This takes a few seconds." };
    }
    if (!rtOn) {
      const enabled = p.enabled !== false;
      return { cls: enabled ? "warn" : "off", icon: "shieldoff",
        title: enabled ? "Real-time protection isn't running" : "Real-time protection is off",
        text: (p.summary || pr.summary || "") + " Microsoft Defender stays your always-on protection.",
        go: enabled ? "#protection" : "#settings/realtime", goLabel: enabled ? "Open Protection" : "Turn it on" };
    }
    if (df.level === "warn" || df.level === "off") {
      return { cls: "warn", icon: "shieldwarn", title: "Check Microsoft Defender",
        text: [df.message, df.advice].filter(Boolean).join(" "), go: "#protection", goLabel: "Details" };
    }
    if (p.state === "warn" || p.state === "error") {
      return { cls: "warn", icon: "shieldwarn", title: "Part of real-time protection needs a look",
        text: p.summary || "", go: "#protection", goLabel: "Open Protection" };
    }
    return { cls: "ok", icon: "shieldok", title: "You're protected",
      text: "Real-time protection is on and nothing needs you." +
        (df.level === "ok" ? " Microsoft Defender is on as well, and TacoGuard is the second opinion next to it." : "") };
  }

  function renderOverview() {
    const st = state.status;
    if (!st || state.view !== "home") return;
    const d = state.dash || {}, v = state.p5 || {};
    // hero
    const h = heroState();
    $("card-status").className = "hero " + h.cls;
    clear($("hero-icon")).appendChild(icon(h.icon));
    $("hero-title").textContent = h.title;
    $("hero-text").textContent = h.text;
    const acts = $("hero-actions");
    const old = acts.querySelector(".go");
    if (old) old.remove();
    const quick = $("btn-hero-quick");
    const busy = !!(h.go || h.action);       // something to do first: its button, then only Quick scan
    if (busy) {
      const go = h.go ? el("a", { class: "btn primary go", href: h.go, text: h.goLabel })
        : el("button", { type: "button", class: "btn primary go", text: h.goLabel, onclick: () => setPause(0) });
      acts.insertBefore(go, acts.firstChild);
      quick.className = "btn";
    } else quick.className = "btn primary";
    $("btn-hero-full").hidden = busy;
    acts.querySelector('a[href="#scan"]').hidden = busy;
    const scanning = (st.active_jobs || []).length > 0;
    quick.disabled = scanning; $("btn-hero-full").disabled = scanning;
    $("btn-quick").disabled = scanning; $("btn-full").disabled = scanning;

    // facts
    const fs = clear($("fact-scan"));
    const active = (st.active_jobs || [])[0];
    const j = st.last_job;
    if (active) fs.append(el("a", { href: "#scan/" + active.id, text: "Scanning now" }));
    else if (!j) fs.append("No scans yet");
    else {
      const cn = j.counts || {};
      fs.append(fmtDay(j.finished || j.started || j.created), el("br"));
      if (cn.malware) fs.append(el("span", { class: "bad-text", text: cn.malware + " malware" }));
      else if (cn.suspicious) fs.append(el("span", { class: "warn-text", text: cn.suspicious + " suspicious" }));
      else if (j.status === "done") fs.append(el("span", { class: "ok-text", text: "Nothing found" }));
      else fs.append(STATUS_WORDS[j.status] || j.status);
    }
    const sigs = (d.updates && d.updates.signatures) || [];
    const newest = Math.max(0, ...sigs.map((s) => Number(s.updated) || 0));
    const missing = sigs.filter((s) => !s.ready).length;
    $("fact-sigs").textContent = newest ? "Updated " + ago(newest) + (missing ? " (" + missing + " not set up)" : "")
      : (sigs.length ? "Not downloaded yet" : "-");
    const sch = v.schedule || {};
    $("fact-next").textContent = sch.mode === "off" ? "Off" : (sch.next ? fmtDay(sch.next) : (v.schedule ? "Not planned" : "-"));
    renderTiles(st, d, v);
    renderFeed(st);
    renderGlance(st, d, v);
  }

  function tile(id, iconCls, stateText, stateCls, big, sub) {
    $(id).querySelector(".ic").className = "ic " + iconCls;
    const s = $(id + "-state");
    s.textContent = stateText; s.className = "state " + stateCls;
    $(id + "-big").textContent = big;
    $(id + "-sub").textContent = sub;
  }
  function renderTiles(st, d, v) {
    const p = d.protection || {}, m = d.modes || {};
    const parts = p.parts || [];
    const on = parts.filter((x) => x.state === "on").length;
    if (m.paused_until) tile("tile-rt", "warn", "Paused", "warn", "Paused", "until " + fmtClock(m.paused_until));
    else if (st.protection && st.protection.alive && parts.length) {
      // a part switched off in Settings (or that Windows doesn't allow) is no reason for amber
      const broken = parts.some((x) => x.state === "error");
      const starting = !broken && parts.some((x) => x.state === "starting");
      if (starting) tile("tile-rt", "", "Starting", "", on + " of " + parts.length, "guard parts running");
      else tile("tile-rt", broken ? "warn" : "ok", broken ? "Needs a look" : "On", broken ? "warn" : "ok", on + " of " + parts.length, "guard parts running");
    } else tile("tile-rt", p.enabled === false ? "" : "warn", "Off", p.enabled === false ? "" : "warn", "Off",
      p.enabled === false ? "switched off in Settings" : "not running");

    const w = d.webblock || {};
    if (!w.available || !w.enabled) tile("tile-web", "", "Off", "", "Off", w.enabled === false ? "switched off in Settings" : "not available");
    else if (!w.total) tile("tile-web", "", "Waiting", "", "0", "lists come with the next update");
    else {
      const hp = (w.hosts && w.hosts.plan) || {};
      const inHosts = Number((hp.block && hp.block.present && hp.block.count) || 0);
      tile("tile-web", "ok", "On", "ok", Number(w.total).toLocaleString(), "bad websites known" +
        (inHosts ? ", " + inHosts.toLocaleString() + " blocked in every browser" : ""));
    }

    const rb = v.rollback, bar = $("tile-rb-bar");
    if (!rb) { tile("tile-rb", "", "", "", "-", ""); bar.hidden = true; }
    else if (!rb.enabled) { tile("tile-rb", "", "Off", "", "Off", "switched off in Settings"); bar.hidden = true; }
    else {
      const u = rb.usage || {};
      tile("tile-rb", rb.alarm ? "warn" : "ok", "On", rb.alarm ? "warn" : "ok", fmtBytes(u.bytes || 0),
        "of " + fmtBytes(u.cap_bytes || 0) + (u.files ? ", " + plural(u.files, "file") : ", first copies being made"));
      bar.hidden = false;
      bar.firstChild.style.width = Math.min(100, Math.round((u.bytes || 0) * 100 / (u.cap_bytes || 1))) + "%";
    }

    const up = (st.updates) || {};
    const app = up.app || {};
    const bad = (up.components || []).some((c) => c.rejected || WARN_STATES.includes(c.state));
    let stText = "Current", stCls = "ok";
    if (up.checking) { stText = "Checking"; stCls = ""; }
    else if (app.offer) { stText = "New version"; stCls = "warn"; }
    else if (bad || (up.stale && up.stale.message)) { stText = "Needs a look"; stCls = "warn"; }
    else if (!up.auto_update) { stText = "Manual"; stCls = ""; }
    if (!up.available) tile("tile-up", "", "", "", "-", up.message || "not available in this copy");
    else if (!up.last_check) tile("tile-up", stCls === "ok" ? "" : stCls, up.checking ? "Checking" : "", "", "Not yet", "checked for updates");
    else tile("tile-up", stCls === "ok" ? "ok" : stCls, stText, stCls, ago(up.last_check).replace(/ ago$/, ""), "since the last check");
  }

  const FEED_LEVEL = { malware: "bad", suspicious: "warn", warning: "warn" };
  function renderFeed(st) {
    const items = [];
    for (const e of (state.prot && state.prot.events) || []) {
      const lvl = FEED_LEVEL[e.level] || "";
      const done = e.action ? (ACTION_WORDS[e.action] || e.action) : (e.state === "resolved" ? "Handled" : "Waiting for you");
      items.push({ t: e.created, cls: lvl, ic: lvl ? "alert" : (e.kind === "usb" ? "usb" : e.kind === "persistence" ? "start" : "check"),
        title: e.title || e.short || "", sub: done, href: "#protection/history" });
    }
    for (const j of st.recent_jobs || []) {
      if (!j.finished && !["running", "queued", "paused"].includes(j.status)) continue;
      const cn = j.counts || {};
      const found = (cn.malware || 0) + (cn.suspicious || 0);
      const running = ["running", "queued"].includes(j.status);
      const tg = j.short_targets || [];
      const where = tg.length > 2 ? tg[0] + " and " + (tg.length - 1) + " more" : tg.join(", ");
      items.push({ t: j.finished || j.started || j.created, cls: cn.malware ? "bad" : found ? "warn" : (j.status === "done" ? "ok" : ""),
        ic: found ? "alert" : (running ? "scan" : "check"),
        title: running ? "Scanning: " + where : "Scan " + (STATUS_WORDS[j.status] || j.status).toLowerCase() + ": " + where,
        sub: countsSummary(cn) || "", href: "#scan/" + j.id });
    }
    const up = st.updates || {};
    if (up.last_check) items.push({ t: up.last_check, cls: "", ic: "down", title: "Checked for updates",
      sub: (up.check && up.check.error) || "Signatures, rules and TacoGuard itself", href: "#home/updates" });
    items.sort((a, b) => b.t - a.t);
    const ul = clear($("feed"));
    for (const it of items.slice(0, 6)) {
      ul.appendChild(el("li", {},
        el("span", { class: "fi " + it.cls }, icon(it.ic)),
        el("span", { class: "what" }, el("b", {}, el("a", { href: it.href, class: "plain", text: it.title, title: it.title })), el("small", { text: it.sub })),
        el("time", { text: fmtClock(it.t) })));
    }
    if (!ul.firstChild) ul.appendChild(el("li", { class: "muted small", text: "Nothing yet. Scans, alerts and updates show up here." }));
  }

  function glanceRow(title, sub, pill) {
    return el("li", {}, el("span", { class: "what", text: title }, el("small", { text: sub })), pill);
  }
  function renderGlance(st, d, v) {
    const ul = clear($("glance"));
    const df = st.defender || {};
    const dfOk = df.level === "ok";
    ul.appendChild(glanceRow("Microsoft Defender", df.level === "checking" || !df.level ? "Checking..." : (dfOk ? "Windows' own antivirus, on and up to date" : (df.message || "")),
      el("span", { class: "pill " + (dfOk ? "" : df.level === "checking" || !df.level ? "off" : "warn"),
        text: dfOk ? "On" : df.level === "checking" || !df.level ? "..." : "Check" })));
    const gm = ((d.modes || st.modes || {}).game_mode) || {};
    ul.appendChild(glanceRow("Game mode", gm.active ? (gm.manual ? "You switched it on" : "Started for " + (gm.reason || "a full-screen program"))
      : (gm.auto ? "Starts by itself for full-screen games" : "Starts only when you switch it on"),
      el("span", { class: "pill " + (gm.active ? "" : "off"), text: gm.active ? "On" : "Off" })));
    const od = v.outdated || {}, last = od.last;
    if (od.enabled || last) {
      let sub = "Not checked yet", pill = el("span", { class: "pill off", text: "-" });
      if (od.running) sub = "Checking...";
      else if (last && last.state === "ok") {
        const progs = last.programs || [], risky = progs.filter((x) => x.often_attacked).length;
        sub = progs.length ? "Updates waiting for " + plural(progs.length, "program") + (risky ? ", " + risky + " to update soon" : "") : "All up to date";
        pill = progs.length ? el("a", { class: "pill link", href: "#protection/outdated", text: "Review" }) : el("span", { class: "pill", text: "OK" });
      } else if (last) sub = last.message || "The check could not be done";
      ul.appendChild(glanceRow("Outdated programs", sub, pill));
    }
    const q = st.quarantine || {};
    ul.appendChild(glanceRow("Quarantine", q.count ? plural(q.count, "file") + " locked away (" + fmtBytes(q.bytes) + ")" : "Locked away, can't run",
      q.count ? el("a", { class: "pill link", href: "#quarantine", text: "Open" }) : el("span", { class: "pill off", text: "Empty" })));
    const l = d.lookup || {};
    if (l.available) {
      const k = l.key || {};
      ul.appendChild(glanceRow("abuse.ch lookups", !k.set ? "Add your free key for MalwareBazaar and URLhaus" : (l.enabled ? "Flagged files are looked up" : "Off in Settings"),
        !k.set ? el("a", { class: "pill link", href: "#settings/key", text: "Add key" }) : el("span", { class: "pill " + (l.enabled ? "" : "off"), text: l.enabled ? "On" : "Off" })));
    }
  }

  function renderSignatures(sig) {
    const ul = clear($("sig-list"));
    if (sig.error) { ul.appendChild(el("li", { class: "muted", text: sig.error })); return; }
    for (const key of ["hash", "bazaar", "yara", "ml", "clamav"]) {
      const s = sig[key];
      if (!s) continue;
      const bits = [];
      if (s.count) bits.push(Number(s.count).toLocaleString() + (Number(s.count) === 1 ? " entry" : " entries"));
      if (s.updated) bits.push("updated " + fmtTime(s.updated));
      if (s.ready && s.version && !/none/.test(s.version)) bits.push("version " + s.version);
      ul.appendChild(el("li", {},
        el("span", { class: "dot " + (s.ready ? "ok" : "none") }),
        el("strong", { text: SIG_NAMES[key] }), " ",
        el("span", { text: s.message || (s.ready ? "Ready" : "Not set up yet") }),
        bits.length ? el("span", { class: "muted small block", text: bits.join(", ") }) : null));
    }
    if (!ul.firstChild) ul.appendChild(el("li", { class: "muted", text: "No signature information yet." }));
  }

  // ---- Updates card (Phase 2) ----------------------------------------------------------------
  const UPDATE_STATE_WORDS = {
    ok: "Up to date", current: "Up to date", up_to_date: "Up to date", updated: "Updated",
    checking: "Checking...", downloading: "Downloading...", staged: "New set ready: switched in after the current scan",
    waiting: "New set ready: switched in after the current scan", failed: "The last check didn't work",
    error: "The last check didn't work", offline: "No internet connection: kept the last set",
    rejected: "Update refused: kept the last good set", missing: "Not installed yet",
    not_installed: "Not installed yet", available: "Update available", disabled: "Turned off in Settings",
    unknown: "Not checked yet", rate_limited: "Waiting a while before asking again",
    not_published: "Nothing published yet",
    expired: "Paused until a new TacoGuard release is published",
  };
  const OK_STATES = ["ok", "current", "up_to_date", "updated", "available"];
  const WARN_STATES = ["failed", "error", "offline", "rejected"];

  function renderUpdates(u, st) {
    const ul = clear($("updates-list"));
    const btn = $("btn-check-updates");
    const stale = $("updates-stale");
    stale.hidden = !(u.stale && u.stale.message);
    stale.textContent = (u.stale && u.stale.message) || "";
    const rej = clear($("updates-rejected"));
    rej.hidden = !(u.rejected || []).length;
    for (const label of u.rejected || []) rej.appendChild(el("p", { text: label + ": " + u.rejected_message }));
    renderAppOffer(u.app || {}, st);

    if (!u.available) {
      ul.appendChild(el("li", { class: "muted", text: u.message || "Automatic updates are not available yet." }));
      btn.disabled = true;
      $("updates-times").textContent = "";
      $("updates-check-state").textContent = "";
      return;
    }
    for (const c of u.components || []) {
      const words = UPDATE_STATE_WORDS[c.state] || "";
      const dot = c.rejected || WARN_STATES.includes(c.state) ? "warn" : (OK_STATES.includes(c.state) ? "ok" : "none");
      const bits = [];
      if (c.version) bits.push("version " + c.version);
      if (c.updated) bits.push("updated " + fmtTime(c.updated));
      ul.appendChild(el("li", {},
        el("span", { class: "dot " + dot }),
        el("strong", { text: c.label }), " ",
        el("span", { text: c.message || words || c.state || "" }),
        bits.length ? el("span", { class: "muted small block", text: bits.join(", ") }) : null,
        c.last_error && c.last_error !== c.message ? el("span", { class: "muted small block", text: c.last_error }) : null));
    }
    if (!ul.firstChild) ul.appendChild(el("li", { class: "muted", text: u.message || "No update information yet." }));
    else if (u.message) ul.appendChild(el("li", { class: "muted", text: u.message }));
    const times = [];
    if (u.last_check) times.push("Last checked " + fmtTime(u.last_check) + ".");
    if (!u.auto_update) times.push("Automatic checks are off (Settings).");
    else if (u.next_check) times.push("Next check " + fmtTime(u.next_check) + ".");
    $("updates-times").textContent = times.join(" ");
    btn.disabled = !!u.checking;
    $("updates-check-state").textContent = u.checking ? "Checking now..." : ((u.check && u.check.error) || "");
  }

  function renderAppOffer(a, st) {
    const box = clear($("app-offer"));
    const offer = a.offer;
    const action = a.state || {};
    const busy = !!action.running || !!a.busy;
    const last = a.last_result;
    if (!offer && !(a.installed && a.previous) && !action.error && !busy && !last) { box.hidden = true; return; }
    box.hidden = false;
    if (last && !busy && !action.error) box.appendChild(el("p", { class: last.ok ? "small" : "warn-text", text: last.message }));
    if (offer) {
      const notes = (offer.notes || "").trim();
      box.appendChild(el("p", { class: "lead", text: "TacoGuard " + offer.version + " is available" +
        (notes ? ": " + notes + (/[.!?]$/.test(notes) ? "" : ".") : ".") }));
    }
    if (busy) {
      box.appendChild(el("p", { text: action.what === "rollback" ? "Going back to the previous version... the page restarts by itself." : "Installing the update... the page restarts by itself." }));
    }
    if (action.error) box.appendChild(el("p", { class: "warn-text", text: action.error }));
    else if (action.message && !busy) box.appendChild(el("p", { class: "small", text: action.message }));
    if (!a.installed) {
      if (offer && a.note) box.appendChild(el("p", { class: "muted small", text: a.note }));
      return;
    }
    const acts = el("div", { class: "actions" });
    if (offer && offer.can_install === false) {
      if (offer.message) box.appendChild(el("p", { class: "muted small", text: offer.message }));
    } else if (offer) {
      acts.appendChild(el("button", { type: "button", class: "btn primary", text: "Install update", disabled: busy,
        onclick: () => installUpdate(offer, a, st) }));
    }
    if (a.previous) {
      acts.appendChild(el("button", { type: "button", class: "btn quiet", text: "Go back to " + a.previous, disabled: busy,
        onclick: () => rollbackApp(a) }));
    }
    if (acts.firstChild) box.appendChild(acts);
  }

  function installUpdate(offer, a, st) {
    act(async () => {
      const scanning = st && (st.active_jobs || []).length;
      const res = await confirmBox({
        title: "Install TacoGuard " + offer.version + "?",
        text: [
          "TacoGuard checks the update's signature again, installs it next to the version you have now (" + a.version + ") and restarts this page. That takes about a minute.",
          scanning ? "A scan is running: let it finish or pause it first. The install won't start while a scan runs."
                   : "Scans must be finished first. Nothing is scanning right now.",
          "If the new version doesn't start properly, TacoGuard goes back to " + a.version + " by itself."],
        ok: "Install update" });
      if (!res.ok) return;
      const out = await api("/api/app/update", { version: offer.version });
      toast(out.message); watchRestart();
    });
  }

  function rollbackApp(a) {
    act(async () => {
      const res = await confirmBox({
        title: "Go back to TacoGuard " + a.previous + "?",
        text: ["TacoGuard switches back to version " + a.previous + " and restarts this page.",
          "Scans must be finished first.",
          "You can install the newer version again later from this card."],
        ok: "Go back" });
      if (!res.ok) return;
      const out = await api("/api/app/rollback", {});
      toast(out.message); watchRestart();
    });
  }

  // After Install update / Go back: the page closes and the other version starts on the same
  // port with a new page key, so wait until it went away and came back, then reload.
  function watchRestart() {
    if (state.restartWatch) return;
    state.restartWatch = true;
    clearTimeout(state.timer);
    const t0 = Date.now();
    let wentDown = false;
    const poll = async () => {
      let up = false;
      try { up = (await fetch("/api/ping", { cache: "no-store" })).ok; } catch (e) { up = false; }
      if (!up) wentDown = true;
      if (up && wentDown) { location.reload(); return; }
      if (up) {
        try {   // still this version: did the install stop with a reason?
          const st = await api("/api/status");
          state.status = st; renderHome();
          const a = (st.updates && st.updates.app && st.updates.app.state) || {};
          if (!a.running && a.error) { state.restartWatch = false; toast(a.error, "warn"); schedule(1500); return; }
        } catch (e) { /* going down */ }
      }
      if (Date.now() - t0 > 180000) {
        state.restartWatch = false;
        toast("TacoGuard's page didn't come back by itself. Start TacoGuard again from its shortcut.", "warn");
        return;
      }
      setTimeout(poll, 2000);
    };
    setTimeout(poll, 1500);
  }

  $("btn-check-updates").addEventListener("click", () => act(async () => {
    $("btn-check-updates").disabled = true;
    const out = await api("/api/updates/check", {});
    toast(out.message);
    schedule(1500);
  }).finally(() => { schedule(1500); }));

  function countsSummary(c) {
    if (!c) return "";
    const parts = [];
    if (c.files !== undefined) parts.push(Number(c.files).toLocaleString() + (Number(c.files) === 1 ? " file" : " files") + " checked");
    if (c.malware) parts.push(c.malware + " malware");
    if (c.suspicious) parts.push(c.suspicious + " suspicious");
    const nc = (Number(c.skipped) || 0) + (Number(c.unreadable) || 0);
    if (nc) parts.push(nc + " not fully checked");
    return parts.join(", ");
  }

  // ---- setup (signatures download) ----------------------------------------------------------
  const STEP_NAMES = { clamav_program: "ClamAV program", clamav_signatures: "ClamAV signatures", yara_rules: "YARA rules" };
  $("btn-setup").addEventListener("click", () => act(async () => {
    $("btn-setup").disabled = true;
    const r = await api("/api/setup", {});
    toast(r.message);
    state.setupWatch = true;
    await refreshSetup();
    schedule(1500);
  }).finally(() => { if (!state.setupWatch) $("btn-setup").disabled = false; }));

  async function refreshSetup() {
    const s = await api("/api/setup");
    $("setup-box").hidden = false;
    $("setup-state").textContent = s.running ? "Working... (started " + fmtTime(s.started) + ")"
      : (s.finished ? "Finished " + fmtTime(s.finished) + "." : "");
    const log = clear($("setup-log"));
    for (const l of (s.lines || []).slice(-12)) log.appendChild(el("li", { text: l.text }));
    const res = clear($("setup-result"));
    if (s.error) res.appendChild(el("li", { class: "warn-text", text: s.error }));
    if (s.result) {
      for (const [k, v] of Object.entries(s.result)) {
        res.appendChild(el("li", {}, el("span", { class: "dot " + (v.ok ? "ok" : "warn") }),
          el("strong", { text: (STEP_NAMES[k] || k) + ": " }), v.ok ? "done. " : "failed. ", v.message || ""));
      }
    }
    if (!s.running) {
      if (state.setupWatch) { state.setupWatch = false; $("btn-setup").disabled = false; }
    }
  }

  // ---- result cards (Scan and Detections) ---------------------------------------------------
  function resultCard(r, after) {
    const card = el("article", { class: "result " + r.level + (r.action ? " handled-" + r.action : "") });
    const head = el("h3", {});
    const body = el("p", { class: "reason", text: r.reason || "" });
    const actions = el("div", { class: "actions" });
    const name = r.short || r.path;
    const btn = (label, cls, fn, title) => el("button", { type: "button", class: "btn " + cls, text: label, title: title, onclick: fn });
    const doQuarantine = () => act(async () => {
      const out = await api("/api/result/" + r.id + "/quarantine", {});
      toast(out.message); after();
    });
    const doTrust = () => act(async () => {
      const res = await confirmBox({
        title: r.level === "malware" ? "Mark as not a threat?" : "Trust this file?",
        text: [name,
          "TacoGuard will remember this exact file by its fingerprint (SHA-256 hash) and won't flag it again, wherever it is. If the file changes, it will be checked again.",
          r.level === "malware" ? "This was a strong match. Only do this if you know where the file came from and trust it." : "Weaker matches like this are often false alarms, for example game mods or tools.",
          "You can undo this any time in the Trusted list."],
        ok: r.level === "malware" ? "Not a threat" : "Trust this file" });
      if (!res.ok) return;
      const out = await api("/api/result/" + r.id + "/trust", {});
      toast(out.message); after();
    });
    const doConfirm = () => act(async () => {
      const out = await api("/api/result/" + r.id + "/confirm", {});
      toast(out.message); after();
    });
    const doRescan = () => act(async () => {
      const out = await api("/api/scan", { targets: [r.path] });
      toast("Scanning " + name + " again.");
      openJob(out.job_id);
    });

    if (r.action === "quarantined") {
      head.textContent = "Quarantined: " + name;
      body.textContent = "It's locked away in encrypted form and can't run. Restore it only if you're sure it's safe. Why it was flagged: " + (r.reason || "");
      actions.appendChild(el("a", { class: "btn quiet", href: "#quarantine", text: "Open quarantine" }));
    } else if (r.action === "deleted") {
      head.textContent = "Deleted for good: " + name;
    } else if (r.action === "trusted") {
      head.textContent = "Trusted: " + name;
      body.textContent = "You said it's not a threat. TacoGuard won't flag this exact file again. You can undo this in the Trusted list.";
    } else if (r.action === "restored") {
      head.textContent = "Restored: " + name;
      body.textContent = "You put this file back from quarantine. Why it was flagged: " + (r.reason || "");
      actions.append(btn("Scan again", "quiet", doRescan));
    } else if (r.level === "malware") {
      head.textContent = "Malware found: " + name;
      actions.append(btn("Quarantine", "danger", doQuarantine), btn("Not a threat", "quiet", doTrust));
      if (r.action !== "confirmed") actions.append(btn("It's a threat", "link", doConfirm, "Records that you agree. TacoGuard remembers your choice."));
    } else {
      head.textContent = "Suspicious (not quarantined): " + name;
      actions.append(btn("Scan again", "quiet", doRescan), btn("Trust this file", "quiet", doTrust), btn("Quarantine", "warn", doQuarantine));
      if (r.action !== "confirmed") actions.append(btn("It's a threat", "link", doConfirm, "Records that you agree. TacoGuard remembers your choice."));
    }
    if (canLookUp(r) && r.action !== "deleted") {
      actions.append(btn("Look up", "link", () => lookUp({ result_id: r.id }, after),
        "Asks MalwareBazaar whether it knows this exact file. Only its fingerprint (SHA-256 hash) is sent."));
    }
    card.append(head);
    if (r.ml_score !== null && r.ml_score !== undefined) {
      card.appendChild(el("p", { class: "ml-line", text: "ML score " + Number(r.ml_score).toFixed(2) +
        (r.signature_match ? ", and a signature or rule matched too." : ", no signature match.") }));
    }
    card.append(body);
    if (r.lookup) card.appendChild(lookupLine(r.lookup));
    if (r.action === "confirmed") card.appendChild(el("p", { class: "tag", text: "You confirmed this is a threat." }));
    const meta = [];
    if (r.path && r.path !== name) meta.push(r.path);
    if (r.size) meta.push(fmtBytes(r.size));
    if (r.created) meta.push("found " + fmtTime(r.created));
    if (meta.length) card.appendChild(el("p", { class: "muted small", text: meta.join("  |  ") }));
    if (actions.firstChild) card.appendChild(actions);
    return card;
  }

  function notCheckedItem(r) {
    const what = r.status === "skipped" ? "Skipped" : r.status === "unreadable" ? "Couldn't read" : "Partly checked";
    return el("li", {}, el("span", { class: "nc-kind", text: what }), " ", el("span", { class: "nc-path", text: r.short || r.path }),
      el("span", { class: "muted small block", text: r.reason || (r.notes || []).join(" ") }));
  }

  // ---- Scan ------------------------------------------------------------------------------------
  async function loadQuick() {
    if (state.quickLoaded) return;
    await act(async () => {
      const b = await api("/api/browse?path=");
      state.quickLoaded = true;
      const q = clear($("quick-picks"));
      for (const p of b.quick || []) {
        q.appendChild(el("button", { type: "button", class: "btn quiet pick", title: p.path, text: p.label, onclick: () => addTarget(p.path) }));
      }
      renderBrowse(b);
    });
  }

  async function browseTo(path) {
    await act(async () => {
      $("browse-error").hidden = true;
      const b = await api("/api/browse?path=" + encodeURIComponent(path));
      renderBrowse(b);
    }).catch(() => {});
  }
  function renderBrowse(b) {
    state.browsePath = b.path || "";
    $("browse-add").disabled = !state.browsePath;
    drawBrowse($("browse-crumbs"), $("browse-list"), b, browseTo);
  }
  // The folder list of one /api/browse answer (Scan tab and the Settings folder pickers).
  function drawBrowse(crumbsBox, listBox, b, go) {
    const crumbs = clear(crumbsBox);
    crumbs.appendChild(el("button", { type: "button", class: "crumb", text: "This PC", onclick: () => go("") }));
    if (b.path) {
      const parts = b.path.replace(/\\+$/, "").split("\\");
      let acc = "";
      parts.forEach((p, i) => {
        acc = i === 0 ? p + "\\" : (acc.endsWith("\\") ? acc : acc + "\\") + p;
        const target = acc;
        crumbs.append(el("span", { class: "sep", text: ">" }), el("button", { type: "button", class: "crumb", text: p, onclick: () => go(target) }));
      });
    }
    const list = clear(listBox);
    if (b.parent) list.appendChild(el("li", {}, el("button", { type: "button", class: "folder up", text: ".. (up one level)", onclick: () => go(b.parent) })));
    for (const f of b.folders || []) {
      list.appendChild(el("li", {}, el("button", { type: "button", class: "folder", text: f.name, title: f.path, onclick: () => go(f.path) })));
    }
    if (!(b.folders || []).length) list.appendChild(el("li", { class: "muted small", text: b.drives ? "No drives found." : "No sub-folders here." }));
  }
  $("browse-add").addEventListener("click", () => { if (state.browsePath) addTarget(state.browsePath); });
  $("typed-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const v = $("typed-path").value.trim().replace(/^"|"$/g, "");
    if (v) { addTarget(v); $("typed-path").value = ""; }
  });

  function addTarget(p) {
    if (!state.targets.some((t) => t.toLowerCase() === p.toLowerCase())) state.targets.push(p);
    renderTargets();
  }
  function renderTargets() {
    const ul = clear($("targets"));
    if (!state.targets.length) ul.appendChild(el("li", { class: "muted", text: "Nothing picked yet." }));
    state.targets.forEach((t, i) => {
      ul.appendChild(el("li", { class: "chip" }, el("span", { text: t }),
        el("button", { type: "button", class: "x", "aria-label": "Remove " + t, title: "Remove", text: "x",
          onclick: () => { state.targets.splice(i, 1); renderTargets(); } })));
    });
    $("btn-start").disabled = !state.targets.length;
  }
  $("btn-start").addEventListener("click", () => act(async () => {
    $("btn-start").disabled = true;
    try {
      const out = await api("/api/scan", { targets: state.targets });
      state.targets = []; renderTargets();
      openJob(out.job_id);
    } finally { $("btn-start").disabled = !state.targets.length; }
  }));

  function openJob(id) {
    state.jobId = id; state.jobSig = ""; state.notCheckedShown = 0;
    if (location.hash !== "#scan/" + id) location.hash = "#scan/" + id; else renderScan(true);
    schedule(300);
  }

  async function renderScan(force) {
    const st = state.status;
    if (st) renderHistory(st.recent_jobs || []);
    if (!state.jobId && st) {
      const j = (st.active_jobs || [])[0];
      if (j && j.id !== state.closedJob) state.jobId = j.id;
    }
    const box = $("scan-current");
    if (!state.jobId) { clear(box); return; }
    let data;
    try { data = await api("/api/scan/" + state.jobId); }
    catch (e) { clear(box).appendChild(el("p", { class: "banner warn", text: e.message })); state.jobId = null; return; }
    const sig = JSON.stringify([data.job.status, data.totals, (data.detections || []).map((r) => r.id + r.action)]);
    renderJobHeader(box, data.job);
    if (force || sig !== state.jobSig) { state.jobSig = sig; renderJobResults(data); }
  }

  function renderJobHeader(box, j) {
    let head = box.querySelector(".job");
    if (!head) {
      clear(box);
      head = el("div", { class: "panel job" });
      box.append(head, el("div", { id: "job-results" }));
    }
    clear(head);
    const active = j.status === "running" || j.status === "queued";
    head.appendChild(el("div", { class: "job-title" },
      el("h2", { text: (STATUS_WORDS[j.status] || j.status) + ": " + (j.short_targets || []).join(", ") }),
      el("button", { type: "button", class: "btn link", text: "Close", onclick: () => { state.closedJob = j.id; state.jobId = null; clear(box); if (location.hash !== "#scan") location.hash = "#scan"; } })));
    if (j.message) head.appendChild(el("p", { text: j.message }));
    if (active && j.current_short) head.appendChild(el("p", { class: "current small" }, el("span", { class: "muted", text: "Now checking: " }), el("span", { text: j.current_short })));
    const c = j.counts || {};
    const total = Number(c.total_files || c.files_total || c.total || 0);
    if (total > 0) {
      const pct = Math.min(100, Math.round((Number(c.files) || 0) * 100 / total));
      const bar = el("div", { class: "bar", role: "progressbar", "aria-valuenow": pct, "aria-valuemin": 0, "aria-valuemax": 100 }, el("span", {}));
      bar.firstChild.style.width = pct + "%";
      head.appendChild(bar);
    } else if (active) {
      head.appendChild(el("div", { class: "bar busy", "aria-hidden": "true" }, el("span", {})));
    }
    head.appendChild(countsGrid(c));
    const times = [];
    if (j.started) times.push("Started " + fmtTime(j.started));
    const secs = c.seconds || (j.started ? (j.finished || Date.now() / 1000) - j.started : 0);
    if (secs) times.push((active ? "running for " : "took ") + fmtDuration(secs));
    if (times.length) head.appendChild(el("p", { class: "muted small", text: times.join(", ") }));
    const acts = el("div", { class: "actions" });
    const control = (what, label, cls) => el("button", { type: "button", class: "btn " + cls, text: label, onclick: () => act(async () => {
      const out = await api("/api/scan/" + j.id + "/" + what, {});
      toast(out.message); schedule(300);
    }) });
    if (j.status === "running" || j.status === "queued") acts.append(control("pause", "Pause", "quiet"), control("cancel", "Cancel", "quiet"));
    if (j.status === "paused" || j.status === "interrupted") acts.append(control("resume", "Resume", "primary"), control("cancel", "Cancel", "quiet"));
    if (acts.firstChild) head.appendChild(acts);
  }

  const COUNT_LABELS = { files: "Files checked", bytes: "Data read", clean: "Clean", malware: "Malware", suspicious: "Suspicious",
                         skipped: "Skipped", unreadable: "Couldn't read", trusted: "Trusted, not checked", incomplete: "Partly checked",
                         archives_members: "Files inside archives" };
  function countsGrid(c) {
    const grid = el("dl", { class: "counts" });
    const always = ["files", "bytes", "clean", "malware", "suspicious"];
    const keys = Object.keys(COUNT_LABELS).filter((k) => c[k] !== undefined && (always.includes(k) || Number(c[k])))
      .concat(Object.keys(c).filter((k) => !(k in COUNT_LABELS) && !/total|seconds/.test(k) && typeof c[k] === "number"));
    for (const k of keys) {
      const v = k === "bytes" ? fmtBytes(c[k]) : Number(c[k]).toLocaleString();
      const cls = k === "malware" && c[k] ? "bad-text" : (k === "suspicious" && c[k] ? "warn-text" : "");
      grid.appendChild(el("div", {}, el("dt", { text: COUNT_LABELS[k] || k.replace(/_/g, " ") }), el("dd", { class: cls, text: v })));
    }
    return grid;
  }

  function renderJobResults(data) {
    const box = clear($("job-results"));
    const det = data.detections || [];
    const reload = () => { state.jobSig = ""; renderScan(true); tick(); };
    if (det.length) {
      box.appendChild(el("h2", { text: "Found (" + data.totals.detections + ")" }));
      for (const r of det) box.appendChild(resultCard(r, reload));
    } else if (data.job.status === "done") {
      box.appendChild(el("p", { class: "banner ok", text: "No malware or suspicious files found." }));
    }
    if (data.totals.trusted) box.appendChild(el("p", { class: "muted small", text: plural(data.totals.trusted, "file was", "files were") + " skipped because you trust them." }));
    const nc = data.not_checked || [];
    if (data.totals.not_checked) {
      const det2 = el("details", { class: "notchecked" }, el("summary", { text: "Not fully checked (" + data.totals.not_checked + ")" }));
      det2.appendChild(el("p", { class: "muted small", text: "These files were skipped or could only be checked in part. The reason is next to each one." }));
      const ul = el("ul", { class: "nc-list" });
      for (const r of nc) ul.appendChild(notCheckedItem(r));
      det2.appendChild(ul);
      let shown = nc.length;
      if (data.totals.not_checked > shown) {
        const more = el("button", { type: "button", class: "btn quiet", text: "Show more", onclick: () => act(async () => {
          const page = await api("/api/scan/" + data.job.id + "?section=not_checked&offset=" + shown + "&limit=200");
          for (const r of page.not_checked || []) ul.appendChild(notCheckedItem(r));
          shown += (page.not_checked || []).length;
          if (shown >= data.totals.not_checked) more.remove();
        }) });
        det2.appendChild(more);
      }
      box.appendChild(det2);
    }
  }

  function renderHistory(list) {
    const ul = clear($("scan-history"));
    if (!list.length) { ul.appendChild(el("li", { class: "muted", text: "No scans yet." })); return; }
    for (const j of list) {
      const acts = [el("button", { type: "button", class: "btn quiet", text: "View", onclick: () => openJob(j.id) })];
      if (j.status === "paused" || j.status === "interrupted") {
        acts.push(el("button", { type: "button", class: "btn quiet", text: "Resume", onclick: () => act(async () => {
          const out = await api("/api/scan/" + j.id + "/resume", {}); toast(out.message); openJob(j.id);
        }) }));
      }
      ul.appendChild(el("li", {},
        el("div", {}, el("strong", { text: (j.short_targets || []).join(", ") }),
          el("span", { class: "muted small block", text: [STATUS_WORDS[j.status] || j.status, fmtTime(j.created), countsSummary(j.counts)].filter(Boolean).join(". ") })),
        el("div", { class: "actions tight" }, acts)));
    }
  }

  // ---- Detections ------------------------------------------------------------------------------
  async function loadDetections() {
    await act(async () => {
      const d = await api("/api/detections?limit=500");
      const open = clear($("det-open")), handled = clear($("det-handled"));
      let nOpen = 0, nHandled = 0;
      const rank = (r) => (r.level === "malware" ? 0 : 1);
      const sorted = d.detections.slice().sort((a, b) => rank(a) - rank(b) || b.id - a.id);
      for (const r of sorted) {
        const waiting = !r.action || r.action === "confirmed" || r.action === "restored";
        (waiting ? open : handled).appendChild(resultCard(r, () => { loadDetections(); tick(); }));
        if (waiting) nOpen++; else nHandled++;
      }
      if (!nOpen) open.appendChild(el("p", { class: "muted empty", text: "Nothing waiting." }));
      $("det-handled-count").textContent = nHandled;
    });
  }

  // ---- Quarantine ------------------------------------------------------------------------------
  async function loadQuarantine() {
    await act(async () => {
      const d = await api("/api/quarantine");
      $("q-summary").textContent = (d.message ? d.message + " " : "") + (d.items.length
        ? plural(d.items.length, "file") + ", using " + fmtBytes(d.bytes) + " of disk space."
        : "Quarantine is empty.");
      const box = clear($("q-list"));
      for (const q of d.items) box.appendChild(quarantineCard(q));
    });
  }
  function quarantineCard(q) {
    const name = q.short || q.original_path;
    const restore = () => act(async () => {
      const res = await confirmBox({
        title: "Put this file back?",
        text: [name,
          "TacoGuard will decrypt it and put it back at " + q.original_path + " (or next to it with a new name if that name is taken now).",
          "Once it's back it can run again. Restore it only if you're sure it's safe."],
        check: "Also trust it, so TacoGuard doesn't flag this exact file again",
        ok: "Restore" });
      if (!res.ok) return;
      const out = await api("/api/quarantine/" + q.id + "/restore", { trust: res.checked });
      toast(out.message); loadQuarantine(); tick();
    });
    const del = () => act(async () => {
      const res = await confirmBox({
        title: "Delete this file for good?",
        text: [name,
          "The encrypted copy in quarantine will be erased. TacoGuard keeps no other copy, so this can't be undone."],
        ok: "Delete for good", danger: true });
      if (!res.ok) return;
      const out = await api("/api/quarantine/" + q.id + "/delete", {});
      toast(out.message); loadQuarantine(); tick();
    });
    return el("article", { class: "result quarantined" },
      el("h3", { text: name }),
      el("p", { class: "reason", text: q.reason || "" }),
      el("p", { class: "muted small", text: ["Quarantined " + fmtTime(q.created), fmtBytes(q.size), q.original_path].join("  |  ") }),
      el("div", { class: "actions" },
        el("button", { type: "button", class: "btn quiet", text: "Restore", onclick: restore }),
        el("button", { type: "button", class: "btn quiet danger-text", text: "Delete for good", onclick: del })));
  }

  // ---- Trusted ---------------------------------------------------------------------------------
  async function loadTrusted() {
    await act(async () => {
      const d = await api("/api/allowlist");
      const box = clear($("trusted-list"));
      if (!d.items.length) { box.appendChild(el("p", { class: "muted empty", text: "Your trusted list is empty." })); return; }
      const ul = el("ul", { class: "trusted" });
      for (const it of d.items) {
        ul.appendChild(el("li", {},
          el("div", {},
            el("span", { class: "nc-kind", text: it.kind === "folder" ? "Folder" : "File" }), " ",
            el("span", { class: it.kind === "hash" ? "mono" : "", text: it.short, title: it.value }),
            el("span", { class: "muted small block", text: [it.note, "added " + fmtTime(it.created)].filter(Boolean).join(". ") })),
          el("button", { type: "button", class: "btn quiet", text: "Remove", onclick: () => act(async () => {
            const out = await api("/api/allowlist/" + it.id + "/remove", {}); toast(out.message); loadTrusted();
          }) })));
      }
      box.appendChild(el("div", { class: "panel" }, ul));
    });
  }
  function trustForm(formId, inputId, kind) {
    $(formId).addEventListener("submit", (e) => {
      e.preventDefault();
      const v = $(inputId).value.trim();
      if (!v) return;
      act(async () => {
        const out = await api("/api/allowlist", { kind: kind, value: v });
        $(inputId).value = ""; toast(out.message); loadTrusted();
      });
    });
  }
  trustForm("trust-folder-form", "trust-folder", "folder");
  trustForm("trust-hash-form", "trust-hash", "hash");

  // ---- Settings --------------------------------------------------------------------------------
  async function loadSettings() {
    await act(async () => {
      const s = await api("/api/settings");
      fillLimits(s);
      fillPhase2(s);
      fillPhase3(s);
      fillPhase4(s);
      fillPhase5(s);
      fillForm($("sched-form"), s); syncSched();
      fillForm($("abuse-form"), s);
      loadPhase5();
      loadWeb();
      renderSigners(s.signers || []);
      loadLearned();
      const ep = clear($("endpoints"));
      for (const e of s.endpoints) {
        ep.appendChild(el("div", { class: "endpoint" },
          el("p", {}, el("code", { text: e.host })),
          el("dl", { class: "kv" },
            el("dt", { text: "Why" }), el("dd", { text: e.why }),
            el("dt", { text: "When" }), el("dd", { text: e.when }),
            el("dt", { text: "What it sends" }), el("dd", { text: e.sends }))));
      }
      const lic = clear($("licenses"));
      lic.appendChild(el("p", { class: "muted", text: s.app + " " + s.version + " is open source under the Apache License 2.0. It uses the tools and rule sets below; each keeps its own license." }));
      if (!s.licenses.length) lic.appendChild(el("p", { class: "muted small", text: "The license list (THIRD_PARTY_LICENSES.md) was not found next to the program." }));
      s.licenses.forEach((l, i) => {
        const d = el("details", { class: "license", open: i < 2 }, el("summary", { text: l.name }));
        for (const b of l.blocks || []) d.appendChild(b.type === "table" ? licenseTable(b) : el("p", { class: "small", text: b.text }));
        lic.appendChild(d);
      });
      const paths = clear($("paths"));
      for (const [k, v] of [["Data folder", s.data_dir], ["Quarantine", s.quarantine_dir], ["Logs", s.log_dir], ["Version", s.version]]) {
        paths.append(el("dt", { text: k }), el("dd", { class: "mono", text: v }));
      }
      state.settingsLoaded = true;
    });
  }

  // The plain switch forms: a checkbox, select, number or one-per-line box per setting, named
  // like the setting. data-num on a select sends a number; data-scale on a number multiplies.
  function fillForm(f, s) {
    for (const input of f.querySelectorAll("[name]")) {
      const v = s[input.name];
      if (v === undefined) continue;
      if (input.type === "checkbox") input.checked = !!v;
      else if (input.tagName === "TEXTAREA") input.value = (v || []).join("\n");
      else if (input.type === "number") { const sc = Number(input.dataset.scale || 1); input.value = sc > 1 ? Math.round(v / sc) : v; }
      else input.value = String(v);
    }
  }
  function formBody(f, names) {
    const body = {};
    for (const input of f.querySelectorAll("[name]")) {
      if (names && !names.includes(input.name)) continue;
      if (input.type === "checkbox") body[input.name] = input.checked;
      else if (input.tagName === "TEXTAREA") body[input.name] = input.value.split(/[\r\n,]+/).map((x) => x.trim()).filter(Boolean);
      else if (input.type === "number") { if (input.value !== "") body[input.name] = Number(input.value) * Number(input.dataset.scale || 1); }
      else if (input.tagName === "SELECT" && input.dataset.num) body[input.name] = Number(input.value);
      else body[input.name] = input.value;
    }
    return body;
  }
  function plainForm(formId, msgId, after) {
    $(formId).addEventListener("submit", (e) => {
      e.preventDefault();
      act(async () => {
        const out = await api("/api/settings", formBody(e.target));
        $(msgId).textContent = out.message;
        fillForm(e.target, out.settings);
        if (after) after(out);
        tick();
      });
    });
  }
  function syncSched() {
    const f = $("sched-form"), mode = f.elements.scheduled_scan.value;
    f.elements.scheduled_scan_day.disabled = mode !== "weekly";
    f.elements.scheduled_scan_hour.disabled = mode === "off";
  }
  $("sched-form").elements.scheduled_scan.addEventListener("change", syncSched);
  plainForm("sched-form", "sched-msg", () => { syncSched(); loadPhase5(); });
  plainForm("abuse-form", "abuse-msg", () => { loadPhase5(); scheduleDash(0); });
  function cellContent(text) {
    // links in the license table become real links (opened in a new tab); everything else is text
    const m = /^https:\/\/[^\s]+$/.exec(text);
    return m ? el("a", { href: text, target: "_blank", rel: "noopener noreferrer", text: text.replace(/^https:\/\//, "") }) : text;
  }
  function licenseTable(b) {
    const t = el("table", { class: "lic-table" });
    t.appendChild(el("thead", {}, el("tr", {}, b.header.map((h) => el("th", { text: h })))));
    const tb = el("tbody", {});
    for (const row of b.rows) {
      tb.appendChild(el("tr", {}, row.map((c, i) => el("td", { "data-label": b.header[i] || "" }, cellContent(c)))));
    }
    t.appendChild(tb);
    return el("div", { class: "table-wrap" }, t);
  }
  function fillLimits(s) {
    const f = $("limits-form");
    for (const input of f.querySelectorAll("input[type=number]")) {
      const scale = Number(input.dataset.scale || 1);
      const v = s.limits[input.name];
      if (v === undefined) continue;
      input.value = scale > 1 ? Math.round(v / scale) : v;
      const ed = s.editable[input.name];
      if (ed) { input.min = scale > 1 ? Math.ceil(ed.min / scale) : ed.min; input.max = scale > 1 ? Math.floor(ed.max / scale) : ed.max; }
    }
    f.elements.scan_priority.value = s.scan_priority;
    f.elements.clamav_threads.value = s.clamav_threads;
    f.elements.clamav_threads.max = s.clamav_threads_max;
    f.elements.trust_signed_programs.checked = !!s.trust_signed_programs;
  }
  $("limits-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const f = e.target, body = {};
    for (const input of f.querySelectorAll("input[type=number]")) {
      if (input.value === "") continue;
      const scale = Number(input.dataset.scale || 1);
      body[input.name] = Number(input.value) * scale;
    }
    body.scan_priority = f.elements.scan_priority.value;
    body.trust_signed_programs = f.elements.trust_signed_programs.checked;
    act(async () => {
      const out = await api("/api/settings", body);
      $("limits-msg").textContent = out.message;
      fillLimits(out.settings);
    });
  });

  // ---- Settings: updates, ML, learning (Phase 2) ----------------------------------------------
  const MB = 1048576;
  function fillPhase2(s) {
    const f = $("phase2-form");
    f.elements.auto_update.checked = !!s.auto_update;
    f.elements.update_interval_h.value = s.update_interval_h;
    f.elements.ml_enabled.checked = !!s.ml_enabled;
    f.elements.ml_max_file_size.value = Math.round(Number(s.ml_max_file_size) / MB);
    f.elements.learning_enabled.checked = !!s.learning_enabled;
    f.elements.update_interval_h.disabled = !s.auto_update;
  }
  $("phase2-form").elements.auto_update.addEventListener("change", (e) => {
    $("phase2-form").elements.update_interval_h.disabled = !e.target.checked;
  });
  $("phase2-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const f = e.target;
    const body = { auto_update: f.elements.auto_update.checked, ml_enabled: f.elements.ml_enabled.checked,
                   learning_enabled: f.elements.learning_enabled.checked };
    if (f.elements.update_interval_h.value !== "") body.update_interval_h = Number(f.elements.update_interval_h.value);
    if (f.elements.ml_max_file_size.value !== "") body.ml_max_file_size = Number(f.elements.ml_max_file_size.value) * MB;
    act(async () => {
      const out = await api("/api/settings", body);
      $("phase2-msg").textContent = out.message;
      fillPhase2(out.settings);
      loadLearned();
      tick();
    });
  });

  function renderSigners(list) {
    const box = clear($("signers"));
    if (!list.length) return;
    box.appendChild(el("h3", { text: "Who signs TacoGuard's own updates" }));
    box.appendChild(el("p", { class: "muted small", text: "TacoGuard installs its own updates (the app and the ML model) only when they are signed by these keys. They are built into TacoGuard." }));
    const ul = el("ul", { class: "nc-list" });
    for (const k of list) {
      ul.appendChild(el("li", {}, el("span", { class: "mono", text: k.keyid }), " ",
        el("span", { class: "muted small", text: [k.keytype, (k.roles || []).join(" and ")].filter(Boolean).join(", ") })));
    }
    box.appendChild(ul);
  }

  const ENGINE_LABELS = { clamav: "ClamAV", yara: "YARA rule", ml: "ML model", hash: "Known-bad list", bazaar: "MalwareBazaar" };
  async function loadLearned() {
    await act(async () => {
      const d = await api("/api/learning");
      const intro = [];
      if (!d.enabled) intro.push("Learning from your choices is off, so nothing below is used right now.");
      intro.push(d.confirmed_count
        ? "Your own known-bad list holds " + plural(d.confirmed_count, "file") + " you confirmed as a threat."
        : "Your own known-bad list is empty (files you mark \"It's a threat\" go there).");
      if (!d.rules.length) intro.push("No rules yet. When you mark " + d.threshold + " different files that matched the same rule as not a threat, that rule shows up here and counts for less.");
      $("learned-intro").textContent = intro.join(" ");
      const ul = clear($("learned-list"));
      for (const r of d.rules) {
        const forgotten = r.state === "forgotten";
        ul.appendChild(el("li", {},
          el("div", {},
            el("span", { class: "nc-kind", text: ENGINE_LABELS[r.engine] || r.engine }), " ",
            el("span", { class: "mono", text: r.rule }),
            el("span", { class: "muted small block", text: plural(r.safe_files, "file") + " marked safe" +
              (r.since ? ", since " + fmtTime(r.since) : "") + ". " + (r.state_text || "") })),
          el("button", { type: "button", class: "btn quiet", text: forgotten ? "Use again" : "Forget",
            title: forgotten ? "Use what you taught TacoGuard about this rule again" : "This rule counts normally again and TacoGuard stops learning from it",
            onclick: () => act(async () => {
              const out = await api("/api/learning/" + (forgotten ? "restore" : "forget"), { engine: r.engine, rule: r.rule });
              toast(out.message); loadLearned();
            }) })));
      }
    });
  }

  $("btn-quit").addEventListener("click", () => act(async () => {
    const res = await confirmBox({ title: "Stop TacoGuard?",
      text: ["Real-time protection and this page stop until you start TacoGuard again from the Start menu.",
        "Microsoft Defender keeps protecting your PC."], ok: "Stop TacoGuard" });
    if (!res.ok) return;
    const out = await api("/api/quit", {});
    clearTimeout(state.timer);
    toast(out.message);
  }));

  // ---- Protection (Phase 3: real-time protection) -----------------------------------------------
  // Polled every 3 s while the tab is open and the window visible, else every 30 s (tab badge).
  function scheduleProt(ms) { clearTimeout(state.protTimer); state.protTimer = setTimeout(protTick, ms); }
  async function protTick() {
    clearTimeout(state.protTimer);
    try {
      const p = await api("/api/protection");
      state.prot = p;
      renderProtBadge(p);
      renderOverview();
      if (state.view === "protection") {
        renderProtection(p);
        if (Date.now() - (state.p5At || 0) > 15000) loadPhase5();
      }
    } catch (e) { /* offline banner is shown by api() */ }
    scheduleProt(state.view === "protection" && document.visibilityState === "visible" ? 3000 : 30000);
  }
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible" && state.view === "protection") scheduleProt(0);
  });

  function renderProtBadge(p) {
    const c = p.counts || {};
    const badge = $("badge-protection");
    badge.hidden = !c.attention;
    badge.textContent = c.attention || "";
    badge.className = "badge" + (c.malware ? " bad" : " warn");
  }

  const GUARD_DOTS = { on: "ok", warn: "warn", error: "warn", starting: "none", off: "none", unavailable: "none" };
  const PART_WORDS = { on: "On", off: "Off (Settings)", starting: "Starting...", error: "Not working" };
  const LEVEL_WORDS = { malware: "Malware", suspicious: "Suspicious", warning: "Needs a look", info: "Note" };
  const ACTION_WORDS = { auto_kept: "Recorded by TacoGuard (nothing for you to do)", resumed: "You let it run again", ended: "You ended it", quarantined: "Quarantined",
                         trusted: "You trusted it", kept: "You kept it", undone: "You undid it",
                         restored: "You put it back", dismissed: "Dismissed" };

  function renderProtection(p) {
    renderGuardStatus(p.guard || {}, p.autostart || {});
    renderCfa(p.cfa || {});
    const sig = JSON.stringify([p.paused, p.startup, p.startup_undone, p.attention, (p.events || []).map((e) => [e.id, e.state, e.action])]);
    if (sig === state.protSig) return;
    state.protSig = sig;
    renderAttention(p);
    renderUndone(p.startup_undone || []);
    renderHistory3(p.events || []);
  }

  function renderGuardStatus(g, a) {
    $("prot-summary").textContent = g.summary || "";
    $("prot-dot").className = "dot " + (GUARD_DOTS[g.state] || "none");
    const note = $("prot-note");
    note.hidden = !g.note;
    note.textContent = g.note || "";
    const ul = clear($("prot-parts"));
    for (const part of g.parts || []) {
      const bits = [];
      if ((part.short_watched || []).length) bits.push(part.short_watched.join(", "));
      if (part.checked) bits.push(Number(part.checked).toLocaleString() + " checked so far");
      ul.appendChild(el("li", {},
        el("span", { class: "dot " + ({ on: "ok", error: "warn" }[part.state] || "none") }),
        el("strong", { text: part.label }), " ",
        el("span", { text: part.message || PART_WORDS[part.state] || part.state }),
        bits.length ? el("span", { class: "muted small block", text: bits.join(". ") }) : null));
    }
    $("prot-autostart").textContent = a.installed ? (a.message || "")
      : "This copy runs from its project folder, so it doesn't start by itself when you sign in.";
  }

  function renderCfa(c) {
    $("cfa-state").textContent = c.message || "";
    $("cfa-dot").className = "dot " + ({ on: "ok", audit: "none", off: "none" }[c.state] || "none");
    $("cfa-note").hidden = !c.note;
    $("cfa-note").textContent = c.note || "";
  }

  function protAction(path, body, confirmOpt) {
    return act(async () => {
      if (confirmOpt) {
        const res = await confirmBox(confirmOpt);
        if (!res.ok) return;
      }
      const out = await api(path, body);
      toast(out.message);
      state.protSig = "";
      protTick(); tick();
    });
  }

  function cardBtn(label, cls, fn, title) {
    return el("button", { type: "button", class: "btn " + cls, text: label, title: title, onclick: fn });
  }

  function renderAttention(p) {
    const box = clear($("prot-attention"));
    for (const pr of p.paused || []) box.appendChild(pausedCard(pr));
    for (const s of p.startup || []) box.appendChild(startupCard(s));
    const rank = { malware: 0, warning: 1, suspicious: 2, info: 3 };
    const evs = (p.attention || []).slice().sort((a, b) => (rank[a.level] ?? 4) - (rank[b.level] ?? 4) || b.id - a.id);
    for (const e of evs) box.appendChild(eventCard(e));
    if (!box.firstChild) box.appendChild(el("p", { class: "muted empty", text: "Nothing needs you right now." }));
  }

  function pausedCard(pr) {
    const ev = pr.event || {};
    const name = pr.short || pr.name || "this program";
    const card = el("article", { class: "result " + (ev.level === "malware" ? "malware" : "warning") });
    card.appendChild(el("h3", { text: "Paused: " + name }));
    if (ev.title && ev.title.indexOf(name) < 0) card.appendChild(el("p", { class: "ml-line", text: ev.title }));
    card.appendChild(el("p", { class: "reason", text: ev.message || pr.reason || "" }));
    card.appendChild(el("p", { class: "small", text: "The program is frozen until you choose: Resume lets it carry on, End it closes it, Quarantine closes it and locks its file away." }));
    const meta = ["Paused " + fmtTime(pr.paused_at)];
    if (pr.name) meta.push(pr.name + " (process " + pr.pid + ")");
    if (pr.exe && pr.exe !== name) meta.push(pr.exe);
    card.appendChild(el("p", { class: "muted small", text: meta.join("  |  ") }));
    const send = (action, confirmOpt) => () => protAction("/api/protection/paused", { id: pr.id, action: action }, confirmOpt);
    card.appendChild(el("div", { class: "actions" },
      cardBtn("Resume", "quiet", send("resume")),
      cardBtn("End it", "warn", send("end", {
        title: "End this program?",
        text: [name, "TacoGuard closes the paused program now. Anything it hadn't saved is lost.",
          "Its file stays where it is, so you can scan it or quarantine it afterwards."],
        ok: "End it", danger: true })),
      cardBtn("Quarantine", "danger", send("quarantine", {
        title: "End it and quarantine its file?",
        text: [pr.exe || name, "TacoGuard closes the paused program, then locks its file away in encrypted form so it can't run.",
          "If it turns out to be safe, you can restore it from the Quarantine tab."],
        ok: "Quarantine", danger: true }))));
    return card;
  }

  function startupCard(s) {
    const ev = s.event || {};
    const card = el("article", { class: "result " + ({ malware: "malware", suspicious: "suspicious", info: "info" }[ev.level] || "warning") });
    card.appendChild(el("h3", { text: "New start-up entry: '" + (s.name || "") + "'" }));
    card.appendChild(el("p", { class: "small", text: (s.location || "") + (s.short_target ? ". It starts " + s.short_target : "") }));
    if (s.command) card.appendChild(el("p", { class: "mono small cmd", text: s.command }));
    if (ev.message) card.appendChild(el("p", { class: "reason", text: ev.message }));
    card.appendChild(el("p", { class: "muted small", text: "Programs often add an entry like this when you install or update them. If you didn't just install something, Undo it: TacoGuard keeps a copy, so you can put it back." }));
    card.appendChild(el("p", { class: "muted small", text: "Noticed " + fmtTime(s.first_seen) }));
    const send = (action) => () => protAction("/api/protection/startup", { key: s.key, action: action });
    card.appendChild(el("div", { class: "actions" },
      cardBtn("Keep", "quiet", send("keep")), cardBtn("Undo", "warn", send("undo"))));
    return card;
  }

  function renderUndone(list) {
    const box = clear($("prot-undone"));
    $("prot-undone-box").hidden = !list.length;
    for (const s of list) {
      box.appendChild(el("article", { class: "result info" },
        el("h3", { text: "Undone: '" + (s.name || "") + "'" }),
        el("p", { class: "small", text: (s.location || "") + (s.short_target ? ". It started " + s.short_target : "") }),
        s.command ? el("p", { class: "mono small cmd", text: s.command }) : null,
        el("div", { class: "actions" }, cardBtn("Put it back", "quiet",
          () => protAction("/api/protection/startup", { key: s.key, action: "restore" })))));
    }
  }

  function isFileEvent(e) { return !!e.path && (e.kind === "file" || e.kind === "process"); }

  function eventCard(e) {
    const name = e.short || e.path || "";
    const cls = { malware: "malware", suspicious: "suspicious", warning: "warning" }[e.level] || "info";
    const card = el("article", { class: "result " + cls });
    const suspiciousFile = isFileEvent(e) && e.level === "suspicious";
    card.appendChild(el("h3", { text: suspiciousFile ? "Suspicious (not quarantined): " + name : (e.title || name) }));
    if (e.ml_score !== null && e.ml_score !== undefined) {
      card.appendChild(el("p", { class: "ml-line", text: "ML score " + Number(e.ml_score).toFixed(2) +
        (e.signature_match ? ", and a signature or rule matched too." : ", no signature match.") }));
    }
    if (e.message) card.appendChild(el("p", { class: "reason", text: e.message }));
    if (e.lookup) card.appendChild(lookupLine(e.lookup));
    const meta = [];
    if (e.path && e.path !== name) meta.push(e.path);
    meta.push(fmtTime(e.created));
    card.appendChild(el("p", { class: "muted small", text: meta.join("  |  ") }));
    const send = (action, confirmOpt) => () => protAction("/api/protection/event", { id: e.id, action: action }, confirmOpt);
    const acts = el("div", { class: "actions" });
    if (isFileEvent(e)) {
      const rescan = () => act(async () => {
        const out = await api("/api/scan", { targets: [e.path] });
        toast("Scanning " + name + " again.");
        openJob(out.job_id);
      });
      const trust = send("trust", {
        title: e.level === "malware" ? "Mark as not a threat?" : "Trust this file?",
        text: [name,
          "TacoGuard will remember this exact file by its fingerprint (SHA-256 hash) and won't flag it again, wherever it is. If the file changes, it will be checked again.",
          e.level === "malware" ? "This was a strong match. Only do this if you know where the file came from and trust it."
            : "Weaker matches like this are often false alarms, for example game mods or tools.",
          "You can undo this any time in the Trusted list."],
        ok: e.level === "malware" ? "Not a threat" : "Trust this file" });
      if (e.level === "malware") {
        acts.append(cardBtn("Quarantine", "danger", send("quarantine")), cardBtn("Not a threat", "quiet", trust), cardBtn("Scan again", "quiet", rescan));
      } else {
        acts.append(cardBtn("Scan again", "quiet", rescan), cardBtn("Trust this file", "quiet", trust), cardBtn("Quarantine", "warn", send("quarantine")));
      }
      if (canLookUp(e)) {
        acts.appendChild(cardBtn("Look up", "link", () => lookUp({ event_id: e.id }, () => { state.protSig = ""; protTick(); }),
          "Asks MalwareBazaar whether it knows this exact file. Only its fingerprint (SHA-256 hash) is sent."));
      }
    }
    if (e.kind === "usb" && e.data && e.data.drive && !e.data.job_id) {
      acts.appendChild(cardBtn("Scan this drive", "primary", () => act(async () => {
        const out = await api("/api/scan", { targets: [e.data.drive] });
        await api("/api/protection/event", { id: e.id, action: "dismiss" });
        openJob(out.job_id);
      })));
    }
    acts.appendChild(cardBtn("Dismiss", "link", send("dismiss"), "Takes it off this list. It stays in the history."));
    card.appendChild(acts);
    return card;
  }

  function renderHistory3(events) {
    $("prot-history-count").textContent = events.length;
    const box = clear($("prot-history"));
    if (!events.length) { box.appendChild(el("p", { class: "muted small", text: "Nothing yet." })); return; }
    const ul = el("ul", { class: "history" });
    for (const e of events) {
      const what = e.action ? (ACTION_WORDS[e.action] || e.action) : (e.state === "resolved" ? "Handled" : "Waiting for you");
      ul.appendChild(el("li", {},
        el("div", {},
          el("span", { class: "nc-kind lvl-" + e.level, text: LEVEL_WORDS[e.level] || e.level }), " ",
          el("strong", { text: e.title || e.short || "" }),
          el("span", { class: "muted small block", text: [fmtTime(e.created), what].join(". ") })),
        e.state !== "resolved" ? el("div", { class: "actions tight" },
          cardBtn("Dismiss", "quiet", () => protAction("/api/protection/event", { id: e.id, action: "dismiss" }))) : null));
    }
    box.appendChild(ul);
  }

  // ---- Settings: real-time protection (Phase 3) --------------------------------------------------
  const P3_SWITCHES = ["realtime_enabled", "start_at_sign_in", "watch_processes", "pause_malware_processes",
                       "ransomware_guard", "ransomware_pause", "persistence_watch", "realtime_clamav_second_opinion"];
  const FOLDER_LISTS = { watch: "watch_folders", canary: "canary_folders" };

  function fillPhase3(s) {
    const f = $("phase3-form");
    for (const k of P3_SWITCHES) if (f.elements[k]) f.elements[k].checked = !!s[k];
    f.elements.realtime_max_file_size.value = Math.round(Number(s.realtime_max_file_size) / MB);
    const defaults = s.realtime_defaults || {};
    state.p3 = { defaults: { watch: defaults.watch_folders || [], canary: defaults.canary_folders || [] } };
    for (const [which, key] of Object.entries(FOLDER_LISTS)) {
      state.p3[which] = (s[key] || []).length ? s[key].slice() : null;      // null = the defaults
      renderFolderList(which);
    }
    const a = s.autostart || {};
    $("autostart-note").textContent = a.installed
      ? "Adds TacoGuard to your own start-up programs (no admin rights). It starts quietly, without opening this page. " + (a.message || "")
      : (a.note || "");
    syncPhase3();
  }
  function syncPhase3() {
    const f = $("phase3-form");
    const on = f.elements.realtime_enabled.checked;
    f.elements.pause_malware_processes.disabled = !on || !f.elements.watch_processes.checked;
    f.elements.ransomware_pause.disabled = !on || !f.elements.ransomware_guard.checked;
    for (const k of ["watch_processes", "ransomware_guard", "persistence_watch", "realtime_clamav_second_opinion", "realtime_max_file_size"]) {
      f.elements[k].disabled = !on;
    }
  }
  for (const k of ["realtime_enabled", "watch_processes", "ransomware_guard"]) {
    $("phase3-form").elements[k].addEventListener("change", syncPhase3);
  }

  function renderFolderList(which) {
    const ul = clear($(which + "-list"));
    const list = state.p3[which];
    const shown = list === null ? state.p3.defaults[which] : list;
    shown.forEach((path, i) => {
      ul.appendChild(el("li", { class: "chip" + (list === null ? " default" : "") }, el("span", { text: path }),
        el("button", { type: "button", class: "x", "aria-label": "Remove " + path, title: "Remove", text: "x",
          onclick: () => {
            if (state.p3[which] === null) state.p3[which] = state.p3.defaults[which].slice();
            state.p3[which].splice(i, 1);
            renderFolderList(which);
          } })));
    });
    if (list === null) ul.appendChild(el("li", { class: "muted small", text: shown.length ? "(the defaults)" : "No default folders found on this PC." }));
    else ul.appendChild(el("li", {}, el("button", { type: "button", class: "btn link", text: "Use the defaults",
      onclick: () => { state.p3[which] = null; renderFolderList(which); } })));
  }
  function addFolder(which, path) {
    if (state.p3[which] === null) state.p3[which] = state.p3.defaults[which].slice();
    if (!state.p3[which].some((p) => p.toLowerCase() === path.toLowerCase())) state.p3[which].push(path);
    renderFolderList(which);
  }

  // A small folder picker: type a path, or browse (the same folder list as the Scan tab).
  function folderAdder(box, onAdd) {
    const input = el("input", { type: "text", placeholder: "Type a folder, for example D:\\Games", spellcheck: "false", "aria-label": "Folder to add" });
    const add = () => { const v = input.value.trim().replace(/^"|"$/g, ""); if (v) { onAdd(v); input.value = ""; } };
    input.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); add(); } });
    const crumbs = el("div", { class: "crumbs" });
    const err = el("p", { class: "error small", hidden: true });
    const list = el("ul", { class: "folders" });
    let current = "";
    const pick = el("button", { type: "button", class: "btn quiet", text: "Add this folder", disabled: true, onclick: () => { if (current) onAdd(current); } });
    const go = async (path) => {
      try {
        err.hidden = true;
        const b = await api("/api/browse?path=" + encodeURIComponent(path));
        current = b.path || ""; pick.disabled = !current;
        drawBrowse(crumbs, list, b, go);
      } catch (e) { err.textContent = e.message; err.hidden = false; }
    };
    const det = el("details", { class: "browser" }, el("summary", { text: "Browse folders" }), crumbs, err, list, el("div", { class: "actions" }, pick));
    let loaded = false;
    det.addEventListener("toggle", () => { if (det.open && !loaded) { loaded = true; go(""); } });
    box.append(el("div", { class: "row" }, input, el("button", { type: "button", class: "btn quiet", text: "Add folder", onclick: add })), det);
  }
  folderAdder($("watch-add"), (p) => addFolder("watch", p));
  folderAdder($("canary-add"), (p) => addFolder("canary", p));

  $("phase3-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const f = e.target, body = {};
    for (const k of P3_SWITCHES) body[k] = f.elements[k].checked;
    if (f.elements.realtime_max_file_size.value !== "") body.realtime_max_file_size = Number(f.elements.realtime_max_file_size.value) * MB;
    for (const [which, key] of Object.entries(FOLDER_LISTS)) body[key] = state.p3[which] || [];
    act(async () => {
      const out = await api("/api/settings", body);
      $("phase3-msg").textContent = out.message;
      fillPhase3(out.settings);
      protTick(); tick();
    });
  });

  // ---- Phase 4: paused protection and Game mode banners (every tab) ------------------------------
  function renderModes(m) {
    const box = clear($("modes"));
    state.modes = m || null;
    if (!m) return;
    renderModeButtons(m);
    if (m.paused_until) {
      box.appendChild(el("div", { class: "banner warn mode" },
        el("span", { text: "Real-time protection is paused until " + fmtClock(m.paused_until) + ". Scans you start yourself still work." }),
        el("button", { type: "button", class: "btn quiet", text: "Resume now", onclick: () => setPause(0) })));
    }
    const gm = m.game_mode || {};
    if (gm.active) {
      const why = gm.manual ? "You switched it on." : (gm.reason ? "TacoGuard noticed " + gm.reason + "." : "");
      box.appendChild(el("div", { class: "banner info mode" },
        el("span", { text: "Game mode is on. " + (why ? why + " " : "") + "Scans and update checks wait, and there are no pop-up notifications. Real-time checks keep running." }),
        el("button", { type: "button", class: "btn quiet", text: "Turn off Game mode", onclick: () => setGame(false) })));
    }
  }
  function afterModeChange(out) {
    toast(out.message);
    if (out.modes) renderModes(out.modes);
    tick(); scheduleDash(0); protTick();
  }
  function setPause(minutes) {
    return act(async () => afterModeChange(await api("/api/protection/pause", { minutes: minutes })));
  }
  function setGame(on) {
    return act(async () => afterModeChange(await api("/api/gamemode", { on: on })));
  }

  // ---- Phase 4: the Home dashboard ---------------------------------------------------------------
  // Polled every 10 s while Home is open and the window visible.
  function scheduleDash(ms) { clearTimeout(state.dashTimer); state.dashTimer = setTimeout(dashTick, ms); }
  async function dashTick() {
    clearTimeout(state.dashTimer);
    const shown = () => state.view === "home" || state.view === "protection";
    if (!shown()) return;
    try {
      const d = await api("/api/dashboard");
      state.dash = d;
      renderDashboard(d);
      if (state.view === "home" && Date.now() - (state.p5At || 0) > 60000) loadPhase5();
    } catch (e) { /* offline banner is shown by api() */ }
    const hostsBusy = !!(state.dash && state.dash.webblock && state.dash.webblock.hosts &&
      state.dash.webblock.hosts.action && state.dash.webblock.hosts.action.running);
    if (shown()) scheduleDash(hostsBusy ? 2000 : document.visibilityState === "visible" ? 10000 : 60000);
  }
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible" && (state.view === "home" || state.view === "protection")) scheduleDash(0);
  });

  function renderDashboard(d) {
    const p = d.protection || {};
    const notes = [p.note, (d.tray || {}).note].filter(Boolean);
    $("dash-note").hidden = !notes.length;
    $("dash-note").textContent = notes.join(" ");
    renderModeButtons(d.modes, p.enabled);
    const sp = d.self_protection || {};
    const selfBits = [];
    if (!sp.enabled) selfBits.push("Self-protection is off (Settings).");
    else if (sp.hardened === false) selfBits.push("Self-protection could not be switched on for this page. TacoGuard runs anyway.");
    else if (sp.hardened === true) selfBits.push("Self-protection is on: programs without administrator rights can't end or freeze TacoGuard by accident or on purpose; an administrator still can.");
    else selfBits.push("Self-protection is on.");
    for (const n of sp.notes || []) selfBits.push(n);
    $("dash-self").textContent = selfBits.join(" ");
    renderWebCard(d.webblock || {});
    renderLookupCard(d.lookup || {});
    renderOverview();
  }
  // The two buttons at the top right of every page.
  function renderModeButtons(m, enabled) {
    if (!m) return;
    if (enabled === undefined) enabled = state.dash ? (state.dash.protection || {}).enabled !== false : true;
    const paused = !!m.paused_until, gm = m.game_mode || {};
    const pb = $("btn-pause");
    pb.hidden = !enabled && !paused;
    pb.querySelector("span").textContent = paused ? "Paused until " + fmtClock(m.paused_until) + ": resume" : "Pause for 1 hour";
    pb.title = paused ? "Turn real-time protection back on now" : "Real-time protection stops for 1 hour, then starts again by itself";
    pb.className = "pill-btn" + (paused ? " paused" : "");
    const gb = $("btn-game");
    gb.className = "pill-btn" + (gm.active ? " on" : "");
    gb.querySelector("span").textContent = gm.active ? "Game mode on" : "Game mode";
    gb.title = gm.active ? "Turn off Game mode" : "Turn on Game mode (up to 4 hours): scans and update checks wait, no pop-ups";
  }
  $("btn-pause").addEventListener("click", () => {
    const m = (state.dash && state.dash.modes) || state.modes || {};
    setPause(m.paused_until ? 0 : 60);
  });
  $("btn-game").addEventListener("click", () => {
    const m = (state.dash && state.dash.modes) || state.modes || {};
    setGame(!(m.game_mode && m.game_mode.active));
  });

  function listLine(src) {
    const bits = [];
    if (src.count) bits.push(Number(src.count).toLocaleString() + " websites");
    if (src.fetched) bits.push("downloaded " + fmtTime(src.fetched));
    return bits.join(", ");
  }
  function sourceItem(src) {
    const off = src.on === false;
    const good = !off && src.count > 0 && !["error", "refused"].includes(src.state);
    return el("li", {},
      el("span", { class: "dot " + (good ? "ok" : ["error", "refused"].includes(src.state) ? "warn" : "none") }),
      el("strong", { text: (src.label || src.name).replace(/^./, (c) => c.toUpperCase()) }), " ",
      el("span", { text: off ? "Off (Settings)" : (src.message || (src.count ? "Ready" : "Not downloaded yet")) }),
      !off && listLine(src) ? el("span", { class: "muted small block", text: listLine(src) }) : null);
  }

  function hostsWords(h) {
    if (!h || !h.available) return (h && h.message) || "";
    const a = h.action || {};
    if (a.running) return "Waiting for your answer to Windows' administrator prompt...";
    const p = h.plan || {};
    if (p.message) return p.message;
    const n = Number(p.blocked || p.in_file || p.applied_count || 0);
    if (p.applied || p.in_place || n) {
      return "On: " + (n ? n.toLocaleString() + " websites are" : "websites are") + " blocked in the hosts file" +
        (p.last_applied ? " (updated " + fmtTime(p.last_applied) + ")" : "") + ".";
    }
    return h.enabled ? "Not in the hosts file yet." : "Not used. TacoGuard still warns you when a program contacts a bad website.";
  }

  function renderWebCard(w) {
    const ul = clear($("web-dash-lists"));
    let line, dot = "none";
    if (!w.available) line = w.message || "Not available in this copy of TacoGuard.";
    else if (!w.enabled) line = "Off. You can turn it on in Settings.";
    else if (!w.total) line = "The website lists haven't been downloaded yet. They come with the next update check.";
    else {
      line = Number(w.total).toLocaleString() + " known bad websites on the lists.";
      dot = "ok";
    }
    const partNote = w.enabled && w.part && w.part.message ? w.part.message : "";
    if (w.enabled && w.part && w.part.state === "error") dot = "warn";
    $("web-part-note").hidden = !partNote;
    $("web-part-note").textContent = partNote;
    $("web-line").textContent = line;
    $("web-dot").className = "dot " + dot;
    if (w.available && w.enabled) for (const s of w.sources || []) ul.appendChild(sourceItem(s));
    const h = w.hosts || {}, p = h.plan || {}, a = h.action || {};
    $("web-hosts-line").textContent = h.available
      ? "Hosts file: " + hostsWords(h) + (!a.running && a.error ? " " + a.error : "") : "";
    // the hosts file is the way to block in every browser (and the only one where Windows hides
    // its DNS cache): offer it right here when it isn't in place or newer lists are waiting
    const hb = $("btn-web-hosts");
    if (h.available && p.offer_remove) {
      // website blocking or the hosts block was switched off, but the block is still in the file
      hb.dataset.mode = "remove";
      hb.hidden = false;
      hb.textContent = "Take TacoGuard's block out of the hosts file";
    } else {
      hb.dataset.mode = "apply";
      hb.hidden = !(h.available && w.enabled && p.ready && !p.current && !p.changed_by_other);
      hb.textContent = p.block && p.block.present ? "Update the block in every browser" : "Block in every browser";
    }
    hb.disabled = !!a.running;
  }

  function renderLookupCard(l) {
    const k = l.key || {};
    let line, dot = "none";
    if (!l.available) line = l.message || "Not available in this copy of TacoGuard.";
    else if (!k.set) line = "Off until you add your free abuse.ch key.";
    else if (!l.enabled) line = "Off in Settings. Your key is saved (" + (k.hint || "key saved") + ").";
    else { line = "On: files TacoGuard flags are looked up by their fingerprint (your key " + (k.hint || "is saved") + ")."; dot = "ok"; }
    if (l.last_error && l.ready) dot = "warn";
    $("lookup-line").textContent = line;
    $("lookup-dot").className = "dot " + dot;
    const bits = [];
    if (l.ready && l.last_error) bits.push("Last try: " + l.last_error);
    else if (l.ready && l.when) bits.push("Last answer " + fmtTime(l.when) + ".");
    if (l.ready && l.left !== null && l.left !== undefined) bits.push(plural(l.left, "lookup") + " left this hour.");
    if (k.message) bits.push(k.message);
    $("lookup-detail").textContent = bits.join(" ");
  }

  // ---- Phase 4: MalwareBazaar lookups on result and alert cards ----------------------------------
  function canLookUp(r) {
    const m = state.status && state.status.modes;
    return !!(m && m.lookup_ready) && /^[0-9a-f]{64}$/i.test(r.sha256 || "") && (r.level === "malware" || r.level === "suspicious");
  }
  function lookUp(which, after) {
    return act(async () => {
      const out = await api("/api/lookup", which);
      toast(out.message, out.found ? "warn" : undefined);
      if (after) after();
    });
  }
  function lookupLine(l) {
    return el("p", { class: "lookup-line small" + (l.found ? " bad-text" : "") },
      el("span", { text: l.message + (l.checked ? " (asked " + fmtTime(l.checked) + ")" : "") + " " }),
      el("a", { href: l.link, target: "_blank", rel: "noopener noreferrer", text: "Open on MalwareBazaar" }));
  }

  // ---- Settings: website blocking, the abuse.ch key, the other Phase 4 switches --------------------
  const P4_WEB = ["webblock_enabled", "webblock_phishing_list", "webblock_urlhaus_list", "browser_check"];
  const P4_MORE = ["tray_enabled", "app_window", "game_mode_auto", "self_protection"];

  function fillPhase4(s) {
    const w = $("web-form"), f = $("phase4-form");
    for (const k of P4_WEB) if (w.elements[k]) w.elements[k].checked = !!s[k];
    for (const k of P4_MORE) if (f.elements[k]) f.elements[k].checked = !!s[k];
    w.elements.webblock_hosts_every_days.value = s.webblock_hosts_every_days;
    w.elements.webblock_allow.value = (s.webblock_allow || []).join("\n");
    renderKey(s.abusech_key || {});
    syncWeb();
  }
  function syncWeb() {
    const w = $("web-form");
    const on = w.elements.webblock_enabled.checked;
    for (const k of ["webblock_phishing_list", "webblock_urlhaus_list"]) w.elements[k].disabled = !on;
  }
  $("web-form").elements.webblock_enabled.addEventListener("change", syncWeb);

  $("web-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const w = e.target, body = {};
    for (const k of P4_WEB) body[k] = w.elements[k].checked;
    if (w.elements.webblock_hosts_every_days.value !== "") body.webblock_hosts_every_days = Number(w.elements.webblock_hosts_every_days.value);
    body.webblock_allow = w.elements.webblock_allow.value.split(/[\r\n,]+/).map((x) => x.trim()).filter(Boolean);
    act(async () => {
      const out = await api("/api/settings", body);
      $("web-msg").textContent = out.message;
      fillPhase4(out.settings);
      loadWeb();
      if (out.offer_hosts_remove) offerHostsRemove();
    });
  });
  $("phase4-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const f = e.target, body = {};
    for (const k of P4_MORE) body[k] = f.elements[k].checked;
    act(async () => {
      const out = await api("/api/settings", body);
      $("phase4-msg").textContent = out.message;
      fillPhase4(out.settings);
      tick();
    });
  });

  function renderKey(k) {
    $("key-state").textContent = !k.available ? (k.message || "Not available in this copy of TacoGuard.")
      : (k.set ? "A key is saved (" + (k.hint || "it can't be read") + ")." : "No key saved yet.");
    $("key-dot").className = "dot " + (k.set && k.hint ? "ok" : "none");
    $("key-note").hidden = !(k.available && k.message);
    $("key-note").textContent = k.available ? (k.message || "") : "";
    $("btn-key-remove").hidden = !k.set;
    $("key-input").disabled = !k.available;
    $("urlhaus-note").textContent = "Websites that spread malware, from abuse.ch. " +
      (k.set ? "Uses your abuse.ch key." : "Needs your free abuse.ch key (Settings, abuse.ch).");
  }
  $("key-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const input = $("key-input");
    const value = input.value;
    input.value = "";                      // never left on the page
    if (!value.trim()) { toast("Paste your abuse.ch key first.", "warn"); return; }
    act(async () => {
      const out = await api("/api/secrets/abusech", { key: value });
      toast(out.message);
      renderKey({ available: true, set: out.set, hint: out.hint });
      loadWeb(); tick();
    });
  });
  $("btn-key-remove").addEventListener("click", () => act(async () => {
    const res = await confirmBox({ title: "Remove your abuse.ch key?",
      text: ["MalwareBazaar lookups stop, and the URLhaus list is no longer updated (the last downloaded list stays in use).",
        "Your abuse.ch account itself is not changed. You can paste the key again any time."],
      ok: "Remove key" });
    if (!res.ok) return;
    const out = await api("/api/secrets/abusech", { clear: true });
    toast(out.message);
    renderKey({ available: true, set: out.set, hint: out.hint });
    loadWeb(); tick();
  }));

  // Website lists and the hosts file: polled every 2 s while an action runs and Settings is open.
  async function loadWeb() {
    clearTimeout(state.webTimer);
    let w;
    try { w = await api("/api/webblock"); } catch (e) { return; }
    renderWebSettings(w);
    const busy = (w.refresh && w.refresh.running) || (w.hosts && w.hosts.action && w.hosts.action.running);
    if (busy && state.view === "settings") state.webTimer = setTimeout(loadWeb, 2000);
  }
  function renderWebSettings(w) {
    const ul = clear($("web-lists"));
    if (!w.available) ul.appendChild(el("li", { class: "muted", text: w.message || "Not available in this copy of TacoGuard." }));
    for (const s of w.sources || []) ul.appendChild(sourceItem(s));
    const r = w.refresh || {};
    $("btn-web-refresh").disabled = !w.available || !w.enabled || !!r.running || !!w.busy;
    $("web-refresh-state").textContent = r.running ? "Updating the lists..."
      : (w.busy ? "The lists are being updated in the background right now." : (r.error || r.message || ""));
    $("web-refresh-state").className = "small " + (r.error && !r.running ? "warn-text" : "muted");
    const h = w.hosts || {}, a = h.action || {};
    $("hosts-state").textContent = hostsWords(h);
    const msg = $("hosts-action");
    const shown = !a.running && (a.error || a.message);
    msg.hidden = !shown;
    msg.textContent = shown || "";
    msg.className = "small " + (a.error ? "warn-text" : "");
    $("btn-hosts-apply").disabled = !h.available || !!a.running;
    $("btn-hosts-remove").disabled = !h.available || !!a.running;
  }
  $("btn-web-refresh").addEventListener("click", () => act(async () => {
    const out = await api("/api/webblock/refresh", {});
    toast(out.message);
    loadWeb();
  }));
  $("btn-hosts-apply").addEventListener("click", () => applyHosts(loadWeb));
  $("btn-web-hosts").addEventListener("click", (e) => {
    if (e.currentTarget.dataset.mode === "remove") removeHosts(() => scheduleDash(500));
    else applyHosts(() => scheduleDash(500));
  });
  function hostsHelper() {
    const w = state.dash && state.dash.webblock;
    const p = (w && w.hosts && w.hosts.plan) || {};
    return p.helper || {};
  }
  // The text the confirm box shows the first time (and after an update of TacoGuard's helper).
  function firstUseText(helper) {
    const where = helper.dir || "C:\\Program Files\\TacoGuard";
    return "The first time, Windows' prompt shows \"Windows PowerShell\" (made by Microsoft): TacoGuard installs a small helper into " +
      where + ", a folder only administrators can change. After that, each update is one prompt for that helper.";
  }
  async function applyHostsNow(after, helper) {
    const text = ["Windows asks for administrator permission first. TacoGuard's helper then keeps a copy of the original hosts file (once), writes TacoGuard's own marked section and clears Windows' memory of website addresses.",
      "Each line sends one bad website to 0.0.0.0 (nowhere). Lines that aren't TacoGuard's stay as they are."];
    if (helper.first_use) text.push(firstUseText(helper));
    text.push("If Microsoft Defender warns about the hosts file, follow what Defender says. TacoGuard tells you if its block was taken out. You can take the block out any time with Remove TacoGuard's block (Settings).");
    const res = await confirmBox({ title: "Block malware sites in every browser?", text: text, ok: "Continue" });
    if (!res.ok) return;
    const out = await api("/api/webblock/hosts", { action: "apply" });
    toast(out.message);
    after();
  }
  function applyHosts(after) {
    return act(async () => {
      let helper = hostsHelper();
      try { const w = await api("/api/webblock"); helper = (w.hosts && w.hosts.plan && w.hosts.plan.helper) || helper; } catch (e) { /* keep what the dashboard said */ }
      await applyHostsNow(after, helper);
    });
  }
  function removeHosts(after) {
    return act(async () => {
      const res = await confirmBox({ title: "Take TacoGuard's block out of the hosts file?",
        text: ["Windows asks for administrator permission again. Only TacoGuard's marked section is removed; the rest of the file stays as it is.",
          "TacoGuard's warnings about bad websites keep working while website blocking is on."],
        ok: "Continue" });
      if (!res.ok) return;
      const out = await api("/api/webblock/hosts", { action: "remove" });
      toast(out.message);
      after();
    });
  }
  // after Settings switched website blocking (or the hosts block) off while the block is still in the file
  function offerHostsRemove() {
    return removeHosts(loadWeb);
  }
  $("btn-hosts-remove").addEventListener("click", () => removeHosts(loadWeb));

  // ---- Phase 5: safety copies, outdated programs, quick scan, their settings ----------------------
  const P5_SWITCHES = ["behavior_watch", "rollback_enabled", "outdated_check"];
  const P5_NUMBERS = ["rollback_max_mb", "rollback_max_file_mb"];

  function fillPhase5(s) {
    fillForm($("phase5-form"), s);
    syncPhase5();
  }
  function syncPhase5() {
    const f = $("phase5-form");
    for (const k of P5_NUMBERS) f.elements[k].disabled = !f.elements.rollback_enabled.checked;
  }
  $("phase5-form").elements.rollback_enabled.addEventListener("change", syncPhase5);
  $("phase5-form").addEventListener("submit", (e) => {
    e.preventDefault();
    const f = e.target;
    const body = formBody(f, P5_SWITCHES.concat(P5_NUMBERS));
    act(async () => {
      const out = await api("/api/settings", body);
      $("phase5-msg").textContent = out.message;
      fillPhase5(out.settings);
      loadPhase5();
      tick();
    });
  });

  async function loadPhase5() {
    state.p5At = Date.now();
    try {
      const v = await api("/api/phase5");
      state.p5 = v;
      renderPhase5(v);
      renderOverview();
    } catch (e) { /* offline banner is shown by api() */ }
  }

  function renderPhase5(v) {
    const rb = v.rollback || {}, u = rb.usage || {};
    $("rb-dot").className = "dot " + (rb.enabled ? "ok" : "none");
    $("rb-state").textContent = rb.enabled
      ? (u.files ? plural(u.files, "file has", "files have") + " a safety copy (" + fmtBytes(u.bytes) + " of " + fmtBytes(u.cap_bytes) + " used)."
                 : "Safety copies are on. The first copies are being made.")
      : "Safety copies are switched off (Settings)." + (u.copies ? " " + plural(u.copies, "copy is", "copies are") + " still kept." : "");
    $("rb-alarm").hidden = !rb.alarm;
    if (rb.alarm) $("rb-alarm").textContent = "A ransomware alert was raised on " + fmtTime(rb.alarm) + ". Use 'Look for damaged files' to see what can be put back.";
    $("btn-rb-forget").hidden = rb.enabled || !u.copies;
    const rp = rb.replaced || {};
    $("rb-replaced").hidden = !rp.files;
    if (rp.files) $("rb-replaced").textContent = plural(rp.files, "damaged file") + " that a put-back moved aside (" + fmtBytes(rp.bytes) + ") " + (rp.files === 1 ? "is" : "are") + " kept in " + rp.folder + ". Delete them there when you no longer need them.";

    const od = v.outdated || {}, last = od.last;
    const list = clear($("od-list"));
    $("btn-od-check").disabled = !!od.running;
    $("od-how").textContent = "";
    if (od.running) {
      $("od-dot").className = "dot none";
      $("od-state").textContent = "Asking Windows which programs have updates waiting...";
      setTimeout(loadPhase5, 4000);
    } else if (!last) {
      $("od-dot").className = "dot none";
      $("od-state").textContent = od.enabled ? "Not checked yet. The first check runs a few minutes after TacoGuard starts." : "The daily check is switched off (Settings). You can still check by hand.";
    } else if (last.state !== "ok") {
      $("od-dot").className = "dot none";
      $("od-state").textContent = last.message || "The check could not be done.";
    } else {
      const progs = last.programs || [], risky = progs.filter((p) => p.often_attacked).length;
      $("od-dot").className = "dot " + (risky ? "warn" : "ok");
      $("od-state").textContent = (progs.length ? plural(progs.length, "program has", "programs have") + " an update waiting" +
        (risky ? ", " + risky + " of them the kind attackers go for (shown first)." : ".") : "Every program Windows knows about is up to date.") +
        " Checked " + fmtTime(last.checked) + ".";
      if (progs.length) {
        const ul = el("ul", { class: "history" });
        for (const p of progs.slice().sort((a, b) => (b.often_attacked ? 1 : 0) - (a.often_attacked ? 1 : 0)).slice(0, 100)) {
          ul.appendChild(el("li", {}, el("div", {},
            p.often_attacked ? el("span", { class: "nc-kind lvl-warning", text: "Update soon" }) : null, p.often_attacked ? " " : null,
            el("strong", { text: p.name }),
            el("span", { class: "muted small block", text: "You have " + p.have + ", the newest is " + p.latest + (p.kind ? " (" + p.kind + ")" : "") + "." }))));
        }
        list.appendChild(ul);
        $("od-how").textContent = "To update: use each program's own updater, or run \"" + (od.command || "winget upgrade --all") + "\" in Windows Terminal.";
      }
    }
    const f = $("phase5-form");
    $("sched-note").textContent = (v.schedule && v.schedule.message) || "";
    const br = v.browser || {};
    $("addon-where").textContent = br.folder ? "The add-on's files are in " + br.folder + " (read README.md there for the 4 install steps)." : "";
    if (!f) return;
  }

  $("btn-rb-find").addEventListener("click", () => act(async () => {
    const hours = Number($("rb-hours").value) || 24;
    const box = clear($("rb-found"));
    box.appendChild(el("p", { class: "muted small", text: "Looking..." }));
    const out = await api("/api/rollback/damaged?hours=" + hours);
    clear(box);
    if (!out.files.length) {
      box.appendChild(el("p", { class: "muted", text: "No damaged files found among the files that have a safety copy." }));
      return;
    }
    box.appendChild(el("p", { text: plural(out.total, "file looks", "files look") + " damaged and can be put back:" }));
    const ul = el("ul", { class: "history" });
    for (const d of out.files) {
      ul.appendChild(el("li", {}, el("label", { class: "check" },
        el("input", { type: "checkbox", checked: true, "data-copy": d.copy_id }),
        el("span", {}, el("strong", { text: d.short || d.path }),
          el("span", { class: "muted small block", text: d.why + " Safety copy from " + fmtTime(d.saved) + ", " + fmtBytes(d.size) + "." })))));
    }
    box.appendChild(ul);
    box.appendChild(el("div", { class: "actions" }, cardBtn("Put back the selected files", "primary", () => act(async () => {
      const ids = Array.from(box.querySelectorAll("input[data-copy]")).filter((i) => i.checked).map((i) => Number(i.getAttribute("data-copy")));
      if (!ids.length) { toast("Tick the files to put back first.", "warn"); return; }
      const res = await confirmBox({ title: "Put back " + plural(ids.length, "file") + "?",
        text: ["Each file is replaced by its safety copy. The damaged version is moved into TacoGuard's data folder, not deleted, so nothing is lost if a file was fine after all.",
          "If a ransomware alert is still open, deal with the paused program first (End it), or it may damage the files again."],
        ok: "Put back" });
      if (!res.ok) return;
      const done = await api("/api/rollback/restore", { ids: ids });
      toast(done.message, done.ok ? "" : "warn");
      clear(box);
      loadPhase5();
    }))));
  }));
  $("btn-rb-forget").addEventListener("click", () => act(async () => {
    const res = await confirmBox({ title: "Remove all safety copies?",
      text: ["Every copy TacoGuard made of your documents and pictures is deleted from its data folder. Your own files are not touched.",
        "After this, damaged files can't be put back until safety copies are switched on again."],
      ok: "Remove them", danger: true });
    if (!res.ok) return;
    const out = await api("/api/rollback/forget", {});
    toast(out.message);
    loadPhase5();
  }));
  $("btn-od-check").addEventListener("click", () => act(async () => {
    const out = await api("/api/outdated/check", {});
    toast(out.message);
    setTimeout(loadPhase5, 800);
  }));
  function quickScan() {
    return act(async () => {
      const out = await api("/api/scan/quick", {});
      toast("Quick scan started.");
      openJob(out.job_id);
    });
  }
  function fullScan() {
    return act(async () => {
      const res = await confirmBox({ title: "Start a full scan?",
        text: ["TacoGuard checks every file on this PC's hard drives. Depending on how much is on them, that can take hours.",
          "It runs at low priority, so you can keep using your PC. You can pause it and carry on later, and nothing is moved or deleted unless you click."],
        ok: "Start full scan" });
      if (!res.ok) return;
      const out = await api("/api/scan/full", {});
      toast("Full scan started.");
      openJob(out.job_id);
    });
  }
  $("btn-quick").addEventListener("click", quickScan);
  $("btn-hero-quick").addEventListener("click", quickScan);
  $("btn-full").addEventListener("click", fullScan);
  $("btn-hero-full").addEventListener("click", fullScan);
  $("choice-custom").addEventListener("click", (e) => {
    e.preventDefault();
    $("scan-picker").scrollIntoView({ block: "start", behavior: "smooth" });
    $("typed-path").focus({ preventScroll: true });
  });

  // In TacoGuard's own window: tell it whether the page is dark, so its title bar matches.
  function tellWindowTheme() {
    try {
      const wv = window.chrome && window.chrome.webview;
      if (!wv) return;
      const dark = window.matchMedia("(prefers-color-scheme: dark)").matches;
      wv.postMessage(JSON.stringify({ theme: dark ? "dark" : "light" }));
    } catch (e) { /* only a nicety */ }
  }
  try { window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", tellWindowTheme); } catch (e) { /* old browser */ }
  tellWindowTheme();

  // ---- start -----------------------------------------------------------------------------------
  showView(location.hash.slice(1) || "home");
  tick();
  if (state.view !== "protection") protTick();
})();
