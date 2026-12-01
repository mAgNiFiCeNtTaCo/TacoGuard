# TacoGuard website check (browser add-on)

A small add-on for Chrome, Edge, Brave, Opera (and Opera GX) and Firefox. Each time you open a website, it asks the
TacoGuard program on your own PC: "is this site on your phishing or malware-site list?" If it is,
you get a warning page instead of the site, with two buttons: **Go back** and **Open it anyway
(this time)**.

TacoGuard's Windows hosts-file block only holds a couple of thousand malware sites, because a long
hosts file slows Windows down. This add-on checks against the full lists (hundreds of thousands of
sites) without that cost.

## What it sends, and where

- It sends **the site's name only** (for example `shop.example`), never the full address, the page
  content, your passwords or anything you type.
- It sends it **only to TacoGuard on this PC**, at `http://127.0.0.1:8799`. `127.0.0.1` always means
  "this computer". Nothing goes to the internet, and the add-on cannot talk to any other address:
  its own rules (the `connect-src` line in the manifest) forbid it.
- TacoGuard looks the name up in the lists it already downloaded and answers yes or no. It does not
  write down which sites were asked about.
- The add-on keeps no history. It remembers TacoGuard's answers for 5 minutes (at most 500 sites) in
  memory so that it doesn't ask twice, and it remembers an "Open it anyway" choice until that tab
  leaves the site or is closed. Both are gone when the browser closes. The one thing it saves is
  the port number from its options.
- No tracking, no statistics, and no code loaded from the internet. All of it is in this folder
  and you can read it.

## Install in Chrome, Edge, Brave or Opera

The add-on is not in a web store yet, so you load it from this folder.

1. Open the add-ons page: type `chrome://extensions` in the address bar (Edge: `edge://extensions`,
   Brave: `brave://extensions`, Opera and Opera GX: `opera://extensions`) and press Enter.
2. Switch on **Developer mode** (top right in Chrome, Brave and Opera, left side in Edge).
3. Click **Load unpacked** and pick this `browser-extension` folder itself (the one with
   `manifest.json` and `background.js` in it). Do NOT go into the `firefox` folder inside it: that
   copy is for Firefox. (Loaded by mistake it still works, but the browser lists an error about
   'background.scripts'.)
4. "TacoGuard website check" now shows in the list. Leave the folder where it is: the browser reads
   the add-on from there each time it starts.

The browser may remind you at start-up that a developer-mode add-on is switched on. That is normal
for add-ons loaded this way.

To also check sites in private (Incognito / InPrivate) windows, open the add-on's **Details** and
switch on "Allow in Incognito" / "Allow in InPrivate".

## Install in Firefox

Firefox needs a slightly different `manifest.json`, so there is a ready-made copy of the add-on in
the `firefox` folder.

1. Type `about:debugging#/runtime/this-firefox` in the address bar and press Enter.
2. Click **Load Temporary Add-on...** and pick the file `firefox\manifest.json` inside this folder.
3. Firefox forgets a temporary add-on when it closes, so you repeat this after each restart. A
   permanent install needs the add-on to be signed by Mozilla, which has not been done yet.

If Firefox asks, or under the add-on's **Permissions** tab, allow it to reach `127.0.0.1`.

## Check that it works

1. Start TacoGuard.
2. Open the add-on's options (Chrome: **Details** > **Extension options**; Firefox: **Preferences**)
   and click **Test the connection**. It should say that TacoGuard answered.

If you run TacoGuard on another port, type it there and click **Save**.

## What the permissions are for

| Permission | Why it is needed |
|---|---|
| `webNavigation` | To hear that a tab is about to open a website, and which one. The browser describes it as "Read your browsing history", because the add-on sees the addresses you open as you open them. It uses the site's name for the question to TacoGuard and keeps nothing. |
| `storage` | To keep the port number, and to hold "Open it anyway" choices in the browser's session storage (memory only). |
| Access to `http://127.0.0.1/*` | To ask TacoGuard on this PC. It covers this computer only, on any port, so that you can change the port. |

Left out on purpose:

- **Access to websites** ("read and change all your data on all websites"). The add-on never reads
  or changes a page.
- **`tabs`**. Sending a tab to the warning page works without it.
- **`declarativeNetRequest`**. It is the browser's built-in blocker: it blocks from a fixed list
  of rules, and the browser limits how many rules an add-on may change while running. It would
  also mean copying the lists into the browser. Asking
  TacoGuard keeps one copy of the lists, in one place, always up to date.
- **`webRequestBlocking`**. This is the old way to hold a page until an add-on has decided. Current
  Chrome, Edge and Brave only allow it for add-ons installed by a company's administrator.

## Limits, said plainly

- **The site may start loading before the warning shows.** Today's Chrome, Edge and Brave don't let
  an add-on like this hold a page back while it asks. The add-on is told that a tab is about to
  open a site, asks TacoGuard (usually a few thousandths of a second) and then swaps the tab to
  the warning page. For a moment the bad site may already be loading, or even show, most likely
  right after the browser has started or has been idle. Treat the add-on as a fast warning, not a
  wall. The Firefox copy works the same way.
- **Only the page you open is checked**, not pictures, adverts or frames inside a page, and not
  downloads started by a page.
- **Pages the browser loads ahead of time** (while you type an address, for instance) are checked
  when they are shown, which can be a moment later than usual.
- **TacoGuard must be running.** If it is closed, slow to answer (over 2 seconds), switched off
  in its settings, or protection is paused, websites open as usual and the add-on stays quiet.
- **Lists are never complete.** A brand-new scam site may not be listed yet. Keep your browser's
  own protection (Safe Browsing, SmartScreen) switched on: this add-on works next to it, not
  instead of it.
- **Lists can be wrong.** If a site you trust is stopped, add it under "never block these sites" in
  TacoGuard's settings. "Open it anyway" works for that tab until it leaves the site.
- **Your browser's history** still lists the address of a stopped site, like any other address you
  opened. That is the browser's own record, not the add-on's.
- Private windows are not checked unless you allow the add-on there (see the install steps).
- Other programs on this PC that run under your Windows account could ask TacoGuard the same
  question. They only learn whether a name is on a public list.

## The files

| File | What it is |
|---|---|
| `manifest.json` | The add-on's description and permissions (Chrome, Edge, Brave) |
| `background.js` | Asks TacoGuard and sends the tab to the warning page |
| `blocked.html`, `blocked.js` | The warning page |
| `options.html`, `options.js` | The options (port, connection test) |
| `pages.css`, `icon.png` | Looks |
| `firefox\` | The same files with Firefox's `manifest.json`. The copies must stay identical: TacoGuard's tests check that |
