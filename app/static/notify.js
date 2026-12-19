/* RunBook browser notifications: tell you when jobs end, when they find critical or high findings, and
   when the queue is empty. Off until you turn them on from the bell in the top bar. Everything is kept in
   this browser (localStorage). One open tab polls the server at a time; the others stay quiet. */
(function () {
  const menu = document.getElementById("notify-menu");
  if (!menu) return;
  const stateEl = document.getElementById("notify-state");
  const toggleBtn = document.getElementById("notify-toggle");
  const testBtn = document.getElementById("notify-test");
  const prefsBox = document.getElementById("notify-prefs");
  const KEY = "runbook-notify", CURSOR = "runbook-notify-cursor", LOCK = "runbook-notify-lock";
  const POLL_MS = 5000, LOCK_MS = 12000;
  const tabId = Math.random().toString(36).slice(2);
  const DEFAULTS = { on: false, jobs: true, severe: true, queue: true };
  let timer = null;

  const store = {
    get(key) { try { return localStorage.getItem(key); } catch (e) { return null; } },
    set(key, value) { try { localStorage.setItem(key, value); } catch (e) { /* storage unavailable */ } },
  };
  function prefs() {
    try { return Object.assign({}, DEFAULTS, JSON.parse(store.get(KEY) || "{}")); } catch (e) { return Object.assign({}, DEFAULTS); }
  }
  function savePrefs(p) { store.set(KEY, JSON.stringify(p)); }

  function supported() { return "Notification" in window; }
  function permission() { return supported() ? Notification.permission : "unsupported"; }

  function render() {
    const p = prefs();
    const perm = permission();
    const active = p.on && perm === "granted";
    menu.classList.toggle("on", active);
    prefsBox.querySelectorAll("input[data-pref]").forEach((box) => { box.checked = !!p[box.dataset.pref]; });
    prefsBox.disabled = !active;
    testBtn.hidden = !active;
    toggleBtn.hidden = false;
    toggleBtn.textContent = active ? "Turn off" : "Turn on";
    if (!supported()) {
      stateEl.textContent = "This browser doesn't support notifications.";
      toggleBtn.hidden = true;
    } else if (!window.isSecureContext) {
      stateEl.textContent = "Browsers only allow notifications on https:// or http://localhost. Open RunBook through " +
        "the SSH tunnel at http://localhost:" + (location.port || "8000") + ".";
      toggleBtn.hidden = true;
    } else if (perm === "denied") {
      stateEl.textContent = "Blocked in this browser. Allow notifications for this site in the browser's site " +
        "settings, then reload the page.";
      toggleBtn.hidden = true;
    } else if (active) {
      stateEl.textContent = "On in this browser.";
    } else {
      stateEl.textContent = "Off. Turn them on to hear about jobs while you work in other tabs or apps.";
    }
  }

  function show(title, options, link) {
    try {
      const n = new Notification(title, options);
      n.onclick = () => { window.focus(); if (link) location.href = link; n.close(); };
    } catch (e) { /* e.g. a browser that only allows notifications from a service worker */ }
  }

  // Only one tab polls: whichever holds the lock, renewed on every poll. Another tab takes over when it lapses.
  function holdLock() {
    let lock = null;
    try { lock = JSON.parse(store.get(LOCK) || "null"); } catch (e) { lock = null; }
    if (lock && lock.id !== tabId && Date.now() - lock.t < LOCK_MS) return false;
    store.set(LOCK, JSON.stringify({ id: tabId, t: Date.now() }));
    return true;
  }

  async function poll() {
    const p = prefs();
    if (!p.on || permission() !== "granted" || !holdLock()) return;
    const cursor = store.get(CURSOR);
    try {
      const res = await fetch("/notifications" + (cursor !== null ? "?after=" + encodeURIComponent(cursor) : ""));
      if (!res.ok) return;
      const data = await res.json();
      if (store.get(CURSOR) !== cursor) return;   // another tab got here first
      store.set(CURSOR, String(data.cursor));
      for (const e of data.events) {
        const where = e.target + (e.engagement ? " · " + e.engagement : "");
        const severe = e.critical + e.high;
        if (p.severe && severe) {
          const parts = [];
          if (e.critical) parts.push(e.critical + " critical");
          if (e.high) parts.push(e.high + " high");
          show(e.tool + ": " + parts.join(", ") + " finding" + (severe === 1 ? "" : "s"),
            { body: where + "\n" + (e.summary || ""), tag: "runbook-job-" + e.job_id, requireInteraction: true },
            "/engagements/" + e.engagement_id + "/findings?sev=critical,high");
        } else if (p.jobs) {
          const verb = { finished: "finished", failed: "failed", stopped: "was stopped" }[e.status] || e.status;
          const problem = e.parse_status === "failed" || e.parse_status === "empty" ? " (check the raw output)" : "";
          show(e.tool + " " + verb + problem, { body: where + "\n" + (e.summary || ""), tag: "runbook-job-" + e.job_id },
            "/jobs/" + e.job_id);
        }
      }
      if (p.queue && data.events.length && data.queue_empty) {
        show("RunBook: the queue is empty", { body: "Every queued job has ended.", tag: "runbook-queue" }, "");
      }
    } catch (e) { /* the tunnel may be down: try again on the next poll */ }
  }

  function start() {
    if (!timer) timer = setInterval(poll, POLL_MS);
    poll();
  }
  function stop() {
    if (timer) clearInterval(timer);
    timer = null;
  }

  toggleBtn.addEventListener("click", async () => {
    const p = prefs();
    if (p.on && permission() === "granted") {
      p.on = false;
      savePrefs(p);
      stop();
      render();
      return;
    }
    const result = permission() === "granted" ? "granted" : await Notification.requestPermission();
    if (result === "granted") {
      p.on = true;
      savePrefs(p);
      try { localStorage.removeItem(CURSOR); } catch (e) { /* ignore */ }   // start from now, not from history
      start();
    }
    render();
  });
  testBtn.addEventListener("click", () => {
    show("RunBook notifications are on", { body: "This is how a finished job will look.", tag: "runbook-test" }, "");
  });
  prefsBox.addEventListener("change", (ev) => {
    const box = ev.target.closest("input[data-pref]");
    if (!box) return;
    const p = prefs();
    p[box.dataset.pref] = box.checked;
    savePrefs(p);
  });
  // Close the menu when clicking elsewhere.
  document.addEventListener("click", (ev) => { if (menu.open && !menu.contains(ev.target)) menu.open = false; });
  // A change made in another tab (turned on or off there) applies here too.
  window.addEventListener("storage", (ev) => {
    if (ev.key !== KEY) return;
    render();
    if (prefs().on && permission() === "granted") start(); else stop();
  });

  render();
  if (prefs().on && permission() === "granted") start();
})();
