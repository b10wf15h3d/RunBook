/* RunBook front end: command previews, running jobs, live output and triage. No external libraries. */
(function () {
  "use strict";

  const esc = (s) => s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  // Convert terminal colour codes to spans. Other escape sequences are dropped.
  function ansiToHtml(line) {
    let out = "";
    let open = false;
    const parts = line.split(/(\x1b\[[0-9;?]*[ -\/]*[@-~])/);
    for (const part of parts) {
      const m = /^\x1b\[([0-9;]*)m$/.exec(part);
      if (m) {
        if (open) { out += "</span>"; open = false; }
        const classes = [];
        for (const code of (m[1] || "0").split(";")) {
          const n = parseInt(code || "0", 10);
          if (n === 1) classes.push("a-bold");
          else if ((n >= 30 && n <= 37) || (n >= 90 && n <= 97)) classes.push("a-" + n);
        }
        if (classes.length) { out += '<span class="' + classes.join(" ") + '">'; open = true; }
      } else if (!/^\x1b/.test(part)) {
        out += esc(part.replace(/\x1b[^a-zA-Z]*[a-zA-Z]?/g, ""));
      }
    }
    return out + (open ? "</span>" : "");
  }

  async function post(url, data) {
    const body = new URLSearchParams(data || {});
    const res = await fetch(url, { method: "POST", body });
    let json = {};
    try { json = await res.json(); } catch (e) { /* not JSON */ }
    if (!res.ok) throw new Error(json.error || json.detail || ("Request failed (" + res.status + ")"));
    return json;
  }

  // --- live output ------------------------------------------------------------
  function Console(el, pauseBtn) {
    let paused = false;
    let source = null;
    if (pauseBtn) {
      pauseBtn.addEventListener("click", () => {
        paused = !paused;
        pauseBtn.textContent = paused ? "Resume scroll" : "Pause scroll";
        if (!paused) el.scrollTop = el.scrollHeight;
      });
    }
    return {
      attach(jobId, onEnd) {
        this.close();
        el.innerHTML = "";
        source = new EventSource("/jobs/" + jobId + "/stream");
        source.onmessage = (ev) => {
          const div = document.createElement("div");
          div.innerHTML = ansiToHtml(JSON.parse(ev.data)) || "&nbsp;";
          el.appendChild(div);
          while (el.childNodes.length > 5000) el.removeChild(el.firstChild);
          if (!paused) el.scrollTop = el.scrollHeight;
        };
        source.addEventListener("end", (ev) => {
          source.close();
          source = null;
          if (onEnd) onEnd(JSON.parse(ev.data));
        });
        source.onerror = () => { /* the browser reconnects automatically */ };
      },
      close() { if (source) { source.close(); source = null; } },
    };
  }

  // --- triage -------------------------------------------------------------------
  function bindTriage(root) {
    // A merged issue (data-ids) saves on every one of its findings at once, through the bulk endpoint.
    const bulkUrl = (el) => {
      const card = el.closest("[data-engagement]");
      return "/engagements/" + (card ? card.dataset.engagement : bulkEngagement) + "/findings/bulk";
    };
    const save = (el, data) => el.dataset.ids
      ? post(bulkUrl(el), Object.assign({ ids: el.dataset.ids }, data))
      : post("/findings/" + el.dataset.id, data);
    root.querySelectorAll("select.triage").forEach((sel) => {
      sel.addEventListener("change", () => save(sel, { triage: sel.value }).then(() => {
        const mixed = sel.querySelector("option[disabled]");
        if (mixed) mixed.remove();
      }).catch((e) => alert(e.message)));
    });
    root.querySelectorAll("input.notes").forEach((inp) => {
      let last = inp.value;
      inp.addEventListener("change", () => {
        if (inp.value === last) return;
        save(inp, { notes: inp.value }).then(() => { last = inp.value; }).catch((e) => alert(e.message));
      });
    });
    root.querySelectorAll("button.copy-md").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const card = btn.closest("[data-engagement]");
        const url = "/engagements/" + card.dataset.engagement + "/findings.md?ids=" + encodeURIComponent(btn.dataset.ids);
        try {
          const res = await fetch(url);
          if (!res.ok) throw new Error("Couldn't get the Markdown (" + res.status + ")");
          const text = await res.text();
          if (navigator.clipboard && window.isSecureContext) {
            await navigator.clipboard.writeText(text);
            const label = btn.textContent;
            btn.textContent = "Copied";
            setTimeout(() => { btn.textContent = label; }, 1500);
          } else {
            window.open(url, "_blank");
          }
        } catch (e) { alert(e.message); }
      });
    });
  }

  // --- theme: system (default), light or dark ----------------------------------
  // "System" follows the operating system's setting. The button cycles System -> Light -> Dark.
  const themeToggle = document.getElementById("theme-toggle");
  const THEMES = ["system", "light", "dark"];
  const LABELS = { system: "system", light: "light", dark: "dark" };
  function savedTheme() {
    const t = document.documentElement.dataset.theme;
    return t === "light" || t === "dark" ? t : "system";
  }
  function applyTheme(theme) {
    if (theme === "system") delete document.documentElement.dataset.theme;
    else document.documentElement.dataset.theme = theme;
    try {
      if (theme === "system") localStorage.removeItem("runbook-theme");
      else localStorage.setItem("runbook-theme", theme);
    } catch (e) { /* storage unavailable: the choice applies to this page only */ }
  }
  function showThemeIcon() {
    if (!themeToggle) return;
    const theme = savedTheme();
    const next = THEMES[(THEMES.indexOf(theme) + 1) % THEMES.length];
    themeToggle.querySelectorAll("[data-theme-icon]").forEach((svg) => { svg.hidden = svg.dataset.themeIcon !== theme; });
    themeToggle.setAttribute("aria-label", "Theme: " + LABELS[theme] + ". Click for " + LABELS[next]);
    themeToggle.title = "Theme: " + LABELS[theme] + ". Click for " + LABELS[next];
  }
  if (themeToggle) {
    themeToggle.addEventListener("click", () => {
      applyTheme(THEMES[(THEMES.indexOf(savedTheme()) + 1) % THEMES.length]);
      showThemeIcon();
    });
    showThemeIcon();
  }

  // --- scope upload (engagement form) ----------------------------------------------
  // Reads a .txt file in the browser and adds its targets to the scope box. Nothing is uploaded
  // to the server until the form is saved, when every target is validated as usual.
  const MAX_SCOPE_FILE = 1024 * 1024;
  document.querySelectorAll("input.scope-upload").forEach((input) => {
    const box = document.getElementById(input.dataset.target);
    const result = input.closest(".upload-row").querySelector(".upload-result");
    const report = (message, ok) => { result.textContent = message; result.className = "upload-result small " + (ok ? "ok" : "error"); };
    input.addEventListener("change", () => {
      const file = input.files && input.files[0];
      input.value = "";   // allow choosing the same file again
      if (!file) return;
      if (!/\.txt$/i.test(file.name)) { report(file.name + " isn't a .txt file. Only .txt files are accepted.", false); return; }
      if (file.size > MAX_SCOPE_FILE) { report(file.name + " is larger than 1 MB.", false); return; }
      const reader = new FileReader();
      reader.onerror = () => report("Couldn't read " + file.name + ".", false);
      reader.onload = () => {
        const text = String(reader.result || "");
        if (text.includes("\u0000")) { report(file.name + " doesn't look like a text file.", false); return; }
        const existing = new Set(box.value.split(/\r?\n/).map((l) => l.trim()).filter(Boolean));
        const lines = text.replace(/^\uFEFF/, "").split(/\r\n|\n|\r/).map((l) => l.trim());
        const added = [];
        let duplicates = 0;
        for (const line of lines) {
          if (!line || line.startsWith("#")) continue;
          if (existing.has(line)) { duplicates++; continue; }
          existing.add(line);
          added.push(line);
        }
        if (!added.length) { report(duplicates ? "No new targets in " + file.name + "." : file.name + " has no targets.", false); return; }
        box.value = (box.value.trim() ? box.value.replace(/\s+$/, "") + "\n" : "") + added.join("\n");
        report("Added " + added.length + " target" + (added.length === 1 ? "" : "s") + " from " + file.name +
               (duplicates ? " (" + duplicates + " already listed)" : "") + ". They're checked when you save.", true);
      };
      reader.readAsText(file);
    });
  });

  // --- delete from the engagements list ---------------------------------------------
  const deleteDialog = document.getElementById("delete-dialog");
  if (deleteDialog) {
    const form = document.getElementById("delete-dialog-form");
    const fill = (field, text) => deleteDialog.querySelectorAll('[data-field="' + field + '"]').forEach((el) => { el.textContent = text; });
    document.querySelectorAll("button.delete-engagement").forEach((btn) => {
      btn.addEventListener("click", () => {
        const jobs = parseInt(btn.dataset.jobs || "0", 10);
        form.action = "/engagements/" + btn.dataset.id + "/delete";
        form.reset();
        fill("name", btn.dataset.name);
        fill("jobs", jobs + " job record" + (jobs === 1 ? "" : "s"));
        fill("evidence", btn.dataset.evidence);
        deleteDialog.querySelector('[data-field="active-warning"]').hidden = !btn.dataset.active;
        deleteDialog.showModal();
        form.confirm_name.focus();
      });
    });
    deleteDialog.querySelector('[data-action="cancel"]').addEventListener("click", () => deleteDialog.close());
  }

  // --- stop everything ----------------------------------------------------------
  const stopAll = document.getElementById("stop-all");
  if (stopAll) {
    stopAll.addEventListener("click", async () => {
      if (!confirm("Stop the running job and clear the queue?")) return;
      try { const r = await post("/stop-all"); stopAll.textContent = "Stopped (" + r.stopped + ")"; setTimeout(() => { stopAll.textContent = "Stop everything"; }, 2500); }
      catch (e) { alert(e.message); }
    });
  }

  // --- module panels ------------------------------------------------------------
  function bindPanel(panel, onQueued) {
    const engagement = panel.dataset.engagement;
    const moduleId = panel.dataset.module;
    const target = panel.querySelector("select.target");
    if (!target) return;
    const preview = panel.querySelector(".preview");
    const warnings = panel.querySelector(".warnings");
    const blockedBox = panel.querySelector(".blocked");
    const notInstalled = panel.querySelector(".not-installed");
    const canRun = () => blockedBox.children.length === 0 && notInstalled.hidden;
    const scopeState = panel.querySelector(".scope-state");
    const runBtn = panel.querySelector(".run");
    const runError = panel.querySelector(".run-error");
    let seq = 0;

    const authSel = panel.querySelector("select.auth");

    function values() {
      const data = { target: target.value };
      panel.querySelectorAll("select.opt").forEach((s) => { data[s.name] = s.value; });
      if (authSel) data.auth = authSel.value;
      return data;
    }

    // The Authentication dropdown lists the profiles for the chosen target. It always starts at None:
    // a new target, or a profile that no longer applies, goes back to unauthenticated.
    function showAuthChoices(choices, chosen) {
      if (!authSel || !choices) return;
      const keep = choices.some((c) => c.id === chosen) ? chosen : "";
      authSel.innerHTML = '<option value="">None (unauthenticated)</option>' +
        choices.map((c) => '<option value="' + esc(c.id) + '">' + esc(c.label) + "</option>").join("");
      authSel.value = keep;
      authSel.closest(".auth-field").hidden = choices.length === 0;
      const title = panel.querySelector(".panel-title");
      let badge = title.querySelector(".auth-badge");
      if (keep) {
        if (!badge) { badge = document.createElement("span"); badge.className = "pill pill-accent auth-badge"; title.append(" ", badge); }
        badge.textContent = "🔒 " + authSel.options[authSel.selectedIndex].text.split(" · ")[0];
      } else if (badge) badge.remove();
    }

    async function refresh(reset) {
      const mine = ++seq;
      if (reset && authSel) authSel.value = "";
      const params = new URLSearchParams(values());
      if (reset) params.set("reset", "1");
      runError.textContent = "";
      try {
        const res = await fetch("/engagements/" + engagement + "/modules/" + moduleId + "/preview?" + params);
        const data = await res.json();
        if (mine !== seq) return;
        if (!res.ok) { preview.textContent = ""; scopeState.textContent = data.error || "Preview failed"; runBtn.disabled = true; return; }
        if (reset) {
          for (const [name, value] of Object.entries(data.options)) {
            const sel = panel.querySelector('select[name="opt_' + name + '"]');
            if (sel) sel.value = value;
          }
        }
        preview.textContent = data.command;
        showAuthChoices(data.auth_choices, data.auth);
        warnings.innerHTML = data.warnings.map((w) => '<div class="note">' + esc(w) + "</div>").join("");
        blockedBox.innerHTML = data.blocked.map((b) => '<div class="note note-danger">' + esc(b) + "</div>").join("");
        scopeState.textContent = data.allowed ? "" : data.reason;
        notInstalled.hidden = data.installed;
        runBtn.disabled = !canRun();
        runBtn.title = !data.installed ? "Not installed" : (data.blocked.length ? data.blocked[0] : "");
        const all = panel.querySelector(".run-all");
        if (all) all.disabled = !canRun();
      } catch (e) {
        if (mine === seq) scopeState.textContent = "Couldn't reach RunBook: " + e.message;
      }
    }

    // "Run on all N discovered ... services": delegated, because the button is replaced when the
    // number of services changes.
    panel.addEventListener("click", async (ev) => {
      const btn = ev.target.closest(".run-all");
      if (!btn || btn.disabled) return;
      const count = btn.dataset.count;
      const name = panel.querySelector(".panel-title").firstChild.textContent.trim();
      if (!confirm("Queue " + count + " " + name + " jobs, one per service? They run one at a time.")) return;
      runError.textContent = "";
      btn.disabled = true;
      const label = btn.textContent;
      try {
        const data = values();
        delete data.target;
        delete data.auth;          // Run on all is always unauthenticated
        data.expected_count = count;
        data.subset = panel.dataset.subset || "";
        const res = await post("/engagements/" + engagement + "/modules/" + moduleId + "/run-all", data);
        btn.textContent = "Queued " + res.count + " jobs (#" + res.job_ids[0] + " to #" + res.job_ids[res.job_ids.length - 1] + ")";
        setTimeout(() => { btn.textContent = label; btn.disabled = !canRun(); }, 3000);
        onQueued(res.job_ids[0]);
      } catch (e) {
        runError.textContent = e.message;
        btn.disabled = !canRun();
      }
    });

    target.addEventListener("change", () => refresh(true));
    panel.querySelectorAll("select.opt").forEach((s) => s.addEventListener("change", () => refresh(false)));
    if (authSel) authSel.addEventListener("change", () => refresh(false));

    panel.querySelector(".copy").addEventListener("click", async (ev) => {
      const btn = ev.currentTarget;
      try { await navigator.clipboard.writeText(preview.textContent); btn.textContent = "Copied"; }
      catch (e) { btn.textContent = "Select and copy"; }
      setTimeout(() => { btn.textContent = "Copy"; }, 1500);
    });

    runBtn.addEventListener("click", async () => {
      runError.textContent = "";
      runBtn.disabled = true;
      try {
        const data = values();
        const optData = {};
        for (const [k, v] of Object.entries(data)) optData[k] = v;
        optData.expected_command = preview.textContent;
        const res = await post("/engagements/" + engagement + "/modules/" + moduleId + "/run", optData);
        if (!res.matches_preview) {
          runError.textContent = "Note: the queued command differs from the preview. Check the job page.";
          preview.textContent = res.command;
        }
        runBtn.textContent = "Queued #" + res.job_id;
        setTimeout(() => { runBtn.textContent = "Run"; }, 2000);
        onQueued(res.job_id);
      } catch (e) {
        runError.textContent = e.message;
      } finally {
        runBtn.disabled = !canRun();
      }
    });

    refresh(false);
  }

  // --- tab bar: counts, "new" dots and the running job strip (every engagement tab) ------
  const store = {
    get(key) { try { return localStorage.getItem(key); } catch (e) { return null; } },
    set(key, value) { try { localStorage.setItem(key, value); } catch (e) { /* storage unavailable */ } },
  };

  function elapsed(iso) {
    const secs = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
    const h = Math.floor(secs / 3600), m = Math.floor((secs % 3600) / 60), s = secs % 60;
    return (h ? h + "h " : "") + (h || m ? m + "m " : "") + s + "s";
  }

  // Calls onChange() when the engagement's newest job changes (a job queued or finished).
  function initTab(engagementId, onChange) {
    const bar = document.getElementById("tabbar");
    if (!bar) return;
    const tab = bar.dataset.tab;
    const seenKey = (what) => "runbook-seen-" + what + "-" + engagementId;
    const strip = document.getElementById("jobstrip");
    const stripText = strip.querySelector(".jobstrip-text");
    const live = strip.querySelector(".live");
    const stopBtn = document.getElementById("jobstrip-stop");
    let running = null;
    let lastLatest;

    function showCounts(counts) {
      bar.querySelector('[data-count="services"]').textContent = counts.services;
      bar.querySelector('[data-count="findings"]').textContent = counts.findings;
      const unrated = bar.querySelector('[data-count="unrated"]');
      unrated.hidden = !counts.unrated;
      unrated.querySelector("span").textContent = counts.unrated;
      // The tab you're on counts as seen; the others show a dot when something arrived since your last look.
      if (tab === "findings") store.set(seenKey("findings"), counts.latest_finding);
      if (tab === "services") store.set(seenKey("services"), counts.latest_service);
      const seenF = parseInt(store.get(seenKey("findings")) || "0", 10);
      const seenS = parseInt(store.get(seenKey("services")) || "0", 10);
      bar.querySelector('[data-new="findings"]').hidden = tab === "findings" || !(counts.latest_finding > seenF);
      bar.querySelector('[data-new="services"]').hidden = tab === "services" || !(counts.latest_service > seenS);
    }
    // First visit to an engagement: nothing is "new" yet.
    if (store.get(seenKey("findings")) === null) store.set(seenKey("findings"), bar.dataset.latestFinding);
    if (store.get(seenKey("services")) === null) store.set(seenKey("services"), bar.dataset.latestService);

    stopBtn.addEventListener("click", async () => {
      if (!running) return;
      try { await post("/jobs/" + running.id + "/stop"); } catch (e) { alert(e.message); }
    });

    function showJob(data) {
      running = data.running;
      live.hidden = !running;
      stopBtn.hidden = !running;
      if (running) {
        stripText.className = "jobstrip-text";
        stripText.innerHTML = "";
        const link = document.createElement("a");
        link.href = "/jobs/" + running.id;
        link.innerHTML = "<strong>Job #" + running.id + "</strong>";
        stripText.append(link, " " + running.module + " on " + running.target +
          (running.started_at ? " · running " + elapsed(running.started_at) : "") +
          (data.queued.length ? " · " + data.queued.length + " queued" : ""));
      } else {
        stripText.className = "jobstrip-text muted";
        stripText.textContent = data.queued.length ? data.queued.length + " job(s) queued" : "No job running";
      }
    }

    async function poll() {
      try {
        const res = await fetch("/engagements/" + engagementId + "/status");
        const data = await res.json();
        showCounts(data.counts);
        showJob(data);
        const newest = data.latest ? data.latest.id + ":" + data.latest.status : null;
        if (lastLatest !== undefined && newest !== lastLatest && onChange) onChange(data);
        lastLatest = newest;
      } catch (e) { /* RunBook may be restarting */ }
    }
    poll();
    setInterval(poll, 2000);
  }

  // Filters on the Services and Findings tabs apply as soon as they change.
  function autoSubmit(form) {
    if (!form) return;
    form.querySelectorAll("select, input[type=checkbox], input[type=radio]").forEach((el) => {
      el.addEventListener("change", () => form.submit());
    });
  }

  // Re-render #refreshable from the server, unless the user is in the middle of something there.
  async function refreshContent() {
    const current = document.getElementById("refreshable");
    if (!current) return;
    const active = document.activeElement;
    if ((active && current.contains(active) && /INPUT|SELECT|TEXTAREA/.test(active.tagName)) ||
        current.querySelector("input.pick:checked")) return;
    try {
      const res = await fetch(location.pathname + location.search);
      const doc = new DOMParser().parseFromString(await res.text(), "text/html");
      const fresh = doc.getElementById("refreshable");
      if (!fresh) return;
      const open = new Set([...current.querySelectorAll("details[open] > summary")].map((s) => s.textContent));
      current.innerHTML = fresh.innerHTML;
      current.querySelectorAll("details > summary").forEach((s) => { if (open.has(s.textContent)) s.parentElement.open = true; });
      bindTriage(current);
      autoSubmit(current.querySelector("form.filters"));
      bindBulk(current);
    } catch (e) { /* try again on the next change */ }
  }

  // --- Findings tab: bulk triage ----------------------------------------------------
  let bulkEngagement = null;
  function bindBulk(root) {
    const bar = root.querySelector("#bulk-bar");
    if (!bar) return;
    const picks = () => [...root.querySelectorAll("input.pick")];
    const chosen = () => picks().filter((c) => c.checked).map((c) => c.value);
    const update = () => {
      const n = chosen().length;
      bar.hidden = n === 0;
      root.querySelector("#bulk-count").textContent = n;
      const all = root.querySelector("#select-all");
      if (all) all.checked = n > 0 && n === picks().length;
    };
    picks().forEach((c) => c.addEventListener("change", update));
    const all = root.querySelector("#select-all");
    if (all) all.addEventListener("change", () => { picks().forEach((c) => { c.checked = all.checked; }); update(); });
    root.querySelector("#bulk-clear").addEventListener("click", () => { picks().forEach((c) => { c.checked = false; }); update(); });
    bar.querySelectorAll("[data-triage]").forEach((btn) => btn.addEventListener("click", async () => {
      const ids = chosen();
      if (!ids.length) return;
      try {
        await post("/engagements/" + bulkEngagement + "/findings/bulk", { ids: ids.join(","), triage: btn.dataset.triage });
        location.reload();
      } catch (e) { alert(e.message); }
    }));
  }

  function initFindings(engagementId) {
    bulkEngagement = engagementId;
    bindTriage(document);
    bindBulk(document);
    autoSubmit(document.getElementById("finding-filters"));
  }

  // --- Run tab: collapsible tool groups, and opening a tool from the Services tab ------
  function initGroups() {
    document.querySelectorAll(".panel-group").forEach((group) => {
      const toggle = group.querySelector(".group-toggle");
      if (!toggle) return;
      const key = "runbook-group-" + group.dataset.group;
      const set = (open) => {
        toggle.setAttribute("aria-expanded", open ? "true" : "false");
        toggle.querySelector(".chev").textContent = open ? "▾" : "▸";
        group.classList.toggle("collapsed-group", !open);
        const summary = group.querySelector(".group-summary");
        if (summary) summary.hidden = open;
      };
      set(store.get(key) !== "closed");
      if (!toggle.dataset.bound) {
        toggle.dataset.bound = "1";
        toggle.addEventListener("click", () => {
          const open = toggle.getAttribute("aria-expanded") !== "true";
          store.set(key, open ? "open" : "closed");
          set(open);
        });
      }
    });
  }

  // Infrastructure engagements: the Infrastructure group's sections by kind of service.
  // "Hide what Nmap didn't find" and each section's open or closed state are kept in the browser.
  function initSections() {
    document.querySelectorAll(".svc-sections").forEach((box) => {
      const anything = box.dataset.anythingFound === "1";
      const hide = box.querySelector(".svc-hide-missing");
      const apply = (on) => {
        box.classList.toggle("hide-missing", anything && on);
        if (hide) hide.checked = on;
      };
      apply(store.get("runbook-hide-missing") !== "0");
      if (hide && !hide.dataset.bound) {
        hide.dataset.bound = "1";
        hide.addEventListener("change", () => { store.set("runbook-hide-missing", hide.checked ? "1" : "0"); apply(hide.checked); });
      }
      const show = box.querySelector(".svc-show-missing");
      if (show && !show.dataset.bound) {
        show.dataset.bound = "1";
        show.addEventListener("click", () => { store.set("runbook-hide-missing", "0"); apply(false); });
      }
      box.querySelectorAll(".svc-section").forEach((section) => {
        const toggle = section.querySelector(".svc-toggle");
        const key = "runbook-svc-" + section.dataset.section;
        const set = (open) => {
          section.classList.toggle("svc-closed", !open);
          toggle.setAttribute("aria-expanded", open ? "true" : "false");
          toggle.querySelector(".chev").textContent = open ? "▾" : "▸";
        };
        set(store.get(key) !== "closed");
        if (!toggle.dataset.bound) {
          toggle.dataset.bound = "1";
          toggle.addEventListener("click", () => {
            const open = toggle.getAttribute("aria-expanded") !== "true";
            store.set(key, open ? "open" : "closed");
            set(open);
          });
        }
      });
    });
  }

  function openFromLink() {
    const params = new URLSearchParams(location.search);
    const key = params.get("tool"), target = params.get("target");
    if (!key) return;
    const panel = document.getElementById("panel-" + key);
    if (!panel) return;
    const group = panel.closest(".panel-group");
    const toggle = group && group.querySelector(".group-toggle");
    if (toggle && toggle.getAttribute("aria-expanded") !== "true") toggle.click();
    // A panel in a hidden or closed section is shown first.
    const box = panel.closest(".svc-sections");
    if (box && box.classList.contains("hide-missing") && panel.closest(".svc-missing")) {
      const show = box.querySelector(".svc-show-missing");
      if (show) show.click();
    }
    const sectionToggle = panel.closest(".svc-section") && panel.closest(".svc-section").querySelector(".svc-toggle");
    if (sectionToggle && sectionToggle.getAttribute("aria-expanded") !== "true") sectionToggle.click();
    const select = panel.querySelector("select.target");
    if (select && target && [...select.options].some((o) => o.value === target)) {
      select.value = target;
      select.dispatchEvent(new Event("change"));
    }
    panel.classList.add("highlight");
    panel.scrollIntoView({ block: "center" });
    setTimeout(() => panel.classList.remove("highlight"), 2500);
  }

  // --- engagement page ----------------------------------------------------------

  // --- Authentication card: add, edit, update values, check and delete profiles ------------
  function bindAuth() {
    const card = document.getElementById("auth");
    if (!card) return;
    const engagement = card.dataset.engagement;
    const form = document.getElementById("auth-form");
    const result = form.querySelector(".auth-form-result");
    const field = (name) => form.elements[name];

    function showResult(text, kind) {
      result.hidden = !text;
      result.className = "note auth-form-result" + (kind ? " note-" + kind : "");
      result.textContent = text || "";
    }
    function modeChanged() {
      const burp = form.querySelector('input[name="mode"]:checked').value === "burp";
      form.querySelector(".auth-headers").hidden = burp;
      form.querySelector(".auth-burp-note").hidden = !burp;
    }
    function open(data, focusValues) {
      form.reset();
      showResult("");
      field("profile_id").value = data ? data.profile_id : "";
      form.querySelector(".auth-form-title").textContent = data ? "Edit " + data.name : "Add profile";
      const help = form.querySelector(".auth-headers-help");
      field("headers").value = "";
      if (data) {
        for (const k of ["name", "applies_to", "check_url", "check_kind", "check_text", "on_expiry", "exclude_paths"]) field(k).value = data[k] || "";
        field("interval").value = String(data.interval);
        field("clear_on_end").checked = !!data.clear_on_end;
        form.querySelector('input[name="mode"][value="' + data.mode + '"]').checked = true;
        field("headers").placeholder = data.has_values ? "Leave blank to keep the saved values: " + data.masked.join(" · ") : "Cookie: session=…";
        help.textContent = data.has_values ? "Leave blank to keep the saved values, or paste new ones to replace them all." : "One header per line.";
      } else {
        field("headers").placeholder = "Cookie: session=…\nAuthorization: Bearer …";
        help.textContent = "One header per line. After saving, only the last 4 characters are shown.";
      }
      modeChanged();
      form.hidden = false;
      form.scrollIntoView({ block: "nearest" });
      (focusValues ? field("headers") : field("name")).focus();
    }
    function formData() {
      const data = {};
      for (const el of form.elements) {
        if (!el.name || (el.type === "radio" && !el.checked)) continue;
        if (el.type === "checkbox") { if (el.checked) data[el.name] = el.value; continue; }
        data[el.name] = el.value;
      }
      return data;
    }

    const add = document.getElementById("auth-add");
    if (add) add.addEventListener("click", () => open(null));
    form.querySelectorAll('input[name="mode"]').forEach((r) => r.addEventListener("change", modeChanged));
    document.getElementById("auth-cancel").addEventListener("click", () => { form.hidden = true; form.reset(); });

    document.getElementById("auth-save").addEventListener("click", async (ev) => {
      const btn = ev.currentTarget;
      btn.disabled = true;
      try {
        const data = formData();
        const url = "/engagements/" + engagement + "/auth" + (data.profile_id ? "/" + data.profile_id : "");
        await post(url, data);
        field("headers").value = "";
        location.hash = "auth";
        location.reload();
      } catch (e) {
        showResult(e.message, "danger");
      } finally {
        btn.disabled = false;
      }
    });

    document.getElementById("auth-test").addEventListener("click", async (ev) => {
      const btn = ev.currentTarget;
      btn.disabled = true;
      showResult("Checking…");
      try {
        const r = await post("/engagements/" + engagement + "/auth-test", formData());
        let text = (r.ok ? "Logged in at " : r.ok === false ? "Not logged in at " : "No usable response at ") + r.at + " · " + r.text;
        if (r.via) text += " · through " + r.via;
        if (r.without) text += r.needs_headers ? " · without the headers: " + r.without + ". The headers work and the page needs them."
                                                : " · without the headers it's the same (" + r.without + "), so check the page really needs a login.";
        showResult(text, r.ok ? (r.needs_headers === false ? "" : "ok") : "danger");
      } catch (e) {
        showResult(e.message, "danger");
      } finally {
        btn.disabled = false;
      }
    });

    // Paste a raw request from Burp: keep only the session headers.
    const pasteBox = document.getElementById("auth-paste");
    document.getElementById("auth-paste-toggle").addEventListener("click", () => {
      const wrap = form.querySelector(".auth-paste");
      wrap.hidden = !wrap.hidden;
      if (!wrap.hidden) pasteBox.focus();
    });
    pasteBox.addEventListener("input", () => {
      const keep = /^(cookie|authorization|x-csrf-token|x-xsrf-token|x-api-key|api-key|x-auth-token|x-access-token)\s*:/i;
      const lines = pasteBox.value.split(/\r?\n/).filter((l) => keep.test(l)).map((l) => l.trim());
      if (lines.length) {
        field("headers").value = lines.join("\n");
        pasteBox.value = "";
        form.querySelector(".auth-paste").hidden = true;
        showResult("Copied " + lines.length + " header" + (lines.length === 1 ? "" : "s") + " from the request: " +
                   lines.map((l) => l.split(":")[0]).join(", ") + ".", "ok");
      }
    });

    card.querySelectorAll(".auth-row").forEach((row) => {
      const data = JSON.parse(row.dataset.form);
      const q = (sel) => row.querySelector(sel);
      if (q(".auth-edit")) q(".auth-edit").addEventListener("click", () => open(data));
      if (q(".auth-values")) q(".auth-values").addEventListener("click", () => open(data, true));
      if (q(".auth-delete")) q(".auth-delete").addEventListener("click", async () => {
        if (!confirm("Delete the profile " + data.name + "? Queued jobs that use it will be refused when they're due to start.")) return;
        try { await post("/engagements/" + engagement + "/auth/" + data.profile_id + "/delete", {}); location.reload(); }
        catch (e) { q(".auth-check-result").textContent = e.message; }
      });
      if (q(".auth-check")) q(".auth-check").addEventListener("click", async (ev) => {
        const btn = ev.currentTarget;
        btn.disabled = true;
        q(".auth-check-result").textContent = "Checking…";
        try {
          const r = await post("/engagements/" + engagement + "/auth/" + data.profile_id + "/check", {});
          if (r.ok === null || r.ok === undefined) { q(".auth-check-result").textContent = r.text; btn.disabled = false; return; }
          location.hash = "auth";
          location.reload();
        } catch (e) {
          q(".auth-check-result").textContent = e.message;
          btn.disabled = false;
        }
      });
    });
  }

  function initEngagement(engagementId) {
    bindAuth();
    const out = document.getElementById("live-output");
    const title = document.getElementById("live-title");
    const status = document.getElementById("live-status");
    const queueInfo = document.getElementById("live-queue");
    const stopBtn = document.getElementById("live-stop");
    const consoleView = Console(out, document.getElementById("live-pause"));
    let attached = null;
    let lastLatest; // undefined until the first poll, then the newest job id (or null)

    async function refreshSections() {
      try {
        const res = await fetch(location.pathname + location.search);
        const doc = new DOMParser().parseFromString(await res.text(), "text/html");
        const fresh = doc.getElementById("refreshable");
        const current = document.getElementById("refreshable");
        if (fresh && current) {
          const openDetails = new Set([...current.querySelectorAll("details[open] summary")].map((s) => s.textContent));
          current.innerHTML = fresh.innerHTML;
          current.querySelectorAll("details summary").forEach((s) => { if (openDetails.has(s.textContent)) s.parentElement.open = true; });
          bindTriage(current);
        }
        // A group whose panels changed (for example the Web group on an infrastructure engagement,
        // which appears once Nmap finds web services) is replaced and its panels bound again.
        // Sections count too: a section moves when Nmap first finds its kind of service.
        const signature = (group) => [...group.querySelectorAll(".panel")].map((p) => p.dataset.panel).join(",") +
          "|" + ((group.querySelector(".group-empty") || {}).textContent || "") + "|" +
          [...group.querySelectorAll(".svc-section")].map((x) => x.dataset.section + x.dataset.found).join(",");
        doc.querySelectorAll(".panel-group").forEach((freshGroup) => {
          const group = document.querySelector('.panel-group[data-group="' + freshGroup.dataset.group + '"]');
          if (group && signature(group) !== signature(freshGroup)) {
            group.innerHTML = freshGroup.innerHTML;
            group.querySelectorAll(".panel").forEach((p) => bindPanel(p, onQueued));
            initGroups();
            initSections();
          }
        });
        // Progress badges and counts in the sections change as jobs finish: update them in place,
        // without touching the panels (so options you've chosen are kept).
        doc.querySelectorAll("[data-live]").forEach((fresh) => {
          const el = document.querySelector('[data-live="' + fresh.dataset.live + '"]');
          if (el && el.innerHTML !== fresh.innerHTML) el.innerHTML = fresh.innerHTML;
        });
        // Newly discovered services can add targets to the panels, so refresh the target lists too.
        doc.querySelectorAll(".panel").forEach((freshPanel) => {
          const panel = document.querySelector('.panel[data-panel="' + freshPanel.dataset.panel + '"]');
          const freshSel = freshPanel.querySelector("select.target");
          const sel = panel && panel.querySelector("select.target");
          if (panel && !!freshSel !== !!sel) {
            // The panel gained its first targets (or lost its last): swap in the new panel.
            const replacement = document.importNode(freshPanel, true);
            panel.replaceWith(replacement);
            bindPanel(replacement, onQueued);
            return;
          }
          if (freshSel && sel && freshSel.options.length !== sel.options.length) {
            const keep = sel.value;
            sel.innerHTML = freshSel.innerHTML;
            if ([...sel.options].some((o) => o.value === keep)) sel.value = keep;
          }
          const freshAll = freshPanel.querySelector(".run-all-row");
          const all = panel && panel.querySelector(".run-all-row");
          // Replace the "Run on all" button only when the number of services changed, so its
          // "Queued ..." confirmation isn't overwritten.
          const count = (row) => ((row && row.querySelector(".run-all")) || { dataset: {} }).dataset.count || "";
          if (freshAll && all && count(freshAll) !== count(all)) all.innerHTML = freshAll.innerHTML;
        });
      } catch (e) { /* try again on the next change */ }
    }

    function show(job) {
      title.textContent = "Job #" + job.id + " · " + job.module + " · " + job.target;
      status.hidden = false;
      status.textContent = job.status;
      status.className = "pill status-" + job.status;
      stopBtn.hidden = !(job.status === "running" || job.status === "queued");
      stopBtn.onclick = async () => { try { await post("/jobs/" + job.id + "/stop"); } catch (e) { alert(e.message); } };
    }

    async function poll() {
      try {
        const res = await fetch("/engagements/" + engagementId + "/status");
        const data = await res.json();
        queueInfo.textContent = data.queued.length ? "Queue: " + data.queued.length + " waiting" : "";
        const running = data.running;
        if (running && attached !== running.id) {
          attached = running.id;
          show(running);
          consoleView.attach(running.id, (end) => {
            status.textContent = end.status;
            status.className = "pill status-" + end.status;
            stopBtn.hidden = true;
            if (end.summary) {
              const div = document.createElement("div");
              div.className = end.parse_status === "failed" || end.parse_status === "empty" ? "a-33" : "a-92";
              div.textContent = "── " + end.status + ": " + end.summary;
              out.appendChild(div);
              out.scrollTop = out.scrollHeight;
            }
            refreshSections();
          });
        } else if (!running && !attached && data.latest) {
          attached = data.latest.id;
          show(data.latest);
          consoleView.attach(data.latest.id, null);
        }
        const newest = data.latest ? data.latest.id : null;
        if (lastLatest !== undefined && newest !== lastLatest) refreshSections();
        lastLatest = newest;
      } catch (e) { /* RunBook may be restarting */ }
    }

    function onQueued() { setTimeout(poll, 300); }
    document.querySelectorAll(".panel").forEach((p) => bindPanel(p, onQueued));
    initGroups();
    initSections();
    openFromLink();
    initTab(engagementId);
    bindTriage(document);

    const form = document.getElementById("check-form");
    const result = document.getElementById("check-result");
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      try {
        const r = await post("/engagements/" + engagementId + "/check", { target: form.elements["target"].value });
        result.textContent = r.reason;
        result.style.color = r.allowed ? "var(--success)" : "var(--danger)";
      } catch (e) { result.textContent = e.message; }
    });

    poll();
    setInterval(poll, 2000);
  }

  // --- job page -----------------------------------------------------------------
  function initJob(jobId, active) {
    const consoleView = Console(document.getElementById("live-output"), document.getElementById("live-pause"));
    const stop = document.getElementById("job-stop");
    if (stop) stop.addEventListener("click", async () => { try { await post("/jobs/" + jobId + "/stop"); } catch (e) { alert(e.message); } });
    consoleView.attach(jobId, () => { if (active) setTimeout(() => location.reload(), 600); });
    bindTriage(document);
  }

  // Services and Findings tabs: live counts, and fresh content when a job finishes.
  function initTabPage(engagementId, onFinished) {
    autoSubmit(document.getElementById("service-filters"));
    initTab(engagementId, (data) => {
      if (data.latest && !["queued", "running"].includes(data.latest.status)) (onFinished || refreshContent)();
    });
  }

  // --- screenshots page ---------------------------------------------------------
  function filterShots() {
    const text = document.getElementById("shot-filter").value.toLowerCase();
    const status = document.getElementById("shot-status").value;
    let visible = 0;
    document.querySelectorAll("#shot-grid .shot").forEach((el) => {
      const url = (el.dataset.url || "").toLowerCase();
      const title = (el.dataset.title || "").toLowerCase();
      const st = el.dataset.status || "";
      const matchText = !text || url.includes(text) || title.includes(text) || st.includes(text);
      const matchStatus = !status || st === status;
      const show = matchText && matchStatus;
      el.style.display = show ? "" : "none";
      if (show) visible++;
    });
    const total = document.querySelectorAll("#shot-grid .shot").length;
    const countEl = document.getElementById("shot-count");
    countEl.textContent = text || status ? visible + " of " + total : "";
  }

  function resizeShots() {
    const size = document.getElementById("shot-size").value;
    document.getElementById("shot-grid").style.gridTemplateColumns = "repeat(auto-fill, minmax(" + size + "px, 1fr))";
  }

  window.RunBook = { initEngagement, initJob, initTab: initTabPage, initFindings, ansiToHtml, filterShots, resizeShots };
})();
