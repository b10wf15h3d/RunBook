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
    let res;
    try { res = await fetch(url, { method: "POST", body }); }
    catch (e) { throw new Error("Couldn't reach RunBook. Check that it's running and that the SSH tunnel is up."); }
    let json = {};
    try { json = await res.json(); } catch (e) { /* not JSON */ }
    if (!res.ok) throw new Error(json.error || json.detail || ("Request failed (" + res.status + ")"));
    return json;
  }

  // --- errors: shown on the page, beside what went wrong ---------------------------------------
  // In a table or panel the message goes under the control. For the top bar, the terminal and the selection
  // bar, which have no room, it goes under the tabs. It stays until it's dismissed or the action is tried again.
  function clearError(el) {
    const id = el.dataset.error;
    const old = id && document.getElementById(id);
    if (old) old.remove();
    delete el.dataset.error;
  }
  let errorCount = 0;
  function showError(el, message) {
    clearError(el);
    const box = document.createElement("div");
    box.id = el.dataset.error = "error-" + (++errorCount);
    box.className = "action-error";
    box.setAttribute("role", "alert");
    const text = document.createElement("span");
    text.textContent = message;
    const close = document.createElement("button");
    close.type = "button";
    close.className = "link-button";
    close.textContent = "Dismiss";
    close.addEventListener("click", () => clearError(el));
    box.append(text, close);
    if (el.closest(".topbar, .dock, .bulk, #live, .job-head, .queue")) {
      box.classList.add("page-error");
      document.getElementById("page-top").append(box);
    } else el.insertAdjacentElement("afterend", box);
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
        // The stream always starts from the first line, so start afresh when the browser reconnects.
        source.onopen = () => { el.innerHTML = ""; };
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
      isPaused() { return paused; },
      close() { if (source) { source.close(); source = null; } },
    };
  }

  // Shows that a change on the Findings tab was saved, then brings the counts up to date. The rows stay
  // where they are, so you don't lose your place; they're sorted again when the page or a filter changes.
  let savedTimer, afterSave = null;
  function saved(message) {
    const status = document.getElementById("save-status");
    if (status) {
      status.textContent = message;
      clearTimeout(savedTimer);
      savedTimer = setTimeout(() => { status.textContent = ""; }, 3000);
    }
    if (afterSave) afterSave();
  }
  function showTriage(sel, value) {
    const mixed = sel.querySelector("option[disabled]");
    if (mixed) mixed.remove();
    sel.value = value;
  }
  // value: a severity, or "tool" for the tool's own.
  function showSeverity(sel, value) {
    sel.value = value === "tool" ? sel.dataset.tool : value;
    sel.dataset.saved = sel.value;
    sel.className = "severity sev-" + sel.value;
    sel.parentElement.querySelector(".tool-said").hidden = sel.value === sel.dataset.tool;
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
      let before = sel.value;
      sel.addEventListener("focus", () => { before = sel.value; });
      sel.addEventListener("change", () => save(sel, { triage: sel.value }).then(() => {
        before = sel.value;
        showTriage(sel, sel.value);
        clearError(sel);
        saved("✓ Saved");
      }).catch((e) => { sel.value = before; showError(sel, "Not saved. " + e.message); }));
    });
    root.querySelectorAll("select.severity").forEach((sel) => {
      sel.dataset.saved = sel.value;
      const rate = (value) => save(sel, { severity: value }).then(() => {
        showSeverity(sel, value);
        clearError(sel);
        saved("✓ Saved");
      }).catch((e) => { showSeverity(sel, sel.dataset.saved); showError(sel, "Not saved. " + e.message); });
      sel.addEventListener("change", () => rate(sel.value));
      sel.parentElement.querySelector(".severity-reset").addEventListener("click", () => rate("tool"));
    });
    root.querySelectorAll("input.notes").forEach((inp) => {
      let last = inp.value;
      inp.addEventListener("change", () => {
        if (inp.value === last) return;
        save(inp, { notes: inp.value }).then(() => { last = inp.value; clearError(inp); saved("✓ Note saved"); })
          .catch((e) => showError(inp, "Note not saved. " + e.message));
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
        } catch (e) { showError(btn, e.message); }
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

  // --- menus (Export, and ⋯ on the engagements list): close on a choice, a click elsewhere or Escape ---
  const openMenus = () => document.querySelectorAll("details.menu[open]");
  document.addEventListener("click", (ev) => openMenus().forEach((menu) => {
    if (!menu.contains(ev.target) || ev.target.closest(".menu-item")) menu.open = false;
  }));
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape") openMenus().forEach((menu) => { menu.open = false; menu.querySelector("summary").focus(); });
  });

  // Engagements list: keep the jobs, the findings and the browser tab's title current.
  function initIndex() {
    const title = () => showTitle([...document.querySelectorAll(".running-pill")].map((p) => p.textContent.trim()).join(", "));
    title();
    setInterval(async () => {
      if (!document.querySelector("[data-live]")) return;
      try {
        const res = await fetch("/");
        const doc = new DOMParser().parseFromString(await res.text(), "text/html");
        document.querySelectorAll("[data-live]").forEach((el) => {
          const fresh = doc.querySelector('[data-live="' + el.dataset.live + '"]');
          if (fresh && fresh.innerHTML !== el.innerHTML) el.innerHTML = fresh.innerHTML;
        });
        document.querySelectorAll("button.delete-engagement").forEach((btn) => {
          const fresh = doc.querySelector('button.delete-engagement[data-id="' + btn.dataset.id + '"]');
          if (fresh) { btn.dataset.active = fresh.dataset.active; btn.dataset.jobs = fresh.dataset.jobs; }
        });
        title();
      } catch (e) { /* RunBook may be restarting */ }
    }, 4000);
  }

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
      try { const r = await post("/stop-all"); stopAll.textContent = "Stopped (" + r.stopped + ")"; setTimeout(() => { stopAll.textContent = "Stop everything"; }, 2500); clearError(stopAll); }
      catch (e) { showError(stopAll, e.message); }
    });
  }

  // --- module panels ------------------------------------------------------------
  // Resolves to the targets if you press Queue, or null for Cancel or Esc. With sites ([{ value, text, done }],
  // with All sites chosen), you tick the ones to run on; those already done start unticked.
  function confirmRunAll(panel, btn, targets, authSel, sites, left) {
    const dialog = document.getElementById("run-all-dialog");
    const field = (name) => dialog.querySelector('[data-field="' + name + '"]');
    const queue = dialog.querySelector('[data-action="queue"]');
    const text = (o) => o.textContent.trim();
    const done = targets.filter((o) => text(o).startsWith("✓")).length;
    const boxes = () => [...field("targets").querySelectorAll("input:checked")].map((b) => b.value);
    field("title").textContent = sites ? "Run " + panel.dataset.name + " on which sites?" : btn.title.replace(/^Run/, "Run " + panel.dataset.name) + "?";
    field("targets-label").textContent = sites ? "Sites" : "Targets";
    field("targets").classList.toggle("choose", !!sites);
    if (sites) field("summary").textContent = "One job per site, run one at a time." + (left ? " Left out: " + left + "." : "");
    else field("summary").textContent = targets.length + " jobs, run one at a time." +
      (done ? " " + (done === targets.length ? "It has already finished on all of them (✓)" : "It has already finished on " + done + " of them (✓)") + " and will run there again." : "");
    field("targets").replaceChildren(...(sites || targets).map((o) => {
      const li = document.createElement("li");
      if (!sites) { li.textContent = text(o); return li; }
      const label = document.createElement("label"), box = document.createElement("input");
      box.type = "checkbox";
      box.value = o.value;
      box.checked = !o.done;
      label.append(box, " " + o.value + (o.done ? " · ✓ already done" : ""));
      li.append(label);
      return li;
    }));
    field("options").replaceChildren(...[...panel.querySelectorAll("select.opt")].map((s) => {
      const row = document.createElement("div"), value = document.createElement("strong");
      value.textContent = s.selectedOptions[0] ? s.selectedOptions[0].textContent.trim() : "";
      row.append(s.closest("label").firstChild.textContent.trim() + ": ", value);
      return row;
    }));
    field("login").textContent = (authSel && authSel.value ? "None. The profile you chose isn't used: j" : "None. J") +
      "obs started this way never use an authentication profile.";
    const count = () => {
      const n = sites ? boxes().length : targets.length;
      queue.textContent = n ? "Queue " + n + " job" + (n === 1 ? "" : "s") : "Choose a site";
      queue.disabled = !n;
    };
    field("targets").onchange = count;
    count();
    return new Promise((resolve) => {
      let ok = false;
      queue.onclick = () => { ok = true; dialog.close(); };
      dialog.querySelector('[data-action="cancel"]').onclick = () => dialog.close();
      dialog.onclose = () => resolve(!ok ? null : sites ? boxes() : targets.map((o) => o.value));
      dialog.showModal();
      field("targets").scrollTop = 0;
      dialog.querySelector('[data-action="cancel"]').focus();
    });
  }

  let siteChoices = () => ({ sites: [], left: "" });      // set by Sites

  function bindPanel(panel, onQueued) {
    const engagement = panel.dataset.engagement;
    const moduleId = panel.dataset.module;
    const target = panel.querySelector("select.target");
    if (!target) return;
    const preview = panel.querySelector(".preview");
    const warnings = panel.querySelector(".warnings");
    const blockedBox = panel.querySelector(".blocked");
    const notInstalled = panel.querySelector(".not-installed");
    const warnCount = panel.querySelector(".warn-count");
    // A closed tool still says that it has warnings to read before running it.
    function showWarnCount() {
      const n = warnings.children.length;
      warnCount.hidden = !n;
      warnCount.textContent = "⚠ " + n + " warning" + (n === 1 ? "" : "s");
    }
    // The exact command is one hover away while the tool is closed.
    function showRunTitle(reason) { runBtn.title = reason || "Runs: " + preview.textContent; }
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
      const title = panel.querySelector(".tool-state");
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
        showWarnCount();
        blockedBox.innerHTML = data.blocked.map((b) => '<div class="note note-danger">' + esc(b) + "</div>").join("");
        scopeState.textContent = data.allowed ? "" : data.reason;
        notInstalled.hidden = data.installed;
        runBtn.disabled = !canRun();
        showRunTitle(!data.installed ? "Not installed" : data.blocked[0]);
        panel.querySelectorAll(".run-all, .run-sites").forEach((all) => { all.disabled = !canRun(); });
      } catch (e) {
        if (mine === seq) scopeState.textContent = "Couldn't reach RunBook: " + e.message;
      }
    }

    // With All sites chosen: tick the sites, then one job for each.
    panel.addEventListener("click", async (ev) => {
      const btn = ev.target.closest(".run-sites");
      if (!btn || btn.disabled) return;
      const data = values();
      delete data.target;
      delete data.auth;          // always unauthenticated
      const choice = siteChoices(panel);
      const chosen = await confirmRunAll(panel, btn, [], authSel, choice.sites, choice.left);
      if (!chosen) return;
      data.targets = chosen.join("\n");
      runError.textContent = "";
      btn.disabled = true;
      const label = btn.textContent;
      try {
        const res = await post("/engagements/" + engagement + "/modules/" + moduleId + "/run-all", data);
        btn.textContent = "Queued " + res.count;
        setTimeout(() => { btn.textContent = label; btn.disabled = !canRun(); }, 3000);
        onQueued(res.job_ids[0]);
      } catch (e) {
        runError.textContent = e.message;
        btn.disabled = !canRun();
      }
    });

    // "Run on all": delegated, because the button is replaced when the number of services changes.
    // Shows every target and option first; what the dialog lists is what's sent and queued.
    panel.addEventListener("click", async (ev) => {
      const btn = ev.target.closest(".run-all");
      if (!btn || btn.disabled) return;
      const targets = [...target.options];
      const data = values();
      delete data.target;
      delete data.auth;          // Run on all is always unauthenticated
      data.expected_count = targets.length;
      data.expected_targets = targets.map((o) => o.value).join("\n");
      data.subset = panel.dataset.subset || "";
      if (!(await confirmRunAll(panel, btn, targets, authSel))) return;
      runError.textContent = "";
      btn.disabled = true;
      const label = btn.textContent;
      try {
        const res = await post("/engagements/" + engagement + "/modules/" + moduleId + "/run-all", data);
        btn.textContent = "Queued " + res.count;
        setTimeout(() => { btn.textContent = label; btn.disabled = !canRun(); }, 3000);
        onQueued(res.job_ids[0]);
      } catch (e) {
        runError.textContent = e.message;
        btn.disabled = !canRun();
      }
    });

    target.addEventListener("change", () => refresh(true));
    // Another site was chosen (Sites): keep the options, but never carry a login over to another site.
    target.addEventListener("site", () => { if (authSel) authSel.value = ""; refresh(false); });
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
      panel.querySelector(".run-note").hidden = true;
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
        setTimeout(() => { runBtn.textContent = panel.dataset.runLabel || "Run"; }, 2000);
        onQueued(res.job_id);
      } catch (e) {
        runError.textContent = e.message;
      } finally {
        runBtn.disabled = !canRun();
      }
    });

    showWarnCount();
    refresh(false);
  }

  // --- the running job: status, output and Stop, in the dock or on the Jobs tab ------------
  const store = {
    get(key) { try { return localStorage.getItem(key); } catch (e) { return null; } },
    set(key, value) { try { localStorage.setItem(key, value); } catch (e) { /* storage unavailable */ } },
  };

  function duration(secs) {
    const h = Math.floor(secs / 3600), m = Math.floor((secs % 3600) / 60), s = secs % 60;
    return (h ? h + "h " : "") + (h || m ? m + "m " : "") + s + "s";
  }

  function LiveJob() {
    const $ = (id) => document.getElementById(id);
    const out = $("live-output");
    if (!out || !$("live-title")) return null;     // a job's own page shows that job, not the running one
    const dock = $("dock");           // null on the Jobs tab, whose terminal is always open
    const title = $("live-title"), status = $("live-status"), note = $("live-queue");
    const stopBtn = $("live-stop"), pauseBtn = $("live-pause");
    const consoleView = Console(out, pauseBtn);
    let job = null;          // the job shown
    let attached = null;     // the job whose output is in the terminal
    let ended = false;       // whether that output is complete
    let open = !dock;

    function attach() {
      // Browsers allow only a few open connections to one site, so output is streamed only while
      // it can be seen. RunBook keeps it, so nothing is missed.
      if (!open || !job || document.hidden || job.status === "queued" || attached === job.id) return;
      const id = attached = job.id;
      ended = false;
      consoleView.attach(id, (end) => {
        ended = true;
        if (end.summary) {
          const div = document.createElement("div");
          div.className = end.parse_status === "failed" || end.parse_status === "empty" ? "a-33" : "a-92";
          div.textContent = "── " + end.status + ": " + end.summary;
          out.appendChild(div);
          if (!consoleView.isPaused()) out.scrollTop = out.scrollHeight;
        }
      });
    }
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden) attach();
      else if (attached !== null && !ended && !consoleView.isPaused()) { consoleView.close(); attached = null; }
    });
    stopBtn.addEventListener("click", async () => {
      if (!job) return;
      try { await post("/jobs/" + job.id + "/stop"); clearError(stopBtn); } catch (e) { showError(stopBtn, e.message); }
    });

    // The dock: one line when closed. Closing it is remembered, so it then stays closed for later jobs.
    let height = parseInt(store.get("runbook-dock-height") || "210", 10) || 210;
    const grip = $("dock-grip"), toggle = $("dock-toggle"), dismiss = $("dock-dismiss");
    // Finished jobs you've dismissed, by number: the dock stays away until there's another job.
    const DISMISSED = "runbook-dock-dismissed";
    const dismissed = () => { try { return JSON.parse(store.get(DISMISSED)) || []; } catch (e) { return []; } };
    function resize(to) {
      height = Math.round(Math.min(Math.max(to, 80), window.innerHeight * 0.7));
      // Set through the DOM: the page's content policy doesn't allow style attributes.
      out.style.height = height + "px";
      grip.setAttribute("aria-valuemin", "80");
      grip.setAttribute("aria-valuemax", String(Math.round(window.innerHeight * 0.7)));
      grip.setAttribute("aria-valuenow", String(height));
    }
    function setOpen(on) {
      open = on;
      out.hidden = grip.hidden = pauseBtn.hidden = !on;
      toggle.textContent = on ? "Minimise" : "Show output";
      toggle.setAttribute("aria-expanded", on ? "true" : "false");
      if (on) { resize(height); attach(); out.scrollTop = out.scrollHeight; }
      else if (attached !== null && !ended) { consoleView.close(); attached = null; }
    }
    const wanted = () => store.get("runbook-dock") !== "closed";
    if (dock) {
      dismiss.addEventListener("click", () => {
        store.set(DISMISSED, JSON.stringify([...dismissed(), job.id].slice(-50)));
        dock.hidden = true;
        if (open) setOpen(false);
      });
      toggle.addEventListener("click", () => { store.set("runbook-dock", open ? "closed" : "open"); setOpen(!open); });
      grip.addEventListener("pointerdown", (ev) => {
        ev.preventDefault();
        const from = ev.clientY, start = height;
        const move = (e) => resize(start + from - e.clientY);
        const done = () => {
          grip.removeEventListener("pointermove", move);
          store.set("runbook-dock-height", height);
        };
        grip.setPointerCapture(ev.pointerId);
        grip.addEventListener("pointermove", move);
        grip.addEventListener("lostpointercapture", done, { once: true });
      });
      grip.addEventListener("keydown", (ev) => {
        const step = { ArrowUp: 24, ArrowDown: -24 }[ev.key];
        if (!step) return;
        ev.preventDefault();
        resize(height + step);
        store.set("runbook-dock-height", height);
      });
      // Keep the end of the page clear of the dock.
      new ResizeObserver(() => {
        document.documentElement.style.setProperty("--dock", dock.offsetHeight + "px");
      }).observe(dock);
    }

    let first = true;
    return {
      openForRun() { if (dock && !open && wanted()) setOpen(true); },
      update(data) {
        const latest = data.running || (data.latest && data.latest.status !== "queued" ? data.latest : null) || (job ? null : data.latest);
        if (latest) job = latest;
        if (!job) return;
        const running = job.status === "running";
        if (dock) {
          const over = !["running", "queued"].includes(job.status) && !data.queued.length;
          dismiss.hidden = !over;
          dock.hidden = over && dismissed().includes(job.id);
        }
        title.textContent = "Job #" + job.id + " · " + job.module + " · " + job.target;
        status.hidden = false;
        status.textContent = job.status;
        status.className = "pill status-" + job.status;
        stopBtn.hidden = !(running || job.status === "queued");
        const parts = [];
        if (running && job.elapsed !== null) parts.push(duration(Math.max(0, job.elapsed)));
        if (!running && job.summary && dock) parts.push(job.summary);
        if (data.queued.length) parts.push(data.queued.length + " queued");
        note.textContent = parts.join(" · ");
        note.title = note.textContent;
        const command = $("live-command"), details = $("live-details");
        if (command) command.textContent = job.command;
        if (details) { details.hidden = false; details.href = "/jobs/" + job.id; }
        // A page opened while a job runs shows its output, unless the dock was closed by hand.
        if (first && dock && running && wanted()) setOpen(true);
        first = false;
        attach();
      },
    };
  }

  // --- the browser tab's title: what's running, and what ended while you were elsewhere --------
  const baseTitle = document.title;
  let endedWhileAway = "";
  document.addEventListener("visibilitychange", () => {
    if (document.hidden || !endedWhileAway) return;
    endedWhileAway = "";
    document.title = baseTitle;
  });
  function showTitle(running) {
    const title = (running ? "● " + running + " · " : endedWhileAway ? endedWhileAway + " · " : "") + baseTitle;
    if (document.title !== title) document.title = title;
  }

  // --- tab bar: counts, "new" dots and the running job (every engagement tab) ------
  // onEnded() runs when a job ends, onStatus(data) on every update, onQueue() when any job changes state.
  function initTab(engagementId, { onEnded, onStatus, onQueue } = {}) {
    const bar = document.getElementById("tabbar");
    if (!bar) return null;
    const tab = bar.dataset.tab;
    const seenKey = (what) => "runbook-seen-" + what + "-" + engagementId;
    const live = LiveJob();
    let lastEnded, lastQueue;

    // Sticky parts of the page sit below the top bar and tabs, which can wrap onto more lines.
    const pageTop = document.getElementById("page-top");
    new ResizeObserver(() => {
      document.documentElement.style.setProperty("--top", pageTop.offsetHeight + "px");
    }).observe(pageTop);

    function showCounts(counts) {
      bar.querySelector('[data-count="jobs"]').textContent = counts.jobs;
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

    async function poll() {
      try {
        const res = await fetch("/engagements/" + engagementId + "/status");
        if (!res.ok) return;
        const data = await res.json();
        showCounts(data.counts);
        document.getElementById("tab-live").hidden = !data.running;
        if (lastEnded !== undefined && data.ended !== lastEnded && document.hidden && data.last_ended) {
          const job = data.last_ended;
          endedWhileAway = (job.status === "finished" ? "✓ " : "✗ ") + job.module + " " + job.status;
        }
        showTitle(data.running ? data.running.module + " running" : "");
        if (live) live.update(data);
        if (onStatus) onStatus(data);
        const queue = [data.ended, data.running ? data.running.id : "", ...data.queued.map((j) => j.id)].join(",");
        if (lastQueue !== undefined && queue !== lastQueue && onQueue) onQueue();
        if (lastEnded !== undefined && data.ended !== lastEnded && onEnded) onEnded();
        lastQueue = queue;
        lastEnded = data.ended;
      } catch (e) { /* RunBook may be restarting */ }
    }
    poll();
    setInterval(poll, 2000);
    return { poll, openForRun: () => { if (live) live.openForRun(); } };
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

  // --- Findings tab: rating and triage of several findings at once --------------------
  let bulkEngagement = null;
  function bindBulk(root) {
    const bar = root.querySelector("#bulk-bar");
    if (!bar) return;
    const picks = () => [...root.querySelectorAll("input.pick")];
    const chosen = () => picks().filter((c) => c.checked);
    const groups = [...root.querySelectorAll(".finding-group")];
    const update = () => {
      const n = chosen().length;
      bar.hidden = n === 0;
      root.querySelector("#bulk-count").textContent = n;
      picks().forEach((c) => c.closest("tr").classList.toggle("picked", c.checked));
      groups.forEach((g) => {
        const all = [...g.querySelectorAll("input.pick")], on = all.filter((c) => c.checked).length;
        const box = g.querySelector(".select-group");
        box.checked = on > 0 && on === all.length;
        box.indeterminate = on > 0 && on < all.length;
      });
    };
    picks().forEach((c) => c.addEventListener("change", update));
    groups.forEach((g) => g.querySelector(".select-group").addEventListener("change", (ev) => {
      g.querySelectorAll("input.pick").forEach((c) => { c.checked = ev.target.checked; });
      update();
    }));
    root.querySelector("#bulk-clear").addEventListener("click", () => { picks().forEach((c) => { c.checked = false; }); update(); });
    const apply = (id, field, show) => {
      const sel = root.querySelector(id);
      sel.addEventListener("change", async () => {
        const boxes = chosen(), value = sel.value, label = sel.options[sel.selectedIndex].text;
        sel.value = "";
        if (!value || !boxes.length) return;
        try {
          await post("/engagements/" + bulkEngagement + "/findings/bulk", { ids: boxes.map((c) => c.value).join(","), [field]: value });
          boxes.forEach((c) => show(c.closest("tr").querySelector("select." + field), value));
          clearError(sel);
          saved("✓ " + boxes.length + " set to " + label);
        } catch (e) { showError(sel, "Not saved. " + e.message); }
      });
    };
    apply("#bulk-severity", "severity", showSeverity);
    apply("#bulk-triage", "triage", showTriage);
    update();
  }

  function initFindings(engagementId) {
    bulkEngagement = engagementId;
    bindTriage(document);
    bindBulk(document);
    autoSubmit(document.getElementById("finding-filters"));
    let touched = false;          // once you've changed something, a job ending doesn't reorder the rows
    const tab = initTab(engagementId, { onEnded: () => {
      const busy = touched || document.querySelector("input.pick:checked, .findings details[open]");
      if (busy) document.getElementById("findings-changed").hidden = false;
      else refreshContent();
    } });
    let seq = 0;
    afterSave = async () => {
      touched = true;
      const mine = ++seq;
      tab.poll();
      try {
        const res = await fetch(location.pathname + location.search);
        const doc = new DOMParser().parseFromString(await res.text(), "text/html");
        if (mine !== seq) return;
        document.querySelectorAll("#refreshable [data-live]").forEach((el) => {
          const fresh = doc.querySelector('[data-live="' + CSS.escape(el.dataset.live) + '"]');
          if (fresh) el.innerHTML = fresh.innerHTML;
        });
      } catch (e) { /* the counts catch up on the next change */ }
    };
    document.addEventListener("click", (ev) => { if (ev.target.id === "findings-reload") location.reload(); });
  }

  // --- Run tab: sections, tools, the sidebar and its filter ---------------------------------
  function setTool(panel, open) {
    panel.classList.toggle("tool-open", open);
    panel.querySelector(".tool-toggle").setAttribute("aria-expanded", open ? "true" : "false");
    panel.querySelector(".tool-toggle-text").textContent = open ? "Hide options" : "Show options";
  }

  // The Sites list: one site is chosen for every web tool. The server lists the sites and what each tool has done
  // on them (#web-data); this marks the choice and shows each tool and stage for it.
  // The whole Web group is replaced when its tools change (a CMS is detected, or Nmap finds the first web service),
  // so nothing in it is kept between calls, and its events are handled on the layout around it.
  function Sites(engagementId, onPick) {
    const layout = document.getElementById("run-layout");
    const key = "runbook-site-" + engagementId;
    const byId = (id) => document.getElementById(id);
    const here = () => !!byId("sites");
    let site = store.get(key) || "", data = { sites: [], others: [], left: "", tools: {} }, search = "";

    const h = (tag, cls, text) => { const el = document.createElement(tag); if (cls) el.className = cls; if (text) el.textContent = text; return el; };
    const all = () => site === "all";
    const isDone = (info) => info.done.length === info.targets.length;
    const infoFor = (panel, url) => (data.tools[panel.dataset.panel] || {})[url];

    function read() {
      data = JSON.parse(byId("web-data").textContent);
      const known = [...data.sites, ...data.others];
      if (all() ? data.sites.length < 2 : !known.includes(site)) site = data.sites[0] || data.others[0] || "";
    }
    // The site a target is on: itself, or for a CMS found beneath a site, that site.
    function siteOf(target) {
      for (const sites of Object.values(data.tools)) {
        for (const [url, info] of Object.entries(sites)) if (info.targets.includes(target)) return url;
      }
      return "";
    }
    function pill(cls, text, href, title) {
      const el = h(href ? "a" : "span", "pill " + cls, text);
      if (href) { el.href = href; el.title = title; }
      return el;
    }

    function showPanel(panel) {
      const cms = panel.closest('[data-section="web-cms"]');
      const select = panel.querySelector("select.target"), state = panel.querySelector(".site-state");
      const run = panel.querySelector(".run"), runSites = panel.querySelector(".run-sites");
      const label = panel.querySelector(".command-label");
      if (!select || !state) return null;
      const on = all() ? data.sites.map((u) => infoFor(panel, u)).filter(Boolean) : [infoFor(panel, site)].filter(Boolean);
      panel.classList.toggle("site-na", !on.length);
      panel.hidden = !!cms && !on.length;
      state.replaceChildren();
      run.hidden = all() || !on.length;
      runSites.hidden = !all() || !on.length;
      if (!on.length) {
        state.append(h("span", "muted small", panel.dataset.module === "testssl" ? "Needs an https:// site" : "Not offered on this site"));
        return { offered: 0, done: 0 };
      }
      const targets = on.flatMap((i) => i.targets), done = on.filter(isDone).length;
      // The menu is only needed when there's more than one place to test here: a CMS found on several paths.
      [...select.options].forEach((o) => { o.hidden = o.disabled = !targets.includes(o.value); });
      select.classList.toggle("needed", !all() && (targets.length > 1 || targets[0] !== site));
      if (!targets.includes(select.value)) { select.value = targets[0]; select.dispatchEvent(new Event("site")); }
      label.textContent = all() ? "Command, for " + select.value + " as an example" : "Command";
      if (all()) {
        state.append(pill(done === on.length ? "pill-ok" : done ? "pill-pending" : "pill-neutral", (done === on.length ? "✓ " : "") + done + " of " + on.length + " site" + (on.length === 1 ? "" : "s")));
        runSites.textContent = "Run on " + targets.length;
      } else {
        const info = on[0], job = info.job ? "/jobs/" + info.job : "";
        state.append(isDone(info) ? pill("pill-ok", "✓ done", job, "Open the last job: #" + info.job)
          : info.done.length ? pill("pill-pending", "done on " + info.done.length + " of " + info.targets.length, job, "Open the last job: #" + info.job) : pill("pill-neutral", "not run"));
        if (info.rate) state.append(pill("pill-pending", info.rate + " to rate", job, "Rate them on job #" + info.job + "'s page"));
        const text = isDone(info) ? "Run again" : "Run";
        if (!/^Queued/.test(run.textContent)) run.textContent = text;
        panel.dataset.runLabel = text;
        run.classList.toggle("again", isDone(info));
      }
      return { offered: on.length, done };
    }

    // Each stage and its shortcut: how many of its tools have run on the chosen site, or runs over all of them.
    function showStage(section) {
      const counts = [...section.querySelectorAll(".panel")].map(showPanel).filter(Boolean);
      const total = all() ? counts.reduce((n, c) => n + c.offered, 0) : counts.filter((c) => c.offered).length;
      const done = all() ? counts.reduce((n, c) => n + c.done, 0) : counts.filter((c) => c.offered && c.done).length;
      const id = section.dataset.section, complete = total > 0 && done === total;
      const badge = document.querySelector('[data-live="badge-' + id + '"]');
      const text = !total ? (id === "web-cms" ? "No CMS detected" : "Nothing to run") : done + " of " + total + (all() ? " runs done" : " done");
      badge.replaceChildren(pill(complete ? "pill-ok" : total && done ? "pill-pending" : "pill-neutral", (complete ? "✓ " : "") + text));
      const step = section.querySelector(".step");
      if (!step.dataset.n) step.dataset.n = step.textContent;
      step.textContent = complete ? "✓" : step.dataset.n;
      step.classList.toggle("done", complete);
      const none = section.querySelector(".site-no-cms");
      if (none) none.hidden = total > 0;
      const count = document.querySelector('#run-nav-list [data-nav="' + id + '"] .count');
      if (count) { count.textContent = total ? done + "/" + total : "–"; count.className = "count nav-" + (!total ? "neutral" : complete ? "ok" : "pending"); }
      return total > 0 && !complete;
    }
    const stages = () => [...layout.querySelectorAll(".web-sections .svc-section")];

    function render() {
      if (!here()) return;
      read();
      byId("sites").querySelectorAll('input[name="site"]').forEach((r) => {
        r.checked = r.value === site;
        r.closest(".site-row").classList.toggle("on", r.checked);
        if (r.checked && r.closest("details")) r.closest("details").open = true;
      });
      byId("site-now").hidden = !site;
      byId("site-current").textContent = all() ? "all " + data.sites.length + " sites" : site;
      stages().forEach(showStage);
      layout.querySelectorAll(".step.now").forEach((s) => s.classList.remove("now"));
      const next = stages().find((s) => s.dataset.section === firstToDo());
      if (next) next.querySelector(".step").classList.add("now");
      findSites();
    }
    // The first stage with something left to run
    function firstToDo() {
      const found = stages().find((s) => { const c = s.querySelector('[data-live^="badge-"] .pill'); return c && !c.classList.contains("pill-ok") && / of /.test(c.textContent); });
      return found ? found.dataset.section : "";
    }
    function pick(url, byHand) {
      if (!url || url === site) return;
      site = url;
      store.set(key, site);
      render();
      onPick(byHand);
    }
    function findSites() {
      const card = byId("sites"), find = byId("site-filter");
      if (find.value !== search) find.value = search;
      const text = search.trim().toLowerCase();
      card.querySelectorAll(".site-row").forEach((row) => {
        row.classList.toggle("filter-hide", !!text && !row.classList.contains("site-all") && !row.textContent.toLowerCase().includes(text));
      });
      if (text) card.querySelectorAll("details.site-apart").forEach((d) => { d.open = [...d.querySelectorAll(".site-row")].some((r) => !r.classList.contains("filter-hide")); });
    }
    layout.addEventListener("change", (ev) => { if (ev.target.name === "site") pick(ev.target.value, true); });
    layout.addEventListener("input", (ev) => { if (ev.target.id === "site-filter") { search = ev.target.value; findSites(); } });
    layout.addEventListener("click", (ev) => {
      if (!ev.target.closest("#site-change")) return;
      byId("sites").scrollIntoView({ block: "start" });
      const on = byId("sites").querySelector('input[name="site"]:checked');
      if (on) on.focus({ preventScroll: true });
    });
    siteChoices = (panel) => ({ left: data.left, sites: data.sites.flatMap((u) => {
      const info = infoFor(panel, u);
      return info ? info.targets.map((t) => ({ value: t, done: info.done.includes(t) })) : [];
    }) });
    render();
    return { render, pick, siteOf, firstToDo, here, runsHere: (panel, target) => all() || panel.querySelector("select.target").value === target };
  }

  function RunTab(engagementId) {
    const layout = document.getElementById("run-layout");
    const nav = document.getElementById("run-nav-list");
    const filter = document.getElementById("tool-filter");
    const allBtn = document.getElementById("toggle-all");
    const key = "runbook-open-" + engagementId;
    const sections = () => [...layout.querySelectorAll(".svc-section")];
    const byId = (id) => document.getElementById("section-" + id);
    const panelsIn = (section) => [...section.querySelectorAll(".panel")];
    const read = (name) => { try { return JSON.parse(store.get(name)); } catch (e) { return null; } };
    // Which sections and tools are open, kept in the browser for each engagement. Until something is
    // opened or closed, everything is closed except Discovery, which stays open until Nmap has run.
    const saved = read(key);
    const savedTools = saved && Array.isArray(saved.tools) ? saved.tools : null;
    let opened = new Set(saved && Array.isArray(saved.sections) ? saved.sections
      : sections().filter((s) => s.dataset.defaultOpen).map((s) => s.dataset.section));
    const expanded = new Set(savedTools || []);
    // Tools whose options were hidden one by one. They stay hidden when their section is opened, in
    // every engagement, until they're shown again.
    const hiddenKey = "runbook-hidden-tools";
    const hiddenTools = read(hiddenKey);
    const hidden = new Set(Array.isArray(hiddenTools) ? hiddenTools : []);
    // The tools on the page at the last render. With a saved state, those already here keep it.
    let known = new Set(savedTools ? [...layout.querySelectorAll(".panel")].map((p) => p.dataset.panel) : []);

    let lastJobs = null;
    const sites = Sites(engagementId, (byHand) => {
      const card = document.getElementById("sites"), before = card.getBoundingClientRect().top;
      if (byHand) { const next = sites.firstToDo(); opened = new Set(next ? [next] : []); markCurrent(next); }
      save();
      // Closing a section above the list would move it, so keep it where it was clicked.
      if (byHand) window.scrollBy(0, card.getBoundingClientRect().top - before);
      if (lastJobs) showJobs(lastJobs);
    });
    // Web engagements only: until something is opened or closed, the first stage with something left to run is open.
    if (!saved && !opened.size && !layout.querySelector('[data-group="infra"]') && sites.firstToDo()) opened.add(sites.firstToDo());
    // A stage opens to one line per tool, so what's done and what isn't fits on the screen.
    const compact = (panel) => !!panel.closest(".web-sections");

    const allOpen = () => sections().every((s) => opened.has(s.dataset.section));

    function expandTools(section) {
      panelsIn(section).forEach((p) => {
        if (compact(p)) return;
        if (hidden.has(p.dataset.panel)) expanded.delete(p.dataset.panel); else expanded.add(p.dataset.panel);
      });
    }
    // A choice about one tool, which is remembered.
    function toggleTool(panel) {
      const id = panel.dataset.panel;
      if (expanded.has(id)) { expanded.delete(id); hidden.add(id); } else { expanded.add(id); hidden.delete(id); }
      store.set(hiddenKey, JSON.stringify([...hidden]));
      save();
    }
    // Collapse tools lasts until the section is next opened. Expand tools shows hidden ones too.
    function toggleTools(section) {
      const ids = panelsIn(section).map((p) => p.dataset.panel);
      const collapse = ids.some((id) => expanded.has(id));
      ids.forEach((id) => { if (collapse) expanded.delete(id); else { expanded.add(id); hidden.delete(id); } });
      store.set(hiddenKey, JSON.stringify([...hidden]));
      save();
    }

    function show() {
      const text = filter.value.trim().toLowerCase();
      let any = false;
      sections().forEach((section) => {
        const own = section.querySelector(".svc-title").textContent.toLowerCase().includes(text);
        let hits = 0;
        section.querySelectorAll(".panel").forEach((p) => {
          const hit = !text || own || p.dataset.name.toLowerCase().includes(text);
          p.classList.toggle("filter-hide", !hit);
          if (hit) hits++;
        });
        const idle = [...section.querySelectorAll(".na-tool")].some((n) => n.dataset.name.toLowerCase().includes(text));
        const match = !text || own || hits > 0 || idle;
        section.classList.toggle("filter-hide", !match);
        section.classList.toggle("filter-show", !!text && match);
        const open = text ? match : opened.has(section.dataset.section);
        section.classList.toggle("svc-closed", !open);
        const toggle = section.querySelector(".svc-toggle");
        toggle.setAttribute("aria-expanded", open ? "true" : "false");
        toggle.querySelector(".chev").textContent = open ? "▾" : "▸";
        const panels = panelsIn(section);
        panels.forEach((p) => setTool(p, expanded.has(p.dataset.panel)));
        const bulk = section.querySelector(".tools-toggle");
        bulk.hidden = !open || panels.length < 2;
        bulk.textContent = panels.some((p) => expanded.has(p.dataset.panel)) ? "Collapse tools" : "Expand tools";
        any = any || match;
      });
      // Tools waiting outside a section (such as Mail DNS records before Nmap has run).
      layout.querySelectorAll(".svc-waiting .panel").forEach((p) => setTool(p, expanded.has(p.dataset.panel)));
      layout.classList.toggle("filtering", !!text);
      document.getElementById("no-match").hidden = any || !text;
      allBtn.textContent = allOpen() ? "Close all" : "Open all";
      allBtn.disabled = !!text;
    }
    function save() {
      store.set(key, JSON.stringify({ sections: [...opened], tools: [...expanded] }));
      show();
    }

    function applyMissing() {
      const hide = store.get("runbook-hide-missing") !== "0";
      layout.querySelectorAll(".svc-sections").forEach((box) => {
        const on = hide && box.dataset.anythingFound === "1";
        box.classList.toggle("hide-missing", on);
        const check = box.querySelector(".svc-hide-missing");
        if (check) { check.checked = hide; nav.classList.toggle("hide-missing", on); }
      });
    }
    function showMissing() { store.set("runbook-hide-missing", "0"); applyMissing(); }

    // Opens one section, with its tools, and closes the others, so the page stays short.
    function openOnly(section) {
      opened = new Set([section.dataset.section]);
      expandTools(section);
    }
    function markCurrent(id) {
      nav.querySelectorAll("[data-nav]").forEach((a) => {
        if (a.dataset.nav === id) a.setAttribute("aria-current", "true"); else a.removeAttribute("aria-current");
      });
    }
    // From the sidebar.
    function goTo(id) {
      filter.value = "";
      const section = byId(id);
      if (section && section.classList.contains("svc-section")) {
        openOnly(section);
      }
      save();
      markCurrent(id);
      if (section) section.scrollIntoView({ block: "start" });
    }

    // Delegated, because sections and the sidebar are replaced when Nmap finds something new.
    nav.addEventListener("click", (ev) => {
      const link = ev.target.closest("[data-nav]");
      if (!link) return;
      ev.preventDefault();
      goTo(link.dataset.nav);
    });
    layout.addEventListener("click", (ev) => {
      const tool = ev.target.closest(".tool-toggle, .tool-name, .warn-count");
      if (tool) { toggleTool(tool.closest(".panel")); return; }
      const bulk = ev.target.closest(".tools-toggle");
      if (bulk) { toggleTools(bulk.closest(".svc-section")); return; }
      if (ev.target.closest(".svc-show-missing")) { showMissing(); return; }
      const toggle = ev.target.closest(".svc-toggle");
      if (!toggle || filter.value.trim()) return;
      const section = toggle.closest(".svc-section"), id = section.dataset.section;
      if (opened.has(id)) { opened.delete(id); save(); return; }
      // Closing a long section above this one would move the page, so keep this heading where it was clicked.
      const before = section.getBoundingClientRect().top;
      openOnly(section);
      save();
      markCurrent(id);
      window.scrollBy(0, section.getBoundingClientRect().top - before);
    });
    layout.addEventListener("change", (ev) => {
      if (!ev.target.classList.contains("svc-hide-missing")) return;
      store.set("runbook-hide-missing", ev.target.checked ? "1" : "0");
      applyMissing();
    });
    allBtn.addEventListener("click", () => {
      const open = !allOpen();
      opened = new Set(open ? sections().map((s) => s.dataset.section) : []);
      // Every tool too, even hidden ones. Those are hidden again when their section is next opened by itself.
      if (open) sections().forEach((s) => panelsIn(s).forEach((p) => expanded.add(p.dataset.panel)));
      markCurrent("");
      save();
    });
    filter.addEventListener("input", show);
    filter.addEventListener("keydown", (ev) => {
      if (ev.key === "Escape") { filter.value = ""; show(); }
      if (ev.key !== "Enter") return;
      ev.preventDefault();
      const first = filter.value.trim() && layout.querySelector(".svc-section:not(.filter-hide) .panel:not(.filter-hide)");
      if (first) { expanded.add(first.dataset.panel); save(); first.querySelector(".tool-toggle").focus(); }
    });

    // Marks the tools, sections and shortcuts with a job running or waiting.
    function showJobs(data) {
      lastJobs = data;
      const jobs = [...data.queued, ...(data.running ? [data.running] : [])];
      const mark = (pill, state) => {
        if (!pill) return;
        pill.hidden = !state;
        pill.textContent = state || "";
        pill.className = "pill job-live" + (state ? " status-" + state : "");
      };
      const forSection = {};
      layout.querySelectorAll(".panel").forEach((panel) => {
        let state = "";
        const same = layout.querySelectorAll('.panel[data-module="' + panel.dataset.module + '"]').length > 1;
        const targets = [...panel.querySelectorAll("select.target option")].map((o) => o.value);
        // testssl.sh can have two panels: the job belongs to the one offering its target.
        jobs.forEach((j) => { if (j.module_id === panel.dataset.module && (!same || targets.includes(j.target)) &&
          (!compact(panel) || sites.runsHere(panel, j.target))) state = j.status; });
        mark(panel.querySelector(".job-live"), state);
        const section = panel.closest(".svc-section");
        if (section && state && forSection[section.dataset.section] !== "running") forSection[section.dataset.section] = state;
      });
      sections().forEach((s) => mark(s.querySelector(".svc-head .job-live"), forSection[s.dataset.section]));
      nav.querySelectorAll("[data-nav]").forEach((a) => { a.querySelector(".live").hidden = forSection[a.dataset.nav] !== "running"; });
    }

    // "Run again" on a job: the same target and options, and what couldn't be carried over.
    function setUpAgain(panel, select, target, offered, params) {
      const job = "job #" + params.get("again");
      const note = panel.querySelector(".run-note");
      if (!note) return;
      const missing = [];
      if (offered) {
        select.value = target;
        panel.querySelectorAll("select.opt").forEach((sel) => {
          const value = params.get(sel.name);
          if (value === null) return;
          if ([...sel.options].some((o) => o.value === value)) sel.value = value;
          else missing.push(sel.closest(".field").firstChild.textContent.trim());
        });
        // Updates the command for these options. Changing the target instead would reset them.
        (panel.querySelector("select.opt:not(:disabled)") || select).dispatchEvent(new Event("change"));
      }
      const parts = [offered ? "Set up as in " + job + ". Check the command, then press Run."
        : "This tool isn't offered " + target + " any more, so " + job + " can't be repeated."];
      if (missing.length) parts.push("No longer available, so left at the default: " + missing.join(", ") + ".");
      if (offered && params.get("auth")) parts.push("It ran with the profile " + params.get("auth") + ". Choose it under Authentication if you want it again.");
      note.textContent = parts.join(" ");
      note.hidden = false;
    }

    // Opens a tool from the Services tab or the map (?tool=...&target=...), or to run a job again.
    function openFromLink() {
      const params = new URLSearchParams(location.search);
      const panel = params.get("tool") && document.getElementById("panel-" + params.get("tool"));
      if (!panel) {
        if (params.get("again")) {
          const box = document.createElement("div");
          box.className = "note";
          box.setAttribute("role", "status");
          box.textContent = "Job #" + params.get("again") + " can't be set up again: its tool has nothing to test in this engagement now.";
          layout.querySelector(".run-main").prepend(box);
        }
        return;
      }
      if (panel.closest(".hide-missing") && panel.closest(".svc-missing")) showMissing();
      const section = panel.closest(".svc-section");
      if (section) { openOnly(section); markCurrent(section.dataset.section); }
      expanded.add(panel.dataset.panel);
      save();
      const select = panel.querySelector("select.target"), target = params.get("target");
      const offered = select && target && [...select.options].some((o) => o.value === target);
      if (offered && compact(panel)) sites.pick(sites.siteOf(target));
      if (params.get("again")) setUpAgain(panel, select, target, offered, params);
      else if (offered) {
        select.value = target;
        select.dispatchEvent(new Event("change"));
      }
      panel.classList.add("highlight");
      panel.scrollIntoView({ block: "center" });
      setTimeout(() => panel.classList.remove("highlight"), 2500);
    }

    function render() {
      // A tool that wasn't there before, because Nmap has just found something for it, starts expanded.
      sites.render();
      const now = [...layout.querySelectorAll(".panel")].filter((p) => !compact(p)).map((p) => p.dataset.panel);
      now.forEach((id) => { if (!known.has(id) && !hidden.has(id)) expanded.add(id); });
      known = new Set(now);
      applyMissing();
      show();
    }
    render();
    return { render, showJobs, openFromLink };
  }

  // --- engagement page ----------------------------------------------------------

  // --- Authentication card: add, edit, update values, check and delete profiles ------------
  function bindAuth() {
    const card = document.getElementById("auth");
    if (!card) return;
    // Closed to one button until it's needed. Saving or checking a profile reloads the page at #auth.
    const toggle = document.getElementById("auth-toggle");
    const setCard = (open) => {
      card.hidden = !open;
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
      toggle.querySelector(".chev").textContent = open ? "▾" : "▸";
    };
    toggle.addEventListener("click", () => setCard(card.hidden));
    if (location.hash === "#auth") { setCard(true); card.scrollIntoView({ block: "nearest" }); }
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
    const runTab = RunTab(engagementId);

    // Panels that are replaced keep the target and options you'd chosen.
    function snapshot(root) {
      const kept = {};
      root.querySelectorAll(".panel").forEach((p) => {
        kept[p.dataset.panel] = [...p.querySelectorAll("select")].map((sel) => [sel.name, sel.value]);
      });
      return kept;
    }
    function restore(root, kept) {
      root.querySelectorAll(".panel").forEach((p) => {
        (kept[p.dataset.panel] || []).forEach(([name, value]) => {
          const sel = p.querySelector('select[name="' + name + '"]');
          if (sel && [...sel.options].some((o) => o.value === value)) sel.value = value;
        });
      });
    }

    async function refreshSections() {
      try {
        const res = await fetch(location.pathname + location.search);
        const doc = new DOMParser().parseFromString(await res.text(), "text/html");
        // A group whose panels changed (for example the Web group on an infrastructure engagement,
        // which appears once Nmap finds web services) is replaced and its panels bound again.
        // Sections count too: a section moves when Nmap first finds its kind of service.
        const signature = (group) => [...group.querySelectorAll(".panel")].map((p) => p.dataset.panel).join(",") +
          "|" + ((group.querySelector(".group-empty") || {}).textContent || "") + "|" +
          [...group.querySelectorAll(".svc-section")].map((x) => x.dataset.section + x.dataset.found).join(",") + "|" +
          [...group.querySelectorAll(".na-tool")].map((x) => x.dataset.name).join(",");
        doc.querySelectorAll(".panel-group").forEach((freshGroup) => {
          const group = document.querySelector('.panel-group[data-group="' + freshGroup.dataset.group + '"]');
          if (group && signature(group) !== signature(freshGroup)) {
            const kept = snapshot(group);
            group.innerHTML = freshGroup.innerHTML;
            restore(group, kept);
            group.querySelectorAll(".panel").forEach((p) => bindPanel(p, onQueued));
          }
        });
        // Progress badges and counts in the sections change as jobs finish: update them in place,
        // without touching the panels (so options you've chosen are kept).
        doc.querySelectorAll("[data-live]").forEach((fresh) => {
          const el = document.querySelector('[data-live="' + fresh.dataset.live + '"]');
          if (!el) return;
          if (el.innerHTML !== fresh.innerHTML) el.innerHTML = fresh.innerHTML;
          if (el.className !== fresh.className) el.className = fresh.className;   // a badge's colour
          ["href", "title"].forEach((name) => {                                   // and the job it opens
            if (fresh.hasAttribute(name)) el.setAttribute(name, fresh.getAttribute(name)); else el.removeAttribute(name);
          });
        });
        const nav = document.getElementById("run-nav-list");
        const current = nav.querySelector("[aria-current]");
        nav.innerHTML = doc.getElementById("run-nav-list").innerHTML;
        const again = current && nav.querySelector('[data-nav="' + current.dataset.nav + '"]');
        if (again) again.setAttribute("aria-current", "true");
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
          // New targets, or a ✓ on one that has just been done
          if (freshSel && sel && freshSel.innerHTML !== sel.innerHTML) {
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
        runTab.render();
        tab.poll();
      } catch (e) { /* try again on the next change */ }
    }

    function onQueued() { tab.openForRun(); setTimeout(tab.poll, 300); }
    const tab = initTab(engagementId, { onEnded: refreshSections, onStatus: runTab.showJobs });
    document.querySelectorAll(".panel").forEach((p) => bindPanel(p, onQueued));
    runTab.openFromLink();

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
  }

  // --- Jobs tab: the terminal, the queue and the history --------------------------
  function initJobs(engagementId) {
    initTab(engagementId, { onQueue: refreshContent });
    document.getElementById("refreshable").addEventListener("click", async (ev) => {
      const btn = ev.target.closest(".queue-remove");
      if (!btn) return;
      btn.disabled = true;
      try { await post("/jobs/" + btn.dataset.id + "/remove"); await refreshContent(); }
      catch (e) { btn.disabled = false; await refreshContent(); showError(document.getElementById("live-title"), e.message); }
    });
  }

  // --- job page -----------------------------------------------------------------
  function initJob(engagementId, jobId, active) {
    const consoleView = Console(document.getElementById("live-output"), document.getElementById("live-pause"));
    const stop = document.getElementById("job-stop");
    if (stop) stop.addEventListener("click", async () => { try { await post("/jobs/" + jobId + "/stop"); clearError(stop); } catch (e) { showError(stop, e.message); } });
    // A job that hasn't started yet: reload when it does, for its start time and output.
    const waiting = document.getElementById("job-status").textContent === "queued";
    const tab = initTab(engagementId, { onStatus: (data) => {
      if (!data.running || data.running.id !== jobId) return;
      if (waiting) { location.reload(); return; }
      const took = document.getElementById("job-took");
      if (took && data.running.elapsed !== null) took.textContent = duration(Math.max(0, data.running.elapsed));
    } });
    afterSave = tab.poll;
    consoleView.attach(jobId, () => { if (active) setTimeout(() => location.reload(), 600); });
    bindTriage(document);
    document.getElementById("copy-command").addEventListener("click", async (ev) => {
      const btn = ev.currentTarget;
      try { await navigator.clipboard.writeText(document.getElementById("job-command").textContent); btn.textContent = "Copied"; }
      catch (e) { btn.textContent = "Select and copy"; }
      setTimeout(() => { btn.textContent = "Copy"; }, 1500);
    });
  }

  // Services and Findings tabs: live counts, and fresh content when a job finishes.
  function initTabPage(engagementId, onFinished) {
    autoSubmit(document.querySelector("form.filters"));
    initTab(engagementId, { onEnded: onFinished || refreshContent });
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

  window.RunBook = { initIndex, initEngagement, initJobs, initJob, initTab: initTabPage, initFindings, autoSubmit, ansiToHtml, filterShots, resizeShots };
})();
