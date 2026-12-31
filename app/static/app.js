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
    // Retest states are for issues you've confirmed
    const retest = sel.parentElement.querySelector("select.retest");
    if (retest) retest.hidden = value !== "confirmed" && retest.value === "none";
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
    root.querySelectorAll("select.retest").forEach((sel) => {
      let before = sel.value;
      sel.addEventListener("change", () => save(sel, { retest: sel.value }).then(() => {
        before = sel.value;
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
  // The saved choice is applied in <head> before the page paints. The Settings page's
  // Display mode dropdown changes it; "System" follows the operating system's setting.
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
  const themeSelect = document.getElementById("theme-select");
  if (themeSelect) {
    themeSelect.value = savedTheme();
    themeSelect.addEventListener("change", () => { applyTheme(themeSelect.value); });
  }

  // --- concurrency (Jobs tab and Settings) -------------------------------------
  // The same control lives on both pages; whichever is present posts the new limit, which the
  // dispatcher picks up on its next scheduling pass.
  const concSelect = document.getElementById("concurrency");
  if (concSelect) concSelect.addEventListener("change", async () => {
    try {
      const r = await post("/settings/concurrency", { value: concSelect.value });
      if (r && r.value) concSelect.value = String(r.value);
      clearError(concSelect);
    } catch (e) { showError(concSelect, e.message); }
  });

  // --- job time limit (Settings) -------------------------------------------------
  const limitSelect = document.getElementById("time-limit");
  if (limitSelect) limitSelect.addEventListener("change", async () => {
    try {
      await post("/settings/time-limit", { value: limitSelect.value });
      clearError(limitSelect);
    } catch (e) { showError(limitSelect, e.message); }
  });

  // --- top-bar engagement switcher (bound here so the template carries no inline handler) ------
  const engSwitch = document.getElementById("engagement-switch");
  if (engSwitch) engSwitch.addEventListener("change", () => {
    location.href = (engSwitch.dataset.base || "/engagements/") + engSwitch.value;
  });

  // --- Screenshots page controls (bound here, not as inline oninput/onchange) ------------------
  const shotFilter = document.getElementById("shot-filter");
  if (shotFilter) {
    shotFilter.addEventListener("input", filterShots);
    const shotStatus = document.getElementById("shot-status");
    if (shotStatus) shotStatus.addEventListener("change", filterShots);
    const shotSize = document.getElementById("shot-size");
    if (shotSize) shotSize.addEventListener("change", resizeShots);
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
      if (!confirm("Stop every running job and clear the queue, in every engagement?")) return;
      try { const r = await post("/stop-all"); stopAll.textContent = "Stopped (" + r.stopped + ")"; setTimeout(() => { stopAll.textContent = "Stop everything"; }, 2500); clearError(stopAll); }
      catch (e) { showError(stopAll, e.message); }
    });
  }

  // --- module panels ------------------------------------------------------------
  // Resolves to the targets if you press Queue, or null for Cancel or Esc. On web tools you can untick some
  // (choose), and others says how many in the menu aren't listed.
  function confirmRunAll(panel, btn, targets, authSel, choose, others) {
    const dialog = document.getElementById("run-all-dialog");
    const field = (name) => dialog.querySelector('[data-field="' + name + '"]');
    const queue = dialog.querySelector('[data-action="queue"]');
    const text = (o) => o.textContent.trim();
    const done = targets.filter((o) => text(o).startsWith("✓")).length;
    field("title").textContent = btn.title.replace(/^Run/, "Run " + panel.dataset.name) + "?";
    const boxes = () => [...field("targets").querySelectorAll("input:checked")].map((b) => b.value);
    field("targets").classList.toggle("choose", choose);
    field("summary").textContent = (choose ? "One job per target, a few at a time. Untick any you don't want." : targets.length + " jobs, a few at a time.") +
      (done ? " " + (done === targets.length ? "It has already run on all of them (✓)" : "It has already run on " + done + " of them (✓)") + " and will run there again." : "") +
      (others ? " Not listed: " + others + " in the menu that " + (others === 1 ? "leads" : "lead") + " elsewhere, didn't respond or " + (others === 1 ? "wasn't" : "weren't") + " checked." : "");
    field("targets").replaceChildren(...targets.map((o) => {
      const li = document.createElement("li");
      if (!choose) { li.textContent = text(o); return li; }
      const label = document.createElement("label"), box = document.createElement("input");
      box.type = "checkbox";
      box.value = o.value;
      box.checked = true;
      label.append(box, " " + text(o));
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
      const n = choose ? boxes().length : targets.length;
      queue.textContent = n ? "Queue " + n + " job" + (n === 1 ? "" : "s") : "Choose a target";
      queue.disabled = !n;
    };
    field("targets").onchange = count;
    count();
    return new Promise((resolve) => {
      let ok = false;
      queue.onclick = () => { ok = true; dialog.close(); };
      dialog.querySelector('[data-action="cancel"]').onclick = () => dialog.close();
      dialog.onclose = () => resolve(!ok ? null : choose ? boxes() : targets.map((o) => o.value));
      dialog.showModal();
      field("targets").scrollTop = 0;
      dialog.querySelector('[data-action="cancel"]').focus();
    });
  }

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
    let question = "";     // what must be answered yes before these options run (see Module.confirmation)
    // Asks it, and adds the answer to what is sent. False means don't run.
    const confirmed = (data) => {
      if (!question) return true;
      if (!confirm(question)) return false;
      data.confirmed = "yes";
      return true;
    };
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
        question = data.confirm;
        showAuthChoices(data.auth_choices, data.auth);
        warnings.innerHTML = data.warnings.map((w) => '<div class="note">' + esc(w) + "</div>").join("");
        showWarnCount();
        blockedBox.innerHTML = data.blocked.map((b) => '<div class="note note-danger">' + esc(b) + "</div>").join("");
        scopeState.textContent = data.allowed ? "" : data.reason;
        notInstalled.hidden = data.installed;
        runBtn.disabled = !canRun();
        showRunTitle(!data.installed ? "Not installed" : data.blocked[0]);
        const all = panel.querySelector(".run-all");
        if (all) all.disabled = !canRun();
      } catch (e) {
        if (mine === seq) scopeState.textContent = "Couldn't reach RunBook: " + e.message;
      }
    }

    // "Run on all": delegated, because the button is replaced when the number of services changes.
    // Shows every target and option first; what the dialog lists is what's sent and queued.
    panel.addEventListener("click", async (ev) => {
      const btn = ev.target.closest(".run-all");
      if (!btn || btn.disabled) return;
      const choose = !!btn.dataset.choose;
      const targets = [...target.options].filter((o) => o.parentElement === target);   // not those "Not in Run on all"
      const data = values();
      delete data.target;
      delete data.auth;          // Run on all is always unauthenticated
      data.subset = panel.dataset.subset || "";
      const chosen = await confirmRunAll(panel, btn, targets, authSel, choose, target.options.length - targets.length);
      if (!chosen) return;
      if (choose) data.targets = chosen.join("\n");
      else { data.expected_count = chosen.length; data.expected_targets = chosen.join("\n"); }
      if (!confirmed(data)) return;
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
        if (!confirmed(optData)) return;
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
    const stopBtn = $("live-stop"), pauseBtn = $("live-pause"), switcher = $("live-switch");
    const consoleView = Console(out, pauseBtn);
    let job = null;          // the job shown
    let attached = null;     // the job whose output is in the terminal
    let ended = false;       // whether that output is complete
    let open = !dock;
    let pinned = null;       // a running job the user chose to watch; null follows the newest
    let lastData = null;     // the last status payload, so the switcher can re-render on change
    // Switch which running job the dock streams. attach() picks up the new job on the next tick.
    if (switcher) switcher.addEventListener("change", () => {
      pinned = parseInt(switcher.value, 10);
      if (lastData) update(lastData);
    });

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
          div.className = ["failed", "empty", "partial"].includes(end.parse_status) ? "a-33" : "a-92";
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
    function update(data) {
      lastData = data;
      const runningList = data.running || [];
      // A pinned job the user chose wins while it's still running; drop the pin once it ends. Otherwise
      // keep showing the job already in the dock while it runs, then follow the newest running job,
      // falling back to the latest ended one.
      if (pinned != null && !runningList.some((r) => r.id === pinned)) pinned = null;
      const pinnedJob = pinned != null ? runningList.find((r) => r.id === pinned) : null;
      const stillRunning = job && runningList.find((r) => r.id === job.id);
      const latest = pinnedJob || stillRunning || runningList[runningList.length - 1]
        || (data.latest && data.latest.status !== "queued" ? data.latest : null) || (job ? null : data.latest);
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
      status.textContent = job.result[0];
      status.className = "pill status-" + job.result[1];
      stopBtn.hidden = !(running || job.status === "queued");
      const parts = [];
      if (running && job.elapsed !== null) parts.push(duration(Math.max(0, job.elapsed)));
      if (runningList.length > 1) parts.push(runningList.length + " running");
      if (!running && job.summary && dock) parts.push(job.summary);
      if (data.queued.length) parts.push(data.queued.length + " queued");
      note.textContent = parts.join(" · ");
      note.title = note.textContent;
      const command = $("live-command"), details = $("live-details");
      if (command) command.textContent = job.command;
      if (details) { details.hidden = false; details.href = "/jobs/" + job.id; }
      // The switcher: pick which running job to watch, shown only when more than one is running. Rebuild
      // the options only when the set of running jobs changes, so it doesn't fight the open dropdown.
      if (switcher) {
        if (runningList.length > 1) {
          const ids = runningList.map((r) => r.id).join(",");
          if (switcher.dataset.ids !== ids) {
            switcher.textContent = "";
            for (const r of runningList) {
              const o = document.createElement("option");
              o.value = String(r.id);
              o.textContent = "#" + r.id + " · " + r.module + " · " + r.target;
              switcher.appendChild(o);
            }
            switcher.dataset.ids = ids;
          }
          if (running) switcher.value = String(job.id);
          switcher.hidden = false;
        } else {
          switcher.hidden = true;
          switcher.dataset.ids = "";
        }
      }
      // A page opened while a job runs shows its output, unless the dock was closed by hand.
      if (first && dock && running && wanted()) setOpen(true);
      first = false;
      attach();
    }
    return {
      openForRun() { if (dock && !open && wanted()) setOpen(true); },
      update,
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
        const runningList = data.running || [];
        document.getElementById("tab-live").hidden = !runningList.length;
        if (lastEnded !== undefined && data.ended !== lastEnded && document.hidden && data.last_ended) {
          const job = data.last_ended;
          endedWhileAway = ({ finished: "✓ ", check: "! " }[job.result[1]] || "✗ ") + job.module + " " + job.result[0];
        }
        showTitle(runningList.length === 1 ? runningList[0].module + " running"
          : runningList.length ? runningList.length + " jobs running" : "");
        if (live) live.update(data);
        if (onStatus) onStatus(data);
        const queue = [data.ended, ...runningList.map((j) => j.id), ...data.queued.map((j) => j.id)].join(",");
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
      stackTables(current);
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
    const all = root.querySelector("#bulk-all");     // only there when the matches run over more than one page
    let everywhere = null;      // { ids, issues } once every match, on every page, is selected
    const update = () => {
      const n = everywhere ? everywhere.issues : chosen().length;
      bar.hidden = n === 0;
      root.querySelector("#bulk-count").textContent = n;
      root.querySelector("#bulk-scope").textContent = everywhere ? ", across all pages" : "";
      if (all) all.hidden = !!everywhere;
      picks().forEach((c) => c.closest("tr").classList.toggle("picked", c.checked));
      groups.forEach((g) => {
        const all = [...g.querySelectorAll("input.pick")], on = all.filter((c) => c.checked).length;
        const box = g.querySelector(".select-group");
        box.checked = on > 0 && on === all.length;
        box.indeterminate = on > 0 && on < all.length;
      });
    };
    // Ticking or unticking anything goes back to what's ticked on this page
    const own = () => { everywhere = null; update(); };
    const clear = () => { picks().forEach((c) => { c.checked = false; }); own(); };
    picks().forEach((c) => c.addEventListener("change", own));
    groups.forEach((g) => g.querySelector(".select-group").addEventListener("change", (ev) => {
      g.querySelectorAll("input.pick").forEach((c) => { c.checked = ev.target.checked; });
      own();
    }));
    root.querySelector("#bulk-clear").addEventListener("click", clear);
    if (all) all.addEventListener("click", async () => {
      try {
        const res = await fetch(location.pathname + "/matching" + location.search);
        if (!res.ok) throw new Error("Request failed (" + res.status + ")");
        everywhere = await res.json();
        picks().forEach((c) => { c.checked = true; });
        clearError(all);
        update();
      } catch (e) { showError(all, "Couldn't select them. " + e.message); }
    });
    const apply = (id, field, show) => {
      const sel = root.querySelector(id);
      sel.addEventListener("change", async () => {
        const boxes = chosen(), value = sel.value, label = sel.options[sel.selectedIndex].text;
        const whole = everywhere;
        sel.value = "";
        if (!value || !boxes.length) return;
        if (whole && !confirm("Set " + field + " to “" + label + "” on all " + whole.issues +
                              " matching issues, on every page?")) return;
        const ids = whole ? whole.ids.join(",") : boxes.map((c) => c.value).join(",");
        try {
          await post("/engagements/" + bulkEngagement + "/findings/bulk", { ids, [field]: value });
          boxes.forEach((c) => show(c.closest("tr").querySelector("select." + field), value));
          clearError(sel);
          if (whole) { clear(); await refreshContent(); }     // pages other than this one changed too
          saved("✓ " + (whole ? whole.issues : boxes.length) + " set to " + label);     // last: a refresh wipes it
        } catch (e) { showError(sel, "Not saved. " + e.message); }
      });
    };
    apply("#bulk-severity", "severity", showSeverity);
    apply("#bulk-triage", "triage", showTriage);
    apply("#bulk-retest", "retest", (sel, value) => { sel.value = value; sel.hidden = false; });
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
        const res = await fetch(location.pathname + "/counts" + location.search);
        const counts = await res.json();
        if (mine !== seq) return;
        document.querySelectorAll("[data-chip]").forEach((el) => {
          const label = el.dataset.chip;
          el.textContent = label[0].toUpperCase() + label.slice(1) + " " + counts.chips[label];
        });
        document.querySelectorAll("#refreshable [data-group]").forEach((el) => {
          // Its row stays until you reload, even if nothing in it matches the filters any more
          el.replaceChildren(...(counts.groups[el.dataset.group] || []).flatMap(([severity, n]) => {
            const pill = document.createElement("span");
            pill.className = "pill sev-" + severity;
            pill.textContent = n + " " + severity;
            return [pill, " "];
          }));
        });
      } catch (e) { /* the counts catch up on the next change */ }
    };
    document.addEventListener("click", (ev) => { if (ev.target.id === "findings-reload") location.reload(); });
    bindShortcuts();
  }

  // Triage from the keyboard. Keys do nothing while you're typing, in a menu or with Ctrl, Alt or Cmd held.
  // Single letters and digits can be turned off, for anyone who'd set them off by accident (speech input does).
  function bindShortcuts() {
    const help = document.getElementById("shortcuts");
    const toggle = document.getElementById("single-keys");
    try { toggle.checked = localStorage.getItem("runbook-single-keys") !== "off"; } catch (e) { /* stays on */ }
    toggle.addEventListener("change", () => {
      try { localStorage.setItem("runbook-single-keys", toggle.checked ? "on" : "off"); } catch (e) { /* this page only */ }
    });
    document.addEventListener("click", (ev) => { if (ev.target.id === "shortcuts-button") help.showModal(); });
    const rows = () => [...document.querySelectorAll("tr.issue")];
    let current = null;
    const go = (row) => {
      if (!row) return;
      if (current) current.classList.remove("current");
      current = row;
      row.classList.add("current");
      row.focus({ preventScroll: true });
      const bar = document.getElementById("findings-card").getBoundingClientRect().bottom, at = row.getBoundingClientRect();
      const dock = parseInt(getComputedStyle(document.documentElement).getPropertyValue("--dock"), 10) || 0;
      if (at.top < bar) window.scrollBy(0, at.top - bar - 8);
      else if (at.bottom > window.innerHeight - dock) window.scrollBy(0, Math.min(at.bottom - window.innerHeight + dock + 8, at.top - bar - 8));
    };
    const set = (selector, value) => {
      const sel = current.querySelector(selector);
      if (sel.value === value) return;
      sel.dispatchEvent(new Event("focus"));
      sel.value = value;
      sel.dispatchEvent(new Event("change"));
    };
    const SEVERITY = { 1: "critical", 2: "high", 3: "medium", 4: "low", 5: "unrated", 6: "info" };
    const TRIAGE = { c: "confirmed", f: "false_positive", m: "needs_manual", n: "new" };
    document.addEventListener("keydown", (ev) => {
      const on = document.activeElement;
      if (ev.ctrlKey || ev.altKey || ev.metaKey || document.querySelector("dialog[open]")) return;
      if (!toggle.checked && ev.key.length === 1) return;
      if (on && (/^(INPUT|SELECT|TEXTAREA|BUTTON|A|SUMMARY)$/.test(on.tagName) || on.id === "live-output" || on.id === "dock-grip")) return;
      const key = ev.key.toLowerCase(), all = rows();
      if (current && !current.isConnected) current = document.getElementById(current.id);
      const at = all.indexOf(current);
      if (key === "?") help.showModal();
      else if (key === "/") document.querySelector("#finding-filters input[type=search]").focus();
      else if (key === "j") go(all[Math.min(at + 1, all.length - 1)]);
      else if (key === "k") go(all[Math.max(at - 1, 0)]);
      else if (!current) return;
      else if (key === "enter") { const d = current.querySelector("details"); d.open = !d.open; }
      else if (key === "x") current.querySelector("input.pick").click();
      else if (SEVERITY[key]) set("select.severity", SEVERITY[key]);
      else if (TRIAGE[key]) set("select.triage", TRIAGE[key]);
      else return;
      ev.preventDefault();
    });
  }

  // On a narrow screen each row of a table becomes a card (style.css). Its cells are named after their columns.
  function stackTables(root) {
    root.querySelectorAll("table.table:not(.engagements)").forEach((table) => {
      const names = [...table.querySelectorAll("thead th")].map((th) => th.textContent.trim());
      if (!names.length) return;
      table.classList.add("stack");
      table.querySelectorAll("tbody tr").forEach((tr) => [...tr.cells].forEach((td, i) => { if (names[i]) td.dataset.label = names[i]; }));
    });
  }
  stackTables(document);

  // Jobs left in the queue when RunBook last stopped (the banner at the top of every page)
  document.querySelectorAll("[data-queue]").forEach((btn) => btn.addEventListener("click", async () => {
    try { await post("/queue/" + btn.dataset.queue); location.reload(); } catch (e) { showError(btn, e.message); }
  }));

  // --- Run tab: sections, tools, the sidebar and its filter ---------------------------------
  function setTool(panel, open) {
    panel.classList.toggle("tool-open", open);
    panel.querySelector(".tool-toggle").setAttribute("aria-expanded", open ? "true" : "false");
    panel.querySelector(".tool-toggle-text").textContent = open ? "Hide options" : "Show options";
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

    const allOpen = () => sections().every((s) => opened.has(s.dataset.section));

    function expandTools(section) {
      panelsIn(section).forEach((p) => {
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
      const jobs = [...data.queued, ...(data.running || [])];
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
        jobs.forEach((j) => { if (j.module_id === panel.dataset.module && (!same || targets.includes(j.target))) state = j.status; });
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
      const now = [...layout.querySelectorAll(".panel")].map((p) => p.dataset.panel);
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
    form.addEventListener("submit", (ev) => ev.preventDefault());   // was onsubmit="return false"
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
      const again = ev.target.closest(".run-check-again");
      if (again) { await runCheckAgain(engagementId, again); return; }
      const remove = ev.target.closest(".queue-remove");
      const stop = ev.target.closest(".queue-stop");
      const btn = remove || stop;
      if (!btn) return;
      btn.disabled = true;
      const path = remove ? "/remove" : "/stop";
      try { await post("/jobs/" + btn.dataset.id + path); await refreshContent(); }
      catch (e) { btn.disabled = false; await refreshContent(); showError(document.getElementById("live-title"), e.message); }
    });
  }

  // The "Needs check" list: the same tools, targets and options, queued again after a yes.
  async function runCheckAgain(engagementId, btn) {
    const n = Number(btn.dataset.count);
    if (!confirm("Queue " + (n === 1 ? "this job" : "these " + n + " jobs") + " again, with the same targets and options?")) return;
    btn.disabled = true;
    const note = document.getElementById("run-check-note");
    try {
      const res = await post("/engagements/" + engagementId + "/jobs/run-check-again", { ids: btn.dataset.ids });
      note.textContent = "Queued " + res.count + " job" + (res.count === 1 ? "" : "s") + "." +
        (res.skipped.length ? "\nNot queued:\n" + res.skipped.join("\n") : "");
      note.hidden = false;
      await refreshContent();
    } catch (e) { btn.disabled = false; showError(btn, e.message); }
  }

  // --- job page -----------------------------------------------------------------
  function initJob(engagementId, jobId, active) {
    const consoleView = Console(document.getElementById("live-output"), document.getElementById("live-pause"));
    const stop = document.getElementById("job-stop");
    if (stop) stop.addEventListener("click", async () => { try { await post("/jobs/" + jobId + "/stop"); clearError(stop); } catch (e) { showError(stop, e.message); } });
    // A job that hasn't started yet: reload when it does, for its start time and output.
    const waiting = document.getElementById("job-status").textContent === "queued";
    const tab = initTab(engagementId, { onStatus: (data) => {
      const mine = (data.running || []).find((r) => r.id === jobId);
      if (!mine) return;
      if (waiting) { location.reload(); return; }
      const took = document.getElementById("job-took");
      if (took && mine.elapsed !== null) took.textContent = duration(Math.max(0, mine.elapsed));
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
