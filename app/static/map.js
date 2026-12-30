/* RunBook Map tab: in-scope hosts and their open ports as a radial "spider" diagram. Plain SVG, no libraries.

   Layout is a radial tree: scope in the middle, then (optionally) subnets, then hosts, then ports.
   Each branch gets a share of the circle in proportion to how many ports it shows, so busy hosts get
   more room and labels don't pile up. Ports on the right are labelled left-to-right, on the left
   right-to-left, so pills point away from the centre. */
(function () {
  "use strict";
  const NS = "http://www.w3.org/2000/svg";
  const COLLAPSE_OVER = 8;          // hosts with more ports than this start collapsed (on maps of 4+ hosts)
  const BIG_MAP = 25;               // maps with more hosts start grouped by subnet, with every host collapsed
  const LEAF_ARC = 30;              // minimum distance between neighbouring ports on the outer ring

  let engagementId, engagementName, data;
  let dragged = false;   // the last pointer press panned the map (so it isn't treated as a click)
  let svg, root, details, empty;
  const state = { tcp: true, udp: true, hideGuesses: false, issuesOnly: false, layout: "spider",
                  expanded: new Map(), focus: null, selected: null, view: null };

  // --- helpers ----------------------------------------------------------------------
  const css = (name) => getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  function palette() {
    return {
      text: css("--text"), text2: css("--text-2"), line: css("--border-strong"), surface: css("--surface"),
      accent: css("--accent"), accentBg: css("--accent-bg"), success: css("--success"), successBg: css("--success-bg"),
      neutral: css("--neutral-bg"), danger: css("--danger"), dangerBg: css("--danger-bg"),
      font: getComputedStyle(document.body).fontFamily, mono: css("--mono"),
    };
  }
  function el(name, attrs, parent) {
    const node = document.createElementNS(NS, name);
    for (const [k, v] of Object.entries(attrs || {})) if (v !== null && v !== undefined) node.setAttribute(k, v);
    if (parent) parent.appendChild(node);
    return node;
  }
  function text(parent, x, y, content, attrs) {
    const t = el("text", Object.assign({ x, y }, attrs), parent);
    t.textContent = content;
    return t;
  }
  function html(tag, attrs, children) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) node.setAttribute(k, v);
    for (const c of [].concat(children || [])) node.append(c);
    return node;
  }
  const portLabel = (p) => p.port + "/" + p.proto + " " + p.name + (p.guess ? "?" : "") + (p.tls && !p.url ? " (TLS)" : "");
  // Width of a label in the drawing's font, measured once per string.
  const widths = new Map();
  function measure(label, size, family) {
    const key = size + "|" + family + "|" + label;
    if (!widths.has(key)) {
      const t = text(svg, -9999, -9999, label, { "font-size": size, "font-family": family });
      widths.set(key, t.getComputedTextLength());
      t.remove();
    }
    return widths.get(key);
  }

  // Too many hosts for a circle to stay readable: the subnet layout becomes a grid of host boxes, and only the
  // host you click shows its ports.
  const useGrid = () => state.layout === "subnet" && data.hosts.length > BIG_MAP;

  // --- what to draw ---------------------------------------------------------------------
  function visibleHosts() {
    const hosts = [];
    for (const h of data.hosts) {
      const ports = h.ports.filter((p) => state[p.proto] !== false && !(state.hideGuesses && p.guess));
      if (!ports.length) continue;
      const issues = h.issues;
      if (state.issuesOnly && !issues) continue;
      // Busy hosts start collapsed, but only on a map with more than a few hosts.
      if (!state.expanded.has(h.host)) state.expanded.set(h.host, data.hosts.length <= BIG_MAP && (h.ports.length <= COLLAPSE_OVER || data.hosts.length <= 3));
      hosts.push(Object.assign({}, h, { ports, open: useGrid() ? state.focus === h.host : state.expanded.get(h.host) }));
    }
    return hosts;
  }

  function buildTree(hosts) {
    const hostNode = (h) => ({ type: "host", host: h, children: h.open ? h.ports.map((p) => ({ type: "port", port: p, host: h })) : [] });
    if (state.layout === "subnet") {
      const groups = new Map();
      for (const h of hosts) {
        if (!groups.has(h.subnet)) groups.set(h.subnet, []);
        groups.get(h.subnet).push(hostNode(h));
      }
      return { type: "root", children: [...groups].map(([name, children]) => ({ type: "group", name, children })) };
    }
    return { type: "root", children: hosts.map(hostNode) };
  }

  // How much of the circle a branch gets. Every host gets at least HOST_MIN, so hosts with one or two ports
  // still have room for their box; each subnet gets GROUP_GAP extra, left empty, to separate subnets.
  const HOST_MIN = 4, GROUP_GAP = 2;
  function leaves(n) {
    if (n.type === "port") return 1;
    const sum = (n.children || []).reduce((s, c) => s + leaves(c), 0);
    if (n.type === "host") return Math.max(HOST_MIN, sum);
    if (n.type === "group") return sum + GROUP_GAP;
    return sum || 1;
  }

  // A host box is as wide as its widest line (the host name, or the "N ports · M issues" sub-line),
  // matching drawHost. Used to size the host ring so boxes don't overlap.
  function hostBoxWidth(h, c) {
    const sub = h.ports.length + " port" + (h.ports.length === 1 ? "" : "s") + " · "
      + h.issues + " issue" + (h.issues === 1 ? "" : "s") + " · ▸ open";
    return Math.max(110, measure(h.host, 12, c.mono) + 22, measure(sub, 10, c.font) + 22);
  }

  // Each subnet is a block: its name, then its hosts in rows, as many across as fit the screen at full size.
  function gridLayout(tree, c) {
    const width = [...walk(tree)].reduce((m, n) => (n.type === "host" ? Math.max(m, hostBoxWidth(n.host, c)) : m), 110) + 16;
    const most = Math.max(...tree.children.map((g) => g.children.length));
    const columns = Math.max(1, Math.min(most, Math.floor((svg.getBoundingClientRect().width - 32) / width)));
    let y = 0;
    for (const group of tree.children) {
      group.x = measure(group.name, 11, c.mono) / 2 + 9;
      group.y = y;
      group.children.forEach((node, i) => {
        node.x = width / 2 + (i % columns) * width;
        node.y = y + 48 + Math.floor(i / columns) * 56;
      });
      y += 48 + Math.ceil(group.children.length / columns) * 56 + 12;
    }
    fanOut(tree);
    tree.grid = true;
    return tree;
  }

  // The focused host fans its ports out in a full circle around itself (others are faded out).
  function fanOut(tree) {
    const focused = [...walk(tree)].find((n) => n.type === "host" && n.host.host === state.focus);
    if (!focused || !focused.children.length) return;
    const n = focused.children.length;
    const r = Math.max(150, (n * 46) / (2 * Math.PI));
    focused.children.forEach((child, i) => {
      child.angle = -Math.PI / 2 + ((i + 0.5) * 2 * Math.PI) / n;
      child.x = focused.x + r * 1.25 * Math.cos(child.angle);
      child.y = focused.y + r * Math.sin(child.angle);
    });
  }

  function layout(tree, c) {
    if (useGrid()) return gridLayout(tree, c);
    const total = leaves(tree);
    const grouped = state.layout === "subnet";
    const hostNodes = [...walk(tree)].filter((n) => n.type === "host");
    const hostCount = hostNodes.length;
    // Size the host ring from the widest host box so boxes don't collide: at hostCount boxes evenly
    // round the ring, adjacent centres are a chord of 2*r*sin(step/2) apart, so solve that for the
    // radius that keeps the chord at least a box-width-plus-gap. When there are many hosts they're
    // also staggered in and out (below), which roughly halves the room each one needs on the ring.
    const crowded = hostCount > 14;
    const maxHostW = hostNodes.reduce((m, n) => Math.max(m, hostBoxWidth(n.host, c)), 110);
    const step = (2 * Math.PI) / Math.max(hostCount, 1);
    const needed = (maxHostW + 28) / (2 * Math.sin(Math.min(step, Math.PI) / 2));
    const rHost = Math.max(grouped ? 210 : 160, crowded ? needed * 0.6 : needed);
    const rPort = Math.max(rHost + (crowded ? 200 : 150), (total * LEAF_ARC) / (2 * Math.PI));
    const rGroup = rHost * 0.45;
    const radius = { group: rGroup, host: rHost, port: rPort };
    function place(node, a0, a1) {
      node.angle = (a0 + a1) / 2;
      const r = radius[node.type] || 0;
      node.x = r * Math.cos(node.angle);
      node.y = r * Math.sin(node.angle);
      let start = a0, end = a1;
      if (node.type === "group") {   // keep the gap empty, half on each side
        const gap = ((a1 - a0) * GROUP_GAP) / leaves(node) / 2;
        start += gap; end -= gap;
      }
      const used = (node.children || []).reduce((s, c) => s + leaves(c), 0) || 1;
      let a = start;
      for (const child of node.children || []) {
        const span = ((end - start) * leaves(child)) / used;
        place(child, a, a + span);
        a += span;
      }
    }
    // One host on its own: put it in the middle and its ports around it.
    if (tree.children.length === 1 && tree.children[0].type === "host") {
      const only = tree.children[0];
      only.x = only.y = 0;
      only.angle = 0;
      const n = only.children.length || 1;
      only.children.forEach((c, i) => {
        c.angle = -Math.PI / 2 + (i * 2 * Math.PI) / n;
        c.x = 220 * Math.cos(c.angle);
        c.y = 180 * Math.sin(c.angle);
      });
      tree.single = only;
      return tree;
    }
    place(tree, -Math.PI / 2, (3 * Math.PI) / 2);
    tree.x = tree.y = 0;
    if (crowded) {
      let i = 0;
      for (const node of walk(tree)) {
        if (node.type !== "host") continue;
        const offset = i++ % 2 ? 58 : -6;
        node.x += offset * Math.cos(node.angle);
        node.y += offset * Math.sin(node.angle);
      }
    }
    // Near the top and bottom, neighbouring pills sit side by side: stagger them over three rings.
    for (const node of walk(tree)) {
      if (node.type !== "port") continue;
      const near = Math.abs(Math.sin(node.angle)) > 0.6;
      node.stagger = near ? (node.port.index % 3) * 40 : 0;
      node.x += node.stagger * Math.cos(node.angle);
      node.y += node.stagger * Math.sin(node.angle);
    }
    fanOut(tree);
    return tree;
  }

  function* walk(node) {
    yield node;
    for (const c of node.children || []) yield* walk(c);
  }

  // --- drawing --------------------------------------------------------------------------
  function draw() {
    const hosts = visibleHosts();
    hosts.forEach((h) => h.ports.forEach((p, i) => { p.index = i; }));
    svg.innerHTML = "";
    widths.clear();
    if (!hosts.length) {
      empty.hidden = false;
      empty.textContent = data.hosts.length ? "No hosts match these filters." :
        "Nothing to map yet. Run Nmap from the Run tab: the hosts and open ports it finds appear here.";
      return;
    }
    empty.hidden = true;
    const c = palette();
    const tree = layout(buildTree(hosts), c);
    root = el("g", { class: "map-root" }, svg);
    const edges = el("g", {}, root);
    const nodes = el("g", {}, root);
    const ports = hosts.reduce((s, h) => s + h.ports.length, 0);

    function edge(a, b, dashed) {
      el("line", { x1: a.x, y1: a.y, x2: b.x, y2: b.y, stroke: c.line, "stroke-width": 1.3,
                   "stroke-dasharray": dashed ? "5 4" : null, "data-host": (b.host || {}).host }, edges);
    }
    for (const node of walk(tree)) {
      for (const child of node.children || []) {
        if (tree.single && node.type === "root") continue;
        if (tree.grid && node.type !== "host") continue;
        edge(node, child, child.type === "port" && child.port.proto === "udp");
      }
    }
    if (!tree.single && !tree.grid) {
      const g = el("g", {}, nodes);
      el("circle", { cx: 0, cy: 0, r: 46, fill: c.accent }, g);
      text(g, 0, -4, "Scope", { "text-anchor": "middle", "font-size": 13, "font-weight": 600, fill: c.surface });
      text(g, 0, 13, hosts.length + " host" + (hosts.length === 1 ? "" : "s") + " · " + ports + " port" + (ports === 1 ? "" : "s"),
           { "text-anchor": "middle", "font-size": 10, fill: c.surface });
    }
    for (const node of walk(tree)) {
      if (node.type === "group") drawGroup(nodes, node, c);
      if (node.type === "host") drawHost(nodes, node, c);
      if (node.type === "port") drawPort(nodes, node, c);
    }
    applyFocus();
    const hint = document.getElementById("map-hint");
    hint.textContent = useGrid() ? "Drag or scroll to move. Ctrl with scroll, or + and −, zooms. ⤢ shows every host."
      : "Drag to pan, scroll to zoom.";
    if (!state.view) home();
    else setView(state.view);
  }

  function drawGroup(parent, node, c) {
    const g = el("g", {}, parent);
    const w = measure(node.name, 11, c.mono) + 18;
    el("rect", { x: node.x - w / 2, y: node.y - 12, width: w, height: 24, rx: 12, fill: c.surface, stroke: c.line }, g);
    text(g, node.x, node.y + 4, node.name, { "text-anchor": "middle", "font-size": 11, "font-family": c.mono, fill: c.text2 });
  }

  function drawHost(parent, node, c) {
    const h = node.host;
    const sub = h.ports.length + " port" + (h.ports.length === 1 ? "" : "s") + " · " + h.issues + " issue" + (h.issues === 1 ? "" : "s")
      + (h.open ? "" : " · ▸ open");
    const g = el("g", { class: "map-host", "data-host": h.host, tabindex: 0, role: "button",
                        "aria-label": h.host + " " + sub }, parent);
    const w = Math.max(110, measure(h.host, 12, c.mono) + 22, measure(sub, 10, c.font) + 22);
    el("rect", { x: node.x - w / 2, y: node.y - 22, width: w, height: 44, rx: 10, fill: c.surface,
                 stroke: c.line, "stroke-width": 2 }, g);
    text(g, node.x, node.y - 4, h.host, { "text-anchor": "middle", "font-size": 12, "font-weight": 600, "font-family": c.mono, fill: c.text });
    g.append(" ");     // keeps the two lines apart when read as one (nothing is drawn for it)
    text(g, node.x, node.y + 12, sub, { "text-anchor": "middle", "font-size": 10, fill: c.text2 });
    const choose = () => {
      if (!h.open) {
        state.expanded.set(h.host, true);
        state.focus = h.host;
        state.view = null;
        draw();
        zoomTo(h.host);
      } else if (state.focus === h.host) {
        state.focus = null;
        draw();
      } else {
        state.focus = h.host;
        draw();
        zoomTo(h.host);
      }
      showHost(h);
    };
    g.addEventListener("click", (ev) => { ev.stopPropagation(); choose(); });
    g.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); choose(); } });
  }

  function drawPort(parent, node, c) {
    const p = node.port;
    const colours = { web: [c.accentBg, c.accent], tool: [c.successBg, c.success], other: [c.neutral, c.text2],
                      guess: [c.surface, c.text2] }[p.kind];
    const label = portLabel(p);
    const w = measure(label, 11, c.font) + 18;
    // Pills point away from the middle: on the right they start at the point, on the left they end there.
    const right = Math.cos(node.angle) >= -0.01;
    const x0 = right ? node.x : node.x - w;
    const selected = state.selected && state.selected.id === p.id;
    const name = label + (p.issues ? " " + p.issues + " finding" + (p.issues === 1 ? "" : "s") : "");
    const g = el("g", { class: "map-port", "data-host": node.host.host, tabindex: 0, role: "button", "aria-label": name }, parent);
    el("rect", { x: x0, y: node.y - 11, width: w, height: 22, rx: 11, fill: colours[0],
                 stroke: selected ? c.accent : colours[1], "stroke-width": selected ? 2.5 : 1.2,
                 "stroke-dasharray": p.kind === "guess" ? "3 2" : null }, g);
    text(g, x0 + w / 2, node.y + 4, label, { "text-anchor": "middle", "font-size": 11, fill: colours[1] });
    if (p.issues) {
      const bx = right ? x0 + w - 2 : x0 + 2;
      el("circle", { cx: bx, cy: node.y - 10, r: 8, fill: c.danger }, g);
      g.append(" ");
      text(g, bx, node.y - 6.5, String(p.issues), { "text-anchor": "middle", "font-size": 10, "font-weight": 700, fill: c.surface });
    }
    const choose = () => {
      state.selected = { id: p.id };
      showPort(p, node.host);
      svg.querySelectorAll(".map-port rect:first-child").forEach((r) => r.setAttribute("stroke-width", 1.2));
      g.querySelector("rect").setAttribute("stroke-width", 2.5);
      g.querySelector("rect").setAttribute("stroke", c.accent);
    };
    g.addEventListener("click", (ev) => { ev.stopPropagation(); choose(); });
    g.addEventListener("keydown", (ev) => { if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); choose(); } });
  }

  function applyFocus() {
    if (!root) return;
    root.querySelectorAll("[data-host]").forEach((n) => {
      n.style.opacity = state.focus && n.dataset.host !== state.focus ? "0.18" : "";
      if (n.dataset.host === state.focus && n.tagName === "g") n.parentNode.appendChild(n);     // on top of the others
    });
  }

  // --- details panel ---------------------------------------------------------------------
  function links(items) {
    return items.map(([label, href, cls]) => html("a", { class: cls || "button small-button", href }, label));
  }
  function showPort(p, h) {
    details.innerHTML = "";
    details.append(html("div", { class: "panel-title" }, portLabel(p) + " · " + h.host));
    const kv = html("div", { class: "kv" });
    const row = (k, v) => { if (v) kv.append(html("div", {}, [html("b", {}, k + " "), v])); };
    row("Product", p.product);
    row("URL", p.url);
    row("HTTP", p.http);
    row("Identified", p.guess ? "No: named from the port number only" : "by Nmap service detection");
    row("Found by", p.job ? "job #" + p.job : "");
    row("Scripts", p.scripts.join(", "));
    details.append(kv);
    if (p.issues) details.append(html("div", { class: "note note-danger" }, p.issues + " finding" + (p.issues === 1 ? "" : "s") + " on this port"));
    if (p.screenshot) details.append(html("a", { href: p.screenshot, target: "_blank" }, html("img", { class: "map-shot", src: p.screenshot, alt: "Screenshot" })));
    details.append(html("div", { class: "field-label" }, "Run a tool on it"));
    details.append(p.actions.length ? html("div", {}, links(p.actions.map(([n, href]) => [n, href, "act"])))
      : html("div", { class: "muted small" }, p.guess ? "Not offered: Nmap didn't identify this service." : "No RunBook tool handles this service."));
    details.append(html("div", { class: "row map-links" }, links([["Open in Services", p.services_link], ["View findings", p.findings_link]])));
  }
  function showHost(h) {
    details.innerHTML = "";
    details.append(html("div", { class: "panel-title" }, h.host));
    const kv = html("div", { class: "kv" });
    kv.append(html("div", {}, [html("b", {}, "Ports "), h.ports.map((p) => p.port + "/" + p.proto).join(", ")]));
    kv.append(html("div", {}, [html("b", {}, "Findings "), h.issues + " (not info, not false positives)"]));
    details.append(kv);
    details.append(html("p", { class: "muted small" }, state.focus === h.host ? "Focused: click the host again, or ⤢, to see everything." : "Click the host again to focus on it."));
    details.append(html("div", { class: "row map-links" }, links([["Open in Services", h.services_link], ["View findings", h.findings_link]])));
  }

  // --- pan and zoom (the SVG's viewBox) ------------------------------------------------
  function setView(v) {
    state.view = v;
    svg.setAttribute("viewBox", [v.x, v.y, v.w, v.h].map((n) => n.toFixed(1)).join(" "));
  }
  function boxOf(nodes) {
    let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
    nodes.forEach((n) => {
      const b = n.getBBox();
      x0 = Math.min(x0, b.x); y0 = Math.min(y0, b.y); x1 = Math.max(x1, b.x + b.width); y1 = Math.max(y1, b.y + b.height);
    });
    return { x: x0, y: y0, w: x1 - x0, h: y1 - y0 };
  }
  function frame(b, pad) {
    const rect = svg.getBoundingClientRect();
    const ratio = rect.width / Math.max(1, rect.height);
    let w = b.w + pad * 2, h = b.h + pad * 2;
    if (w / h < ratio) w = h * ratio; else h = w / ratio;
    setView({ x: b.x + b.w / 2 - w / 2, y: b.y + b.h / 2 - h / 2, w, h });
  }
  function fit() { if (root) frame(boxOf([root]), 30); }
  // Where the map opens. A grid of many hosts starts at full size, from the top, so the addresses can be read;
  // anything smaller is shown whole.
  function home() {
    if (!root) return;
    if (!useGrid()) { fit(); return; }
    const rect = svg.getBoundingClientRect(), b = boxOf([root]), pad = 16;
    const scale = Math.min(1, rect.width / (b.w + pad * 2));
    const w = rect.width / scale;
    setView({ x: b.x + b.w / 2 - w / 2, y: b.y - pad, w, h: rect.height / scale });
  }
  // Scrolling moves down the grid, and no further than its ends. False at an end, so the page scrolls instead.
  function scrollGrid(dx, dy) {
    const v = state.view, b = boxOf([root]), k = v.w / svg.getBoundingClientRect().width, pad = 16;
    const within = (to, from, low, high) => Math.min(Math.max(to, Math.min(from, low)), Math.max(from, high));
    const x = within(v.x + dx * k, v.x, b.x - pad, b.x + b.w + pad - v.w);
    const y = within(v.y + dy * k, v.y, b.y - pad, b.y + b.h + pad - v.h);
    if (x === v.x && y === v.y) return false;
    setView({ x, y, w: v.w, h: v.h });
    return true;
  }
  // A host or port reached with Tab is brought into view
  function reveal(node) {
    const b = node.getBBox(), v = state.view;
    const into = (at, size, from, room) => (at < from || at + size > from + room ? at + size / 2 - room / 2 : from);
    setView({ x: into(b.x, b.width, v.x, v.w), y: into(b.y, b.height, v.y, v.h), w: v.w, h: v.h });
  }
  function find(query) {
    const q = query.trim().toLowerCase();
    if (!q) return;
    const hosts = visibleHosts();
    const match = hosts.find((h) => h.host.toLowerCase() === q) || hosts.find((h) => h.host.toLowerCase().includes(q));
    if (!match) {
      details.innerHTML = "";
      details.append(html("p", { class: "muted small", role: "status" }, "No host on the map matches “" + query.trim() + "”."));
      return;
    }
    state.expanded.set(match.host, true);
    state.focus = match.host;
    state.view = null;
    draw();
    zoomTo(match.host);
    showHost(match);
  }
  function zoomTo(host) {
    const parts = [...root.querySelectorAll('[data-host="' + CSS.escape(host) + '"]')].filter((n) => n.tagName !== "line");
    if (parts.length) frame(boxOf(parts), 60);
  }
  function zoom(factor, cx, cy) {
    const v = state.view;
    if (!v) return;
    cx = cx === undefined ? v.x + v.w / 2 : cx;
    cy = cy === undefined ? v.y + v.h / 2 : cy;
    setView({ x: cx - (cx - v.x) * factor, y: cy - (cy - v.y) * factor, w: v.w * factor, h: v.h * factor });
  }
  function bindPanZoom() {
    svg.addEventListener("focusin", (ev) => {
      const node = ev.target.closest(".map-host, .map-port");
      if (node && state.view && node.matches(":focus-visible")) reveal(node);
    });
    svg.addEventListener("wheel", (ev) => {
      if (!state.view) return;
      if (useGrid() && !ev.ctrlKey && !ev.metaKey) {
        const step = ev.deltaMode === 1 ? 20 : 1;     // some browsers count in lines, not pixels
        if (scrollGrid(ev.deltaX * step, ev.deltaY * step)) ev.preventDefault();
        return;
      }
      ev.preventDefault();
      const rect = svg.getBoundingClientRect(), v = state.view;
      const cx = v.x + ((ev.clientX - rect.left) / rect.width) * v.w;
      const cy = v.y + ((ev.clientY - rect.top) / rect.height) * v.h;
      zoom(ev.deltaY > 0 ? 1.15 : 1 / 1.15, cx, cy);
    }, { passive: false });
    let drag = null;
    svg.addEventListener("pointerdown", (ev) => {
      if (ev.target.closest(".map-host, .map-port")) return;
      drag = { x: ev.clientX, y: ev.clientY, view: Object.assign({}, state.view), moved: false };
      svg.setPointerCapture(ev.pointerId);
    });
    svg.addEventListener("pointermove", (ev) => {
      if (!drag) return;
      const rect = svg.getBoundingClientRect();
      const dx = ((ev.clientX - drag.x) / rect.width) * drag.view.w, dy = ((ev.clientY - drag.y) / rect.height) * drag.view.h;
      if (Math.abs(ev.clientX - drag.x) + Math.abs(ev.clientY - drag.y) > 3) drag.moved = true;
      setView({ x: drag.view.x - dx, y: drag.view.y - dy, w: drag.view.w, h: drag.view.h });
    });
    svg.addEventListener("pointerup", () => { dragged = !!(drag && drag.moved); drag = null; });
    document.querySelectorAll("[data-zoom]").forEach((b) => b.addEventListener("click", () => {
      if (b.dataset.zoom === "in") zoom(1 / 1.3);
      else if (b.dataset.zoom === "out") zoom(1.3);
      else { state.focus = null; draw(); fit(); }
    }));
  }

  // --- downloads ----------------------------------------------------------------------
  function exportSvg() {
    const c = palette();
    const b = boxOf([root]);
    const pad = 30;
    const copy = svg.cloneNode(true);
    copy.setAttribute("viewBox", [b.x - pad, b.y - pad, b.w + pad * 2, b.h + pad * 2].join(" "));
    copy.setAttribute("width", Math.round(b.w + pad * 2));
    copy.setAttribute("height", Math.round(b.h + pad * 2));
    copy.setAttribute("font-family", c.font);
    copy.querySelectorAll("[style]").forEach((n) => n.removeAttribute("style"));   // drop the focus dimming
    const bg = el("rect", { x: b.x - pad, y: b.y - pad, width: b.w + pad * 2, height: b.h + pad * 2, fill: c.surface });
    copy.insertBefore(bg, copy.firstChild);
    const title = el("title", {});
    title.textContent = "RunBook map: " + engagementName;
    copy.insertBefore(title, copy.firstChild);
    return { text: new XMLSerializer().serializeToString(copy), width: b.w + pad * 2, height: b.h + pad * 2 };
  }
  const fileBase = () => "runbook-map-" + engagementName.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
  function download(blob, name) {
    const a = html("a", { href: URL.createObjectURL(blob), download: name });
    document.body.append(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
  }
  function bindDownloads() {
    document.getElementById("map-svg").addEventListener("click", () => {
      if (!root) return;
      download(new Blob([exportSvg().text], { type: "image/svg+xml" }), fileBase() + ".svg");
    });
    document.getElementById("map-png").addEventListener("click", () => {
      if (!root) return;
      const out = exportSvg();
      const img = new Image();
      const url = URL.createObjectURL(new Blob([out.text], { type: "image/svg+xml" }));
      img.onload = () => {
        const scale = 2;
        const canvas = html("canvas", { width: Math.round(out.width * scale), height: Math.round(out.height * scale) });
        const ctx = canvas.getContext("2d");
        ctx.scale(scale, scale);
        ctx.drawImage(img, 0, 0);
        URL.revokeObjectURL(url);
        canvas.toBlob((blob) => download(blob, fileBase() + ".png"), "image/png");
      };
      img.src = url;
    });
  }

  // --- filters ------------------------------------------------------------------------
  function bindFilters() {
    document.querySelectorAll("[data-proto]").forEach((chip) => chip.addEventListener("click", () => {
      const proto = chip.dataset.proto;
      state[proto] = !state[proto];
      chip.classList.toggle("on", state[proto]);
      chip.setAttribute("aria-pressed", state[proto] ? "true" : "false");
      state.view = null;
      draw();
    }));
    const hide = document.getElementById("hide-guesses"), only = document.getElementById("issues-only");
    const layoutSel = document.getElementById("map-layout");
    const search = document.getElementById("map-find");
    search.addEventListener("change", () => find(search.value));
    search.addEventListener("keydown", (ev) => { if (ev.key === "Enter") find(search.value); });
    document.getElementById("map-host-list").replaceChildren(...data.hosts.map((h) => html("option", { value: h.host })));
    hide.addEventListener("change", () => { state.hideGuesses = hide.checked; state.view = null; draw(); });
    only.addEventListener("change", () => { state.issuesOnly = only.checked; state.view = null; draw(); });
    layoutSel.addEventListener("change", () => { state.layout = layoutSel.value; state.view = null; state.focus = null; draw(); });
    svg.addEventListener("click", (ev) => {
      if (ev.target.closest(".map-host, .map-port") || !state.focus || dragged) return;
      state.focus = null;
      draw();
    });
  }

  async function reload() {
    try {
      const res = await fetch("/engagements/" + engagementId + "/map.json");
      if (!res.ok) return;
      data = await res.json();
      draw();
    } catch (e) { /* try again after the next job */ }
  }

  function init(id, name) {
    engagementId = id;
    engagementName = name;
    data = JSON.parse(document.getElementById("map-data").textContent);
    svg = document.getElementById("map-svg-el");
    details = document.getElementById("map-details");
    empty = document.getElementById("map-empty");
    if (data.hosts.length > BIG_MAP) document.getElementById("map-layout").value = state.layout = "subnet";
    bindPanZoom();
    bindFilters();
    bindDownloads();
    draw();
    // Colours follow the theme: redraw when it changes.
    new MutationObserver(() => { const v = state.view; draw(); if (v) setView(v); })
      .observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });
    window.addEventListener("resize", () => { if (!state.focus) { state.view = null; draw(); } });
  }

  window.RunBookMap = { init, reload, state };
})();
