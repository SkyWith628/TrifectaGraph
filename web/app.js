// TrifectaGraph UI. Reads the report JSON (SCHEMA.md), draws the estate as a graph,
// lights up one flow at a time with the evidence for each leg, and shows what is left
// when tools or servers are turned off.
(function () {
  "use strict";

  const L = window.TrifectaLogic;
  const Lay = window.TrifectaLayout;
  const SVG = "http://www.w3.org/2000/svg";
  const $ = (id) => document.getElementById(id);
  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  // Shown when the page is not served by `python -m trifecta web`. Same text as SCHEMA.md.
  const FALLBACK_QUERIES = [
    {
      name: "trifecta_flows",
      question: "Which agents can read attacker-controlled content, read private data and send data out?",
      cypher:
        "MATCH inject = (u:Resource {trust: 'untrusted'})-[:READ_BY]->(src:Tool)<-[:CAN_CALL]-(entry:Agent)\n" +
        "               (()-[:CAN_RELAY_TO]->()){0,2} (a:Agent)\n" +
        "MATCH leak = (p:Resource)-[:READ_BY]->(priv:Tool)<-[:CAN_CALL]-(a)-[call:CAN_CALL]->(sink:Tool)\n" +
        "             -[:SENDS_TO]->(out:Resource {boundary: 'external'})\n" +
        "WHERE p.sensitivity IN ['private', 'secret']\n" +
        "RETURN inject, leak, call.approval",
    },
  ];

  const state = {
    model: null,
    off: new Set(), // servers and tools turned off
    ask: new Set(), // servers and tools that must ask a human first
    remote: null, // the engine's answer for the current what-if (flow id -> { gated }), or null
    selected: null, // flow id
    picked: null, // node id
    agent: null, // agent filter
    showAll: false,
    live: false,
    sourceLabel: "",
    queries: FALLBACK_QUERIES,
    view: { x: 0, y: 0, k: 1 },
    graph: null,
    request: 0,
    applying: false,
  };

  // ---- tiny DOM helpers (report text is untrusted: never innerHTML) -------------
  function h(tag, attrs, ...kids) {
    const el = document.createElement(tag);
    fill(el, attrs, kids);
    return el;
  }
  function s(tag, attrs, ...kids) {
    const el = document.createElementNS(SVG, tag);
    fill(el, attrs, kids);
    return el;
  }
  function fill(el, attrs, kids) {
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === null || v === undefined || v === false) continue;
      if (k === "class") el.setAttribute("class", v);
      else if (k === "text") el.textContent = v;
      else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? "" : v);
    }
    for (const kid of kids.flat(Infinity)) if (kid !== null && kid !== undefined && kid !== false) el.append(kid);
  }
  const clear = (el) => el.replaceChildren();
  const add = (el, ...kids) => fill(el, null, kids);
  const plural = (n, one, many) => `${n} ${n === 1 ? one : many || one + "s"}`;
  const safeUrl = (u) => (/^https?:\/\//i.test(String(u || "")) ? String(u) : null);
  function list(items) {
    if (items.length <= 1) return items.join("");
    return items.slice(0, -1).join(", ") + " and " + items[items.length - 1];
  }

  const nameOf = (id) => {
    const n = state.model.byId.get(String(id));
    return n ? n.name : String(id).split("/").pop();
  };
  const names = (ids) => ids.map(nameOf);

  // ---- loading ----------------------------------------------------------------
  async function getJson(url) {
    const res = await fetch(url, { cache: "no-store" });
    if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
    return res.json();
  }

  async function boot() {
    const param = new URLSearchParams(location.search).get("report");
    const tries = [];
    if (param) tries.push([param, "file", param.split("/").pop()]);
    if (location.protocol.startsWith("http")) {
      tries.push(["api/report", "live", "Live report from python -m trifecta web"]);
      tries.push(["sample-report.json", "sample", "Sample report"]);
    }
    for (const [url, kind, label] of tries) {
      try {
        const report = await getJson(url);
        if (kind === "live") {
          state.live = true;
          getJson("api/cypher").then((q) => {
            if (Array.isArray(q) && q.length) state.queries = q;
          }).catch(() => {});
        }
        return load(report, label);
      } catch (err) {
        /* try the next source */
      }
    }
    if (window.TRIFECTA_SAMPLE) return load(window.TRIFECTA_SAMPLE, "Sample report");
    fail("No report found.\nRun  python -m trifecta web  or drop a report JSON on this page.");
  }

  function load(report, label) {
    let model;
    try {
      model = L.normalize(report);
    } catch (err) {
      return fail(err.message);
    }
    $("error").hidden = true;
    Object.assign(state, { model, off: new Set(), ask: new Set(), remote: null, selected: null, picked: null, agent: null, showAll: false, sourceLabel: label });
    buildGraph();
    renderAll();
    fit(false);
  }

  function fail(message) {
    const el = $("error");
    el.textContent = message;
    el.hidden = false;
  }

  // ---- evaluation ---------------------------------------------------------------
  const what = () => ({ off: state.off, ask: state.ask });
  const evaluation = () => L.evaluate(state.model, what(), state.remote);
  const inFilter = (f) => !state.agent || [f.agent.id, f.entryAgent.id, f.sinkAgent.id].includes(state.agent);

  function setWhat(off, ask) {
    state.off = off;
    state.ask = ask;
    state.remote = null;
    const ticket = ++state.request;
    renderAll();
    if (!state.live || (!off.size && !ask.size)) return;
    // Ask the engine for the truth; the local rule keeps the page instant meanwhile.
    const ids = (set) => [...set].map(encodeURIComponent).join(",");
    getJson(`api/report?exclude=${ids(off)}&ask=${ids(ask)}`)
      .then((r) => {
        if (ticket !== state.request || !Array.isArray(r.flows)) return;
        state.remote = new Map(r.flows.map((f) => [String(f.id), { gated: !!f.gated }]));
        renderAll();
      })
      .catch(() => {});
  }

  // mode is "on", "ask" or "off"
  function setMode(id, mode) {
    const off = new Set(state.off);
    const ask = new Set(state.ask);
    off.delete(id);
    ask.delete(id);
    if (mode === "off") off.add(id);
    if (mode === "ask") ask.add(id);
    setWhat(off, ask);
  }
  const modeOf = (id) => (state.off.has(id) ? "off" : state.ask.has(id) ? "ask" : "on");
  const toggle = (id) => setMode(id, state.off.has(id) ? "on" : "off");

  // ---- graph: build once per layout -----------------------------------------------
  function drawable(model, e) {
    if (["USES", "EXPOSES", "READ_BY", "WRITES_TO", "SENDS_TO"].includes(e.type)) return true;
    if (e.type !== "CAN_CALL") return false;
    const server = model.parent.get(e.to);
    return !(server && model.parent.get(server) === e.from);
  }
  const pairKey = (a, b) => (a < b ? a + "\u0000" + b : b + "\u0000" + a);

  function buildGraph() {
    const m = state.model;
    const all = m.nodes.filter((n) => n.kind !== "other");
    const keep = state.showAll ? new Set(all.map((n) => n.id)) : L.relevantNodes(m);
    const nodes = all.filter((n) => keep.has(n.id));
    const edges = m.edges.filter((e) => keep.has(e.from) && keep.has(e.to) && drawable(m, e));
    const box = $("stage").getBoundingClientRect();
    // More nodes get a bigger canvas; labels keep their size on screen either way.
    const room = 0.74 / Math.max(1, Math.min(1.45, Math.sqrt(nodes.length / 38)));
    const size = { width: Math.max(980, Math.round((box.width || 760) / room)), height: Math.max(820, Math.round((box.height || 700) / room)) };
    $("graph").classList.toggle("sparse", nodes.length <= 38);
    const lay = Lay.layout(m, nodes, edges, size);

    const zones = $("zones");
    clear(zones);
    zones.append(
      s("rect", { class: "zone-band", x: -4000, y: -4000, width: 8000 + lay.width, height: 4000 + lay.band }),
      s("line", { class: "zone-line", x1: -4000, x2: lay.width + 4000, y1: lay.band, y2: lay.band }),
      s("text", { class: "zone-label", x: 18, y: lay.band - 12, text: "Outside your control" }),
      s("rect", { class: "zone-band", x: -4000, y: lay.height - lay.band, width: 8000 + lay.width, height: 4000 }),
      s("line", { class: "zone-line", x1: -4000, x2: lay.width + 4000, y1: lay.height - lay.band, y2: lay.height - lay.band }),
      s("text", { class: "zone-label", x: 18, y: lay.height - lay.band + 24, text: "Private data" }),
    );

    const edgeEls = new Map();
    const eg = $("edges");
    clear(eg);
    for (const e of edges) {
      const k = pairKey(e.from, e.to);
      if (edgeEls.has(k)) continue;
      const a = lay.pos.get(e.from);
      const b = lay.pos.get(e.to);
      const el = s("line", { class: "edge", x1: a.x, y1: a.y, x2: b.x, y2: b.y });
      eg.append(el);
      edgeEls.set(k, { el, from: e.from, to: e.to });
    }

    const nodeEls = new Map();
    const ng = $("nodes");
    clear(ng);
    for (const n of nodes) {
      const p = lay.pos.get(n.id);
      const g = s("g", { class: `node ${n.kind}`, transform: `translate(${p.x},${p.y})`, tabindex: 0, role: "button", "aria-label": `${n.kind} ${n.name}` });
      g.append(...shapeFor(n, p.r));
      const r = p.r;
      g.append(s("line", { class: "slash", x1: -r - 3, y1: r + 3, x2: r + 3, y2: -r - 3 }));
      if (n.kind === "server" || n.kind === "tool") g.append(s("circle", { class: "gate", r: r + (n.kind === "server" ? 9 : 6) }));
      if (n.kind === "server" && m.advisoriesByServer.has(n.id))
        g.append(s("circle", { class: "badge", cx: r, cy: -r, r: 7 }), s("text", { class: "badge-mark", x: r, y: -r + 3.2, text: "!" }));
      const label = s("text", { class: "label", text: n.name.length > 30 ? n.name.slice(0, 28) + "…" : n.name });
      g.append(label);
      g.addEventListener("click", (ev) => {
        ev.stopPropagation();
        pick(n.id);
      });
      g.addEventListener("keydown", (ev) => {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          pick(n.id);
        }
      });
      ng.append(g);
      nodeEls.set(n.id, { g, label, r, node: n });
    }

    state.graph = { lay, nodes, edges, edgeEls, nodeEls };
    const hidden = all.length - nodes.length;
    const hiddenAll = all.length - L.relevantNodes(m).size;
    $("hidden-note").textContent = hidden > 0 ? `${plural(hidden, "tool or resource", "tools and resources")} on no flow hidden` : "";
    const btn = $("toggle-all");
    btn.hidden = hiddenAll <= 0;
    btn.textContent = state.showAll ? "Hide what no flow touches" : "Show everything";
    applyView();
  }

  function shapeFor(n, r) {
    if (n.kind === "agent")
      return [s("circle", { class: "halo", r: r + 7 }), s("circle", { class: "shape", r }),
              s("path", { class: "glyph", d: "M-9 -4 h18 v11 h-18 z M-4 -4 v-5 h8 v5 M-4 2 h.01 M4 2 h.01" })];
    if (n.kind === "server") return [s("rect", { class: "shape", x: -r, y: -r, width: 2 * r, height: 2 * r, rx: 5 })];
    if (n.kind === "tool") return [s("circle", { class: "shape", r })];
    const roles = n.roles;
    const zone = Lay.zoneOf(n);
    const out = [];
    if (zone === "outside") {
      const u = roles.has("untrusted");
      const x = roles.has("external");
      if (u && x)
        out.push(s("path", { class: "half-in", d: `M0 ${-r} A${r} ${r} 0 0 0 0 ${r} Z` }), s("path", { class: "half-out", d: `M0 ${-r} A${r} ${r} 0 0 1 0 ${r} Z` }));
      else out.push(s("circle", { class: u ? "half-in" : "half-out", r }));
    } else if (zone === "private") {
      out.push(s("circle", { class: "full-data", r }));
      // Private and writable by outsiders (an inbox): amber ring around the violet.
      if (roles.has("untrusted")) out.push(s("circle", { class: "ring", r: r + 4 }));
      out.push(s("path", { class: "glyph", d: "M-5 -1 v-3 a5 5 0 0 1 10 0 v3 M-7 -1 h14 v9 h-14 z" }));
    } else out.push(s("circle", { class: "shape", r: r - 4 }));
    out.push(s("circle", { r, fill: "transparent" }));
    return out;
  }

  // ---- graph: state ---------------------------------------------------------------
  function flowsThrough(id, flows) {
    const m = state.model;
    return flows.filter(
      (f) => f.nodeSet.has(id) || Object.values(f.legs).concat(f.targets).some((leg) => leg.server === id || leg.toolIds.includes(id) || leg.resources.includes(id)),
    );
  }

  function updateGraph() {
    const { edgeEls, nodeEls } = state.graph;
    const m = state.model;
    const ev = evaluation();
    const offNodes = L.offNodes(m, state.off);
    const selected = state.selected ? m.flows.find((f) => f.id === state.selected) : null;
    const selectedCut = selected && !ev.open.includes(selected);

    let hotFlows = ev.open.filter(inFilter);
    let lit = null;
    if (selected) {
      hotFlows = [];
      lit = new Set(selected.nodeSet);
    } else if (state.picked) {
      hotFlows = flowsThrough(state.picked, ev.open);
      lit = new Set([state.picked]);
      for (const f of hotFlows) for (const id of f.nodeSet) lit.add(id);
      for (const e of m.edges) {
        if (e.from === state.picked) lit.add(e.to);
        if (e.to === state.picked) lit.add(e.from);
      }
    }

    const hot = new Map();
    for (const f of hotFlows)
      for (const seg of f.segments) {
        const k = pairKey(seg.a, seg.b);
        if (!hot.has(k)) hot.set(k, new Set());
        hot.get(k).add(seg.leg === "relay" ? "untrusted" : seg.leg);
      }
    for (const [k, e] of edgeEls) {
      const legs = hot.get(k);
      let cls = "edge";
      if (offNodes.has(e.from) || offNodes.has(e.to)) cls += " off";
      else if (legs) cls += legs.size > 1 ? " hot-mixed" : " hot-" + [...legs][0];
      if (lit && legs && state.picked) cls += " keep";
      e.el.setAttribute("class", cls);
      e.el.style.opacity = lit && state.picked && legs ? 1 : "";
    }

    const roleOf = new Map();
    if (selected) for (const seg of selected.segments) for (const id of [seg.a, seg.b]) roleOf.set(id, seg.leg);
    for (const [id, n] of nodeEls) {
      let cls = `node ${n.node.kind}`;
      if (offNodes.has(id)) cls += " off";
      else if (state.ask.has(id)) cls += " asked";
      if (lit && lit.has(id)) cls += " lit";
      if (roleOf.has(id) && n.node.kind !== "resource") cls += " role-" + roleOf.get(id);
      if (state.picked === id) cls += " picked";
      n.g.setAttribute("class", cls);
    }
    $("graph").classList.toggle("focus", !!lit);

    drawSelected(selected, selectedCut);
  }

  function drawSelected(flow, isCut) {
    const layer = $("flows");
    clear(layer);
    layer.setAttribute("class", isCut ? "flows-cut" : "");
    if (!flow) return;
    const { lay } = state.graph;
    const groups = new Map();
    for (const seg of flow.segments) {
      if (!lay.pos.has(seg.a) || !lay.pos.has(seg.b)) continue;
      const k = pairKey(seg.a, seg.b);
      if (!groups.has(k)) groups.set(k, []);
      groups.get(k).push(seg);
    }
    for (const [k, segs] of groups) {
      const [lo, hi] = k.split("\u0000");
      const A = lay.pos.get(lo);
      const B = lay.pos.get(hi);
      const dx = B.x - A.x;
      const dy = B.y - A.y;
      const d = Math.hypot(dx, dy) || 1;
      const nx = -dy / d;
      const ny = dx / d;
      segs.forEach((seg, i) => {
        const shift = (i - (segs.length - 1) / 2) * 7;
        const a = lay.pos.get(seg.a);
        const b = lay.pos.get(seg.b);
        const ux = (b.x - a.x) / d;
        const uy = (b.y - a.y) / d;
        const x1 = a.x + ux * (a.r + 4) + nx * shift;
        const y1 = a.y + uy * (a.r + 4) + ny * shift;
        const x2 = b.x - ux * (b.r + 9) + nx * shift;
        const y2 = b.y - uy * (b.r + 9) + ny * shift;
        layer.append(
          s("line", { class: `seg-base seg-${seg.leg}`, x1, y1, x2, y2, "marker-end": `url(#arrow-${seg.leg})` }),
          s("line", { class: `seg seg-${seg.leg}`, x1, y1, x2, y2 }),
        );
      });
    }
  }

  // ---- view: pan, zoom, fit ---------------------------------------------------------
  function applyView() {
    const { x, y, k } = state.view;
    $("viewport").setAttribute("transform", `translate(${x},${y}) scale(${k})`);
    if (!state.graph) return;
    // Labels stay the same size on screen whatever the zoom.
    const px = Math.max(10.5, Math.min(13, 12 * Math.sqrt(k) + 1.5)) / k;
    for (const n of state.graph.nodeEls.values()) {
      n.label.setAttribute("font-size", n.node.kind === "tool" ? px * 0.92 : n.node.kind === "agent" ? px * 1.12 : px);
      n.label.setAttribute("y", n.r + (n.node.kind === "agent" ? 9 : 2) + px * 1.15);
    }
    for (const t of document.querySelectorAll(".zone-label")) t.setAttribute("font-size", 12 / k);
    $("graph").classList.toggle("zoomed", k >= 0.95);
    placeCard();
  }

  let tween = 0;
  function moveTo(target, animate) {
    cancelAnimationFrame(tween);
    if (!animate || reduceMotion) {
      state.view = target;
      return applyView();
    }
    const from = Object.assign({}, state.view);
    const start = performance.now();
    const step = (now) => {
      const t = Math.min(1, (now - start) / 520);
      const e = 1 - Math.pow(1 - t, 3);
      state.view = { x: from.x + (target.x - from.x) * e, y: from.y + (target.y - from.y) * e, k: from.k + (target.k - from.k) * e };
      applyView();
      if (t < 1) tween = requestAnimationFrame(step);
    };
    tween = requestAnimationFrame(step);
  }

  function frame(ids, animate, maxK) {
    const { lay } = state.graph;
    const box = $("stage").getBoundingClientRect();
    if (!box.width || !box.height) return;
    let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
    for (const id of ids) {
      const p = lay.pos.get(id);
      if (!p) continue;
      x0 = Math.min(x0, p.x - p.r - 70);
      x1 = Math.max(x1, p.x + p.r + 70);
      y0 = Math.min(y0, p.y - p.r - 30);
      y1 = Math.max(y1, p.y + p.r + 44);
    }
    if (!isFinite(x0)) return;
    const padTop = 46, padBottom = 44, pad = 12;
    const k = Math.min((box.width - 2 * pad) / (x1 - x0), (box.height - padTop - padBottom) / (y1 - y0), maxK || 1.5);
    moveTo({ k, x: pad + (box.width - 2 * pad - (x1 - x0) * k) / 2 - x0 * k, y: padTop + (box.height - padTop - padBottom - (y1 - y0) * k) / 2 - y0 * k }, animate);
  }
  const fit = (animate) => frame([...state.graph.nodeEls.keys()], animate, 1.15);

  function wireStage() {
    const svg = $("graph");
    let drag = null;
    svg.addEventListener("pointerdown", (ev) => {
      if (ev.button !== 0) return;
      drag = { x: ev.clientX, y: ev.clientY, vx: state.view.x, vy: state.view.y, moved: false, onNode: !!ev.target.closest(".node") };
    });
    window.addEventListener("pointermove", (ev) => {
      if (!drag) return;
      const dx = ev.clientX - drag.x;
      const dy = ev.clientY - drag.y;
      if (!drag.moved && Math.hypot(dx, dy) < 5) return;
      drag.moved = true;
      svg.classList.add("panning");
      cancelAnimationFrame(tween);
      state.view = { k: state.view.k, x: drag.vx + dx, y: drag.vy + dy };
      applyView();
    });
    window.addEventListener("pointerup", () => {
      if (drag && !drag.moved && !drag.onNode && (state.picked || state.selected)) {
        state.picked = null;
        if (state.selected) select(null);
        else renderAll();
      }
      drag = null;
      svg.classList.remove("panning");
    });
    svg.addEventListener(
      "wheel",
      (ev) => {
        ev.preventDefault();
        cancelAnimationFrame(tween);
        const box = svg.getBoundingClientRect();
        const px = ev.clientX - box.left;
        const py = ev.clientY - box.top;
        const k = Math.max(0.25, Math.min(3, state.view.k * Math.exp(-ev.deltaY * 0.0015)));
        const ratio = k / state.view.k;
        state.view = { k, x: px - (px - state.view.x) * ratio, y: py - (py - state.view.y) * ratio };
        applyView();
      },
      { passive: false },
    );
    $("fit").addEventListener("click", () => fit(true));
    $("toggle-all").addEventListener("click", () => {
      state.showAll = !state.showAll;
      state.picked = null;
      buildGraph();
      renderAll();
      refocus(false);
    });
    let resizeTimer = 0;
    window.addEventListener("resize", () => {
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(() => {
        // The layout is sized for the stage, so a new stage shape gets a new layout.
        buildGraph();
        renderAll();
        refocus(false);
      }, 150);
    });
  }

  function refocus(animate) {
    const flow = state.selected && state.model.flows.find((f) => f.id === state.selected);
    if (flow) frame([...flow.nodeSet], animate, 1.25);
    else fit(animate);
  }

  // ---- selection ----------------------------------------------------------------------
  function select(id) {
    state.selected = id === state.selected ? null : id;
    $("detail").scrollTop = 0;
    state.picked = null;
    renderAll();
    refocus(true);
  }

  function pick(id) {
    state.picked = state.picked === id ? null : id;
    renderAll();
  }

  // ---- node card ---------------------------------------------------------------------
  function placeCard() {
    const card = $("card");
    if (card.hidden || !state.picked || !state.graph) return;
    const p = state.graph.lay.pos.get(state.picked);
    if (!p) return;
    const box = $("stage").getBoundingClientRect();
    const { x, y, k } = state.view;
    const w = card.offsetWidth;
    const hgt = card.offsetHeight;
    let left = x + p.x * k + p.r * k + 16;
    if (left + w > box.width - 10) left = x + p.x * k - p.r * k - 16 - w;
    let top = y + p.y * k - 24;
    top = Math.max(10, Math.min(box.height - hgt - 10, top));
    card.style.left = Math.max(10, left) + "px";
    card.style.top = top + "px";
  }

  function renderCard() {
    const card = $("card");
    clear(card);
    const n = state.picked && state.model.byId.get(state.picked);
    if (!n || !state.graph.nodeEls.has(n.id)) {
      card.hidden = true;
      return;
    }
    const m = state.model;
    const ev = evaluation();
    const through = flowsThrough(n.id, ev.open).length;
    const facts = [];
    const fact = (k, v) => v && facts.push(h("dt", { text: k }), h("dd", {}, v));
    let kind = "";
    let body = null;
    const p = n.props;
    if (n.kind === "agent") {
      kind = "Agent";
      fact("Host", p.host);
      fact("Config", p.config_file && h("code", { text: p.config_file }));
    } else if (n.kind === "server") {
      const agent = m.parent.get(n.id);
      kind = `${p.builtin ? "Built-in tools" : "MCP server"}${agent ? " on " + nameOf(agent) : ""}`;
      fact("Package", p.package && h("code", { text: p.package + (p.version ? "@" + p.version : "") }));
      fact("Transport", p.transport);
      for (const a of m.advisoriesByServer.get(n.id) || [])
        fact("Advisory", h("span", { class: "warn", text: `${a.advisory}${a.fixed_in ? ", fixed in " + a.fixed_in : ""}` }));
    } else if (n.kind === "tool") {
      const server = m.parent.get(n.id);
      const agent = server && m.parent.get(server);
      kind = `Tool on ${server ? nameOf(server) : "a server"}${agent ? ", " + nameOf(agent) : ""}`;
      if (p.description) body = h("p", { text: String(p.description).slice(0, 220) });
      const call = m.edges.find((e) => e.type === "CAN_CALL" && e.to === n.id);
      const approval = call && call.props.approval;
      fact("Approval", approval === "auto" ? h("span", { class: "warn", text: "Runs without asking" }) : approval === "ask" ? "Asks a human first" : null);
      const touch = (type, self, other) => names(m.edges.filter((e) => e.type === type && e[self] === n.id).map((e) => e[other])).join(", ");
      fact("Reads", touch("READ_BY", "to", "from"));
      fact("Writes", touch("WRITES_TO", "from", "to"));
      fact("Sends to", touch("SENDS_TO", "from", "to"));
      const basis = { kb: "Knowledge base", declared: "Declared in the config", introspected: "Read from the server", inferred: "Inferred by similarity search" }[p.basis];
      fact("Classified", basis && basis + (p.basis === "inferred" && p.confidence ? ` (${Math.round(p.confidence * 100)}%)` : ""));
    } else {
      kind = ["Resource", p.trust, p.sensitivity, p.boundary].filter(Boolean).join(", ");
      if (p.why) body = h("p", { text: p.why });
    }
    fact("Open flows", String(through) + " of " + ev.open.length);
    add(card, h("h3", { text: n.name }), h("div", { class: "kind", text: kind }), body, h("dl", { class: "facts" }, facts));
    if (n.kind === "tool" || n.kind === "server") {
      card.append(h("div", { class: "card-actions" }, modeControl(n.id, n.name)));
    }
    card.hidden = false;
    placeCard();
  }

  // ---- header ---------------------------------------------------------------------------
  function renderHeader() {
    const m = state.model;
    const ev = evaluation();
    const when = m.report.generated_at ? new Date(m.report.generated_at) : null;
    const stamp = when && !isNaN(when) ? ", " + when.toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" }) : "";
    $("dataset").textContent = state.sourceLabel + (m.report.stub ? " (stand-in data)" : "") + stamp;

    $("tally-open").textContent = ev.open.length;
    $("tally-label").textContent = ev.open.length === 1 ? "open flow" : "open flows";
    $("tally-open").classList.toggle("clear", ev.total > 0 && ev.open.length === 0);
    $("tally-fill-ungated").style.width = ev.total ? (100 * ev.ungated) / ev.total + "%" : "0%";
    $("tally-fill-gated").style.width = ev.total ? (100 * ev.gated.size) / ev.total + "%" : "0%";
    let sub;
    if (!ev.total) sub = "No agent here has all three legs";
    else if (!state.off.size) {
      const by = {};
      for (const f of ev.open) {
        const sev = ev.gated.has(f.id) && !f.gated ? "medium" : f.severity;
        by[sev] = (by[sev] || 0) + 1;
      }
      sub = ["critical", "high", "medium", "low"].filter((k) => by[k]).map((k) => `${by[k]} ${k}`).join(", ");
    } else {
      const offNames = names([...state.off]);
      const how = offNames.length > 2 ? plural(offNames.length, "change") : "turning off " + list(offNames);
      sub = ev.open.length ? `${ev.cut.length} of ${ev.total} removed by ${how}` : `All ${ev.total} removed by ${how}`;
    }
    $("tally-sub").textContent = sub;

    $("tally-ungated").textContent = ev.ungated;
    $("tally-ungated").classList.toggle("clear", ev.ungated === 0);
    $("tally-ungated").classList.toggle("hot", ev.ungated > 0);
    $("tally-ungated-label").textContent = ev.ungated === 1 ? "runs with no approval" : "run with no approval";
    let sub2 = "";
    if (ev.ungated === ev.ungatedTotal) sub2 = ev.ungated ? "Nothing asks a human" : "Every exit asks a human first";
    else if (state.ask.size) sub2 = `Was ${ev.ungatedTotal}. ${list(names([...state.ask]))} now ${state.ask.size === 1 ? "asks" : "ask"} first`;
    else sub2 = `Was ${ev.ungatedTotal}`;
    $("tally-ungated-sub").textContent = sub2;
  }

  // ---- flow list -------------------------------------------------------------------------
  function pips(severity) {
    const n = { critical: 3, high: 2, medium: 1, low: 0 }[severity];
    return h("span", { class: "pips", "aria-hidden": "true" }, [0, 1, 2].map((i) => h("i", { class: i < (n === undefined ? 1 : n) ? "on" : "" })));
  }

  function renderFlows() {
    const m = state.model;
    const ev = evaluation();
    const cutBy = new Map(ev.cut.map((c) => [c.flow.id, c.by]));

    const agents = [];
    for (const f of m.flows) for (const a of [f.entryAgent, f.agent, f.sinkAgent]) if (a.id && !agents.some((x) => x.id === a.id)) agents.push(a);
    const filter = $("agent-filter");
    clear(filter);
    if (agents.length > 1) {
      const chip = (id, text) => h("button", { type: "button", "aria-pressed": String(state.agent === id), text, onclick: () => { state.agent = id; state.selected = null; renderAll(); refocus(true); } });
      add(filter, chip(null, "All agents"), agents.map((a) => chip(a.id, a.name || a.id)));
    }

    const shown = m.flows.filter(inFilter);
    $("flow-count").textContent = ev.cut.length ? `${shown.filter((f) => !cutBy.has(f.id)).length} open, ${shown.filter((f) => cutBy.has(f.id)).length} cut` : String(shown.length);
    const listEl = $("flow-list");
    clear(listEl);
    if (!shown.length)
      listEl.append(h("li", { class: "hint", text: m.flows.length ? "No flow runs through this agent." : "No flows. No agent in this estate can read untrusted content, read private data and send data out." }));
    for (const f of shown) {
      const cut = cutBy.has(f.id);
      const gate = ev.gated.get(f.id);
      const chainAgents = [f.entryAgent, f.agent, f.sinkAgent].filter((a, i, all) => a.id && all.findIndex((x) => x.id === a.id) === i);
      const who = chainAgents.map((a) => a.name || a.id).join(" to ");
      const short = (ids) => (ids.length ? nameOf(ids[0]) + (ids.length > 1 ? ` +${ids.length - 1}` : "") : "");
      const row = (cls, leg) => [h("i", { class: cls }), h("span", { text: short(leg.resources) || leg.serverName })];
      const sev = gate !== undefined && !f.gated ? "medium" : f.severity;
      listEl.append(
        h("li", {},
          h("button", { type: "button", class: "flow" + (cut ? " is-cut" : "") + (gate ? " is-gated" : ""), "aria-current": String(state.selected === f.id), onclick: () => select(f.id) },
            h("div", { class: "flow-top" },
              h("span", { class: "sev" }, pips(sev), sev),
              f.isNew && h("span", { class: "tag", text: "new" }),
              f.gateLost && h("span", { class: "tag warn-tag", text: "gate lost" }),
              h("span", { class: "who", text: who }),
            ),
            h("div", { class: "chain" }, row("in", f.legs.source), row("data", f.legs.target), row("out", f.legs.sink)),
            h("div", { class: "cut-note", text: cut ? (cutBy.get(f.id) ? `Cut by turning off ${nameOf(cutBy.get(f.id))}` : "No longer completes after this change") : gate ? `Now asks a human first (${nameOf(gate)})` : "" }),
          ),
        ),
      );
    }
    const current = listEl.querySelector('[aria-current="true"]');
    if (current && current.scrollIntoView) current.scrollIntoView({ block: "nearest" });
  }

  // ---- detail ------------------------------------------------------------------------------
  function legTarget(leg) {
    return leg.toolIds.length === 1 ? leg.toolIds[0] : leg.server;
  }

  // One control for a tool or a server: leave it on, make it ask first, or turn it off.
  function modeControl(id, label) {
    const mode = modeOf(id);
    const opt = (value, text) => h("button", { type: "button", "aria-pressed": String(mode === value), class: "m-" + value, text, onclick: (ev) => { ev.stopPropagation(); setMode(id, value); } });
    return h("div", { class: "mode", role: "group", "aria-label": label }, opt("on", "On"), opt("ask", "Ask first"), opt("off", "Off"));
  }

  function step(n, cls, title, body, extra, target) {
    const isOff = target && (state.off.has(target) || state.off.has(state.model.parent.get(target)));
    return h("li", { class: `step ${cls}${isOff ? " is-off" : ""}` },
      h("div", { class: "num", text: String(n) }),
      h("div", {},
        h("h3", { text: title }),
        h("p", {}, body),
        extra,
        target && h("div", { class: "step-control" }, h("code", { text: nameOf(target) }), modeControl(target, nameOf(target))),
      ),
    );
  }
  const code = (t) => h("code", { text: t });
  function codes(items) {
    const shown = items.slice(0, 3);
    const out = [];
    shown.forEach((t, i) => {
      if (i) out.push(i === shown.length - 1 && items.length <= 3 ? " or " : ", ");
      out.push(code(t));
    });
    if (items.length > 3) out.push(` and ${items.length - 3} more`);
    return out;
  }
  function some(ids) {
    const all = names(ids);
    return all.length > 3 ? all.slice(0, 3).join(", ") + ` and ${all.length - 3} more` : list(all);
  }

  function renderDetail() {
    const el = $("detail");
    clear(el);
    const m = state.model;
    const ev = evaluation();
    const f = state.selected && m.flows.find((x) => x.id === state.selected);
    if (!f) return renderOverview(el, ev);

    const cut = ev.cut.find((c) => c.flow === f);
    const gate = ev.gated.get(f.id);
    const src = f.legs.source, tgt = f.legs.target, snk = f.legs.sink;
    const entry = f.entryAgent.name || f.entryAgent.id;
    const agent = f.agent.name || f.agent.id;
    const sender = f.sinkAgent.name || f.sinkAgent.id || agent;
    let n = 0;
    const relayStep = (r) =>
      step(++n, r.carries === "data" ? "private" : "relay", r.carries === "data" ? "The data is handed to another agent" : "It crosses to another agent",
        [`${nameOf(r.from)} can write to ${nameOf(r.via)}`, r.writers && r.writers.length ? [" with ", codes(r.writers)] : "", `. ${nameOf(r.to)} reads it`, r.readers && r.readers.length ? [" with ", codes(r.readers)] : "", "."],
        r.approval === "auto" && h("p", { class: "approval auto", text: "No approval on the hand-over." }));
    const steps = [
      step(++n, "untrusted", "Untrusted content gets in",
        [`${entry} reads ${some(src.resources)} with `, codes(src.tools), ` on the ${src.serverName} server.`], null, legTarget(src)),
    ];
    for (const r of f.relay.filter((x) => x.carries !== "data")) steps.push(relayStep(r));
    const others = f.targets.slice(1).map((t) => t.serverName);
    steps.push(
      step(++n, "private", "Private data is in reach",
        [`${agent} can read ${some(tgt.resources)} with `, codes(f.targets[0].tools), ` on the ${f.targets[0].serverName} server`, others.length ? `, and through ${list(others)} as well.` : "."],
        null, f.targets.length === 1 ? legTarget(f.targets[0]) : null));
    for (const r of f.relay.filter((x) => x.carries === "data")) steps.push(relayStep(r));
    const asked = gate !== undefined && !f.gated;
    steps.push(
      step(++n, "exfil", "There is a way out",
        [sender !== agent ? `${sender}: ` : "", codes(snk.tools), ` on the ${snk.serverName} server can send to ${some(snk.resources)}.`],
        h("p", { class: "approval " + (asked ? "ok" : f.gated ? "" : "auto"), text: asked ? "With this change a human has to approve each of these calls." : f.gated ? "A human has to approve each of these calls." : "These calls run without asking anyone." }),
        legTarget(snk)),
    );

    const notes = [];
    if (f.toolPaths > 1) notes.push(h("div", { text: `Stands for ${f.toolPaths} tool-level paths. The graph shows one of them.` }));
    if (f.confidence < 1) notes.push(h("div", { text: `One leg is inferred from a tool description (confidence ${Math.round(f.confidence * 100)}%).` }));
    if (f.gateLost) notes.push(h("div", { class: "warn", text: "At the last scan this exit still asked for approval." }));
    for (const r of f.resembles) {
      const url = safeUrl(r.url);
      notes.push(h("div", {}, "Same shape as a real incident: ", url ? h("a", { href: url, target: "_blank", rel: "noopener noreferrer", text: r.title || r.id }) : r.title || r.id));
    }
    for (const id of f.advisories) {
      const a = m.advisories.find((x) => x.advisory === id);
      const url = a && safeUrl(a.url);
      notes.push(h("div", { class: "warn" }, "Known vulnerability on this flow: ", url ? h("a", { href: url, target: "_blank", rel: "noopener noreferrer", text: id }) : id, a ? ` in ${a.package} ${a.version || ""}` : ""));
    }

    add(el,
      h("button", { type: "button", class: "link back", text: "All flows", onclick: () => select(null) }),
      h("div", { class: "meta" }, h("span", { class: "sev" }, pips(f.severity), f.severity), h("span", { text: `risk ${f.risk}` }), h("code", { text: f.id })),
      h("h2", { class: (f.summary || "").length > 170 ? "long" : "", text: f.summary || `${some(src.resources)} can reach ${some(tgt.resources)} and leave through ${some(snk.resources)}.` }),
      cut && h("div", { class: "banner", text: cut.by ? `Cut. With ${nameOf(cut.by)} off, this flow no longer completes.` : "Cut. After this change the flow no longer completes." }),
      !cut && asked && h("div", { class: "banner", text: `Gated. ${nameOf(gate)} now asks a human before the data can leave.` }),
      h("ol", { class: "steps" }, steps),
      h("div", { class: "notes" }, notes),
      h("div", { class: "detail-actions" }, h("button", { type: "button", class: "ghost", text: "Show the Cypher that found this", onclick: () => openCypher(["flows", "detect", "tool_paths"]) })),
    );
  }

  function renderOverview(el, ev) {
    const m = state.model;
    const sum = m.summary;
    const count = (kind) => m.nodes.filter((n) => n.kind === kind).length;
    const total = ev.total;
    const headline = !total
      ? "No agent here can read untrusted content, read private data and send data out."
      : !ev.open.length
        ? "With these changes no flow completes any more."
        : `${plural(ev.open.length, "way")} for content you do not control to reach private data and leave with it.`;
    const fact = (n, label) => h("div", { class: "fact" }, h("b", { text: String(n) }), h("span", { text: label }));
    const wrap = h("div", { class: "overview" },
      h("p", { class: "big", text: headline }),
      h("p", { class: "lede", text: total ? "Pick a flow on the left to see each leg and the tool that makes it possible." : "" }),
      h("div", { class: "facts-row" },
        fact(sum.agents || count("agent"), "agents"), fact(sum.servers || count("server"), "servers"),
        fact(sum.tools || count("tool"), "tools"), fact(sum.tool_paths || total, "tool paths")),
    );
    const diff = diffLine(m);
    if (diff) wrap.append(h("h3", { text: "Since the last scan" }), diff);
    wrap.append(h("h3", { text: "Open flows by agent" }));
    for (const a of m.nodes.filter((n) => n.kind === "agent")) {
      const open = ev.open.filter((f) => [f.agent.id, f.entryAgent.id, f.sinkAgent.id].includes(a.id)).length;
      wrap.append(
        h("button", { type: "button", class: "agent-row", onclick: () => { state.agent = state.agent === a.id ? null : a.id; renderAll(); } },
          h("span", {}, h("b", { text: a.name }), a.props.config_file && h("small", { text: a.props.config_file })),
          h("span", { class: "n" + (open ? "" : " safe"), text: open ? String(open) : "none" })),
      );
    }
    if (m.advisories.length) {
      wrap.append(h("h3", { text: "Known vulnerabilities in installed servers" }));
      for (const a of m.advisories) {
        const url = safeUrl(a.url);
        wrap.append(h("div", { class: "advisory" },
          h("span", { class: "warn" }, url ? h("a", { href: url, target: "_blank", rel: "noopener noreferrer", text: a.advisory }) : a.advisory), ` ${a.title || ""}`,
          h("small", { text: `${a.package || ""} ${a.version || ""} on ${nameOf(a.server)}${a.fixed_in ? ". Fixed in " + a.fixed_in : ""}` })));
      }
    }
    el.append(wrap);
  }

  function diffLine(m) {
    const d = m.report.new_since_last_scan || {};
    const scans = Array.isArray(m.report.scans) ? m.report.scans : [];
    const parts = [];
    const n = (key) => (Array.isArray(d[key]) ? d[key].length : 0);
    if (n("servers")) parts.push(`${plural(n("servers"), "new server")} (${names(d.servers).join(", ")})`);
    if (n("flows")) parts.push(plural(n("flows"), "new flow"));
    if (n("gate_lost")) parts.push(`${plural(n("gate_lost"), "flow")} lost ${n("gate_lost") === 1 ? "its" : "their"} approval gate`);
    if (n("closed_flows")) parts.push(`${plural(n("closed_flows"), "flow")} closed`);
    if (!parts.length || scans.length < 2) return null;
    const day = (at) => {
      const t = new Date(at);
      return isNaN(t) ? String(at || "") : t.toLocaleDateString("en-GB", { day: "numeric", month: "short" });
    };
    const box = h("div", { class: "diff" }, h("p", { class: "warn", text: parts.join(", ") + "." }));
    for (const sc of scans.slice(-2))
      box.append(h("div", { class: "scan" }, h("b", { text: day(sc.at) }), h("span", { text: `${plural(sc.flows || 0, "flow")}, ${sc.not_gated || 0} with no approval` })));
    box.append(h("button", { type: "button", class: "link", text: "Show the Cypher", onclick: () => openCypher(["diff", "scans"]) }));
    return box;
  }

  // ---- what-if ------------------------------------------------------------------------------
  function renderCuts() {
    const m = state.model;
    const ev = evaluation();

    // The plan the engine worked out.
    const plan = L.fixPlan(m);
    const planEl = $("plan");
    clear(planEl);
    const applied = (st) => modeOf(st.id) === st.action;
    plan.forEach((st, i) => {
      const server = st.kind === "tool" ? m.parent.get(st.id) : st.id;
      const agent = server && m.parent.get(server);
      const verb = st.action === "ask" ? "Ask first on" : "Turn off";
      planEl.append(
        h("li", { class: "plan-step" + (applied(st) ? " done" : "") },
          h("span", { class: "tick", text: applied(st) ? "✓" : String(i + 1) }),
          h("span", {},
            h("b", {}, `${verb} `, h("code", { text: nameOf(st.id) }), agent ? ` in ${nameOf(agent)}` : ""),
            h("small", { title: st.detail, text: `${st.action === "ask" ? "Gates" : "Breaks"} ${plural(st.breaks, "flow")}. ${st.detail}` })),
        ),
      );
    });
    const allApplied = plan.length > 0 && plan.every(applied);
    $("plan-note").textContent = !plan.length
      ? "No flow is left without an approval gate."
      : allApplied && plan.every((st) => st.verified)
        ? "Checked by running the detection again on the changed estate."
        : "";
    $("apply-fix").disabled = state.applying || !plan.length || allApplied;
    $("apply-fix").textContent = allApplied ? "Smallest fix applied" : "Apply the smallest fix";
    $("reset").disabled = (!state.off.size && !state.ask.size) || state.applying;

    // Everything else you could change by hand.
    const rows = L.cutPoints(m, what(), state.remote);
    for (const id of new Set([...state.off, ...state.ask]))
      if (!rows.some((r) => r.id === id)) {
        const n = m.byId.get(id);
        const parts = id.split("/");
        rows.push({ id, kind: n ? n.kind : "tool", name: nameOf(id), server: n && n.kind === "tool" ? parts[parts.length - 2] : "", agent: parts[0], breaks: 0, removes: 0, state: modeOf(id) });
      }
    const listEl = $("cut-list");
    clear(listEl);
    for (const r of rows) {
      const where = `${r.kind}${r.kind === "tool" && r.server ? " on " + r.server : ""}${r.agent ? ", " + nameOf(r.agent) : ""}`;
      const effect = r.state === "off" ? "Off" : r.state === "ask" ? "Asks a human first" : `Off would cut ${r.removes} of ${ev.open.length}`;
      listEl.append(
        h("li", { class: "cut is-" + r.state },
          h("span", { class: "cut-text" }, h("span", { class: "name", text: r.name }), h("span", { class: "where", text: where }), h("span", { class: "effect", text: effect })),
          modeControl(r.id, r.name),
        ),
      );
    }
  }

  function applyFix() {
    const steps = L.fixPlan(state.model).filter((st) => modeOf(st.id) !== st.action);
    if (!steps.length) return;
    state.applying = true;
    state.selected = null;
    state.picked = null;
    refocus(true);
    const next = () => {
      const st = steps.shift();
      if (st) setMode(st.id, st.action);
      if (steps.length) setTimeout(next, reduceMotion ? 0 : 1100);
      else {
        state.applying = false;
        renderAll();
      }
    };
    next();
  }

  // ---- Cypher dialog ---------------------------------------------------------------------------
  const KEYWORDS = /(\/\/[^\n]*)|('(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")|(:[A-Z][A-Za-z_]*)|\b(MATCH|OPTIONAL|WHERE|RETURN|WITH|AS|AND|OR|NOT|IN|ORDER|BY|LIMIT|UNWIND|CALL|YIELD|DISTINCT|COLLECT|COUNT|EXISTS|DESC|ASC|CASE|WHEN|THEN|ELSE|END|SEARCH|SCORE|UNION|SKIP|IS|NULL|SET|MERGE|CREATE|SHORTEST|ANY|ALL)\b/g;
  function highlight(pre, text) {
    clear(pre);
    let last = 0;
    for (const mt of text.matchAll(KEYWORDS)) {
      if (mt.index > last) pre.append(text.slice(last, mt.index));
      pre.append(h("span", { class: mt[1] ? "cm" : mt[2] ? "st" : mt[3] ? "lb" : "kw", text: mt[0] }));
      last = mt.index + mt[0].length;
    }
    pre.append(text.slice(last));
  }

  function openCypher(prefer) {
    let q = null;
    for (const name of prefer || []) q = q || state.queries.find((x) => x.name === name);
    q = q || state.queries[0];
    showQuery(q);
    const dlg = $("cypher-dialog");
    if (!dlg.open) dlg.showModal();
  }

  function showQuery(q) {
    const tabs = $("query-tabs");
    clear(tabs);
    if (state.queries.length > 1)
      for (const x of state.queries)
        tabs.append(h("button", { type: "button", role: "tab", "aria-selected": String(x === q), text: x.name, onclick: () => showQuery(x) }));
    $("query-question").textContent = q.question || "";
    highlight($("query-code"), q.cypher || "");
    const rows = $("query-rows");
    clear(rows);
    if (!state.live) {
      rows.append("Run ", h("code", { text: "python -m trifecta web" }), " to browse every named query and run it on your own graph.");
      return;
    }
    rows.textContent = "Running the query";
    getJson("api/cypher?name=" + encodeURIComponent(q.name))
      .then((r) => {
        clear(rows);
        const cols = r.columns || [];
        const data = r.rows || [];
        if (!cols.length) return;
        const cell = (v) => (v === null || v === undefined ? "" : typeof v === "object" ? JSON.stringify(v) : String(v));
        const get = (row, c, i) => (Array.isArray(row) ? row[i] : row[c]);
        rows.append(
          h("table", {},
            h("thead", {}, h("tr", {}, cols.map((c) => h("th", { text: c })))),
            h("tbody", {}, data.slice(0, 12).map((row) => h("tr", {}, cols.map((c, i) => h("td", { text: cell(get(row, c, i)) })))))),
          data.length > 12 ? h("p", { text: `First 12 of ${data.length} rows.` }) : null,
        );
      })
      .catch(() => {
        rows.textContent = "The query could not be run.";
      });
  }

  // ---- wiring ----------------------------------------------------------------------------------
  function renderAll() {
    if (!state.model) return;
    renderHeader();
    renderFlows();
    renderDetail();
    renderCuts();
    document.querySelector(".rail-right").classList.toggle("reading", !!state.selected);
    updateGraph();
    renderCard();
  }

  function readFile(file) {
    const reader = new FileReader();
    reader.onload = () => {
      try {
        state.live = false;
        state.queries = FALLBACK_QUERIES;
        load(JSON.parse(String(reader.result)), file.name);
      } catch (err) {
        fail("That file is not valid JSON.");
      }
    };
    reader.readAsText(file);
  }

  function wire() {
    wireStage();
    $("apply-fix").addEventListener("click", applyFix);
    $("reset").addEventListener("click", () => setWhat(new Set(), new Set()));
    $("cypher-cuts").addEventListener("click", () => openCypher(["chokepoints", "tool_chokepoints"]));
    $("open-cypher").addEventListener("click", () => openCypher(null));
    $("cypher-close").addEventListener("click", () => $("cypher-dialog").close());
    $("cypher-dialog").addEventListener("click", (ev) => {
      if (ev.target === ev.currentTarget) ev.currentTarget.close();
    });
    $("open-file").addEventListener("click", () => $("file-input").click());
    $("file-input").addEventListener("change", (ev) => ev.target.files[0] && readFile(ev.target.files[0]));
    const drop = $("drop");
    let depth = 0;
    window.addEventListener("dragenter", (ev) => {
      if (![...(ev.dataTransfer ? ev.dataTransfer.types : [])].includes("Files")) return;
      depth++;
      drop.hidden = false;
    });
    window.addEventListener("dragleave", () => {
      depth = Math.max(0, depth - 1);
      if (!depth) drop.hidden = true;
    });
    window.addEventListener("dragover", (ev) => ev.preventDefault());
    window.addEventListener("drop", (ev) => {
      ev.preventDefault();
      depth = 0;
      drop.hidden = true;
      const file = ev.dataTransfer && ev.dataTransfer.files[0];
      if (file) readFile(file);
    });
    window.addEventListener("keydown", (ev) => {
      if (ev.key !== "Escape" || $("cypher-dialog").open) return;
      if (state.picked) {
        state.picked = null;
        renderAll();
      } else if (state.selected) select(null);
    });
  }

  wire();
  boot();
})();
