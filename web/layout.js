// Deterministic force layout with three bands. Resources outside your control sit along
// the top, private data along the bottom, agents in a row between them. Every flow then
// reads the same way: down from the outside, through an agent to the data, and back out.
(function (root) {
  "use strict";

  let W = 1600;
  let H = 1000;
  const BAND = 150;
  const RADIUS = { agent: 27, server: 15, tool: 10, resource: 19, other: 8 };
  const REST = { "agent-server": 150, "server-tool": 92, default: 190 };

  function rng(seed) {
    let s = seed >>> 0;
    return function () {
      s = (s + 0x6d2b79f5) >>> 0;
      let t = Math.imul(s ^ (s >>> 15), 1 | s);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }

  // Where a resource belongs: "outside", "private" or "inside".
  function zoneOf(node) {
    const r = node.roles;
    if (r.has("external") || (r.has("untrusted") && !r.has("private"))) return "outside";
    if (r.has("private")) return "private";
    return "inside";
  }

  function layout(model, nodes, edges, size) {
    W = (size && size.width) || 1600;
    H = (size && size.height) || 1000;
    const rand = rng(11);
    const pos = new Map();
    const anchor = new Map();
    const agents = nodes.filter((n) => n.kind === "agent");
    agents.forEach((a, i) => {
      const inset = W * 0.19;
      const x = agents.length === 1 ? W / 2 : inset + (i * (W - 2 * inset)) / (agents.length - 1);
      anchor.set(a.id, { x, y: H / 2 - 10, sx: 0.1, sy: 0.14 });
    });
    for (const n of nodes) {
      if (n.kind !== "resource") continue;
      const zone = zoneOf(n);
      if (zone === "outside") {
        const x = n.roles.has("untrusted") && n.roles.has("external") ? W / 2 : n.roles.has("untrusted") ? W * 0.28 : W * 0.72;
        anchor.set(n.id, { x, y: 80, sx: 0.004, sy: 0.3 });
      } else if (zone === "private") anchor.set(n.id, { x: W / 2, y: H - 80, sx: 0.002, sy: 0.3 });
    }

    const ownerAnchor = (id) => {
      let cur = id;
      for (let i = 0; i < 3 && cur; i++) {
        if (anchor.has(cur)) return anchor.get(cur);
        cur = model.parent.get(cur);
      }
      return null;
    };
    for (const n of nodes) {
      const a = anchor.get(n.id) || ownerAnchor(n.id) || { x: W / 2, y: H / 2 };
      pos.set(n.id, { x: a.x + (rand() - 0.5) * 220, y: a.y + (rand() - 0.5) * 220, vx: 0, vy: 0 });
    }

    const list = nodes.map((n) => ({
      n, p: pos.get(n.id), r: RADIUS[n.kind] || 9,
      band: n.kind === "resource" && anchor.has(n.id) ? zoneOf(n) : "",
    }));
    const springs = [];
    for (const e of edges) {
      const a = pos.get(e.from);
      const b = pos.get(e.to);
      if (!a || !b) continue;
      const ka = model.byId.get(e.from).kind;
      const kb = model.byId.get(e.to).kind;
      const k2 = [ka, kb].sort().join("-");
      const loose = ka === "resource" || kb === "resource";
      springs.push({ a, b, rest: REST[k2] || REST.default, k: loose ? 0.014 : 0.1 });
    }

    const steps = 600;
    for (let step = 0; step < steps; step++) {
      const heat = 1 - step / steps;
      for (let i = 0; i < list.length; i++) {
        for (let j = i + 1; j < list.length; j++) {
          const A = list[i];
          const B = list[j];
          let dx = B.p.x - A.p.x;
          let dy = B.p.y - A.p.y;
          let d2 = dx * dx + dy * dy;
          if (d2 < 1) {
            dx = rand() - 0.5;
            dy = rand() - 0.5;
            d2 = 1;
          }
          const d = Math.sqrt(d2);
          let f = 6400 / d2;
          // Labels sit under nodes and run wide, so keep extra room sideways.
          const sameBand = A.band && A.band === B.band;
          const min = sameBand ? 190 : A.r + B.r + 58;
          if (d < min) f += (min - d) * (sameBand ? 0.9 : 0.4);
          const fx = (dx / d) * f * 1.25;
          const fy = sameBand ? 0 : (dy / d) * f; // neighbours in a band spread sideways only
          A.p.vx -= fx;
          A.p.vy -= fy;
          B.p.vx += fx;
          B.p.vy += fy;
        }
      }
      for (const s of springs) {
        const dx = s.b.x - s.a.x;
        const dy = s.b.y - s.a.y;
        const d = Math.sqrt(dx * dx + dy * dy) || 1;
        const f = (d - s.rest) * s.k;
        s.a.vx += (dx / d) * f;
        s.a.vy += (dy / d) * f;
        s.b.vx -= (dx / d) * f;
        s.b.vy -= (dy / d) * f;
      }
      for (const { n, p } of list) {
        const a = anchor.get(n.id);
        if (a) {
          p.vx += (a.x - p.x) * a.sx;
          p.vy += (a.y - p.y) * a.sy;
        } else {
          p.vx += (W / 2 - p.x) * 0.001;
          p.vy += (H / 2 - p.y) * 0.004;
        }
        const max = 42 * heat + 2;
        p.vx = Math.max(-max, Math.min(max, p.vx));
        p.vy = Math.max(-max, Math.min(max, p.vy));
        p.x += p.vx;
        p.y += p.vy;
        p.vx *= 0.55;
        p.vy *= 0.55;
        const inBand = anchor.has(n.id) && n.kind === "resource";
        p.x = Math.max(70, Math.min(W - 70, p.x));
        p.y = inBand ? Math.max(50, Math.min(H - 50, p.y)) : Math.max(BAND + 40, Math.min(H - BAND - 50, p.y));
      }
    }
    const out = new Map();
    for (const { n, p, r } of list) out.set(n.id, { x: p.x, y: p.y, r });
    return { pos: out, width: W, height: H, band: BAND };
  }

  root.TrifectaLayout = { layout, zoneOf, RADIUS };
  if (typeof module !== "undefined" && module.exports) module.exports = root.TrifectaLayout;
})(typeof globalThis !== "undefined" ? globalThis : this);
