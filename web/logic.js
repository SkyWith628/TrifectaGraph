// Pure data logic for the TrifectaGraph UI: reading the report JSON (see SCHEMA.md,
// "Output: the report JSON"), working out which flows survive when tools or servers
// are turned off, and turning a flow's path into drawable, coloured segments.
// No DOM here, so it runs under `node --test` as well as in the browser.
(function (root) {
  "use strict";

  // The three legs of the trifecta, plus the hop between agents.
  const LEGS = ["untrusted", "relay", "private", "exfil"];
  const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };

  const KIND_BY_LABEL = { agent: "agent", server: "server", mcpserver: "server", tool: "tool", resource: "resource" };

  function kindOf(n) {
    const labels = [].concat(n.labels || [], n.label || []);
    for (const l of labels) {
      const k = KIND_BY_LABEL[String(l).toLowerCase()];
      if (k) return k;
    }
    return "other";
  }

  function normalize(report) {
    if (!report || typeof report !== "object") throw new Error("The report is not a JSON object.");
    const g = report.graph;
    if (!g || !Array.isArray(g.nodes) || !g.nodes.length)
      throw new Error('The report has no "graph.nodes". Expected the output of `python -m trifecta scan --json`.');

    const nodes = [];
    const byId = new Map();
    for (const raw of g.nodes) {
      const props = Object.assign({}, raw.properties || {}, raw);
      const id = String(props.id);
      const node = { id, kind: kindOf(props), name: String(props.name || id), props, roles: new Set() };
      nodes.push(node);
      byId.set(id, node);
    }

    const edges = [];
    const pair = new Map();
    (g.edges || g.relationships || []).forEach((e, i) => {
      const from = String(e.from !== undefined ? e.from : e.start !== undefined ? e.start : e.source);
      const to = String(e.to !== undefined ? e.to : e.end !== undefined ? e.end : e.target);
      if (!byId.has(from) || !byId.has(to)) return;
      const edge = { id: `e${i}`, from, to, type: String(e.type || ""), props: e };
      edges.push(edge);
      pair.set(key(from, to, edge.type), edge);
    });

    // Who owns what: server -> agent, tool -> server.
    const parent = new Map();
    for (const e of edges) if (e.type === "USES" || e.type === "EXPOSES") parent.set(e.to, e.from);
    for (const n of nodes) {
      if (parent.has(n.id)) continue;
      const cut = n.id.lastIndexOf("/");
      if ((n.kind === "tool" || n.kind === "server") && cut > 0 && byId.has(n.id.slice(0, cut))) parent.set(n.id, n.id.slice(0, cut));
    }

    // What a resource is in the story. Read from its properties, topped up from flow paths.
    for (const n of nodes) {
      if (n.kind !== "resource") continue;
      if (n.props.trust === "untrusted") n.roles.add("untrusted");
      if (n.props.sensitivity === "private" || n.props.sensitivity === "secret") n.roles.add("private");
      if (n.props.boundary === "external") n.roles.add("external");
    }

    const model = { report, nodes, byId, edges, pair, parent, flows: [], summary: report.summary || {} };
    const fresh = new Set((report.new_since_last_scan && report.new_since_last_scan.flows) || []);
    const gateLost = new Set((report.new_since_last_scan && report.new_since_last_scan.gate_lost) || []);
    model.flows = (report.flows || []).map((f, i) => normalizeFlow(model, f, i, fresh, gateLost));
    model.flows.sort((a, b) => b.risk - a.risk || (SEVERITY_ORDER[a.severity] || 9) - (SEVERITY_ORDER[b.severity] || 9));
    model.advisories = report.advisories || [];
    model.advisoriesByServer = new Map();
    for (const a of model.advisories) {
      if (!model.advisoriesByServer.has(a.server)) model.advisoriesByServer.set(a.server, []);
      model.advisoriesByServer.get(a.server).push(a);
    }
    return model;
  }

  function key(a, b, type) {
    return a + "\u0000" + b + "\u0000" + type;
  }

  function normLeg(leg) {
    leg = leg || {};
    const server = leg.server !== undefined ? String(leg.server) : "";
    const tools = (leg.tools || []).map(String);
    return {
      server,
      serverName: leg.server_name || server.split("/").pop(),
      tools,
      toolIds: tools.map((t) => (server ? server + "/" + t : t)),
      resources: (leg.resources || []).map(String),
      approval: leg.approval || "",
    };
  }

  function normalizeFlow(model, f, index, fresh, gateLost) {
    const flow = {
      id: String(f.id || `F-${index + 1}`),
      severity: String(f.severity || "medium").toLowerCase(),
      risk: Number(f.risk) || 0,
      gated: !!f.gated,
      hops: Number(f.hops) || (f.relay ? f.relay.length : 0),
      entryAgent: f.entry_agent || f.agent || {},
      agent: f.agent || f.entry_agent || {},
      relay: f.relay || [],
      sinkAgent: f.sink_agent || f.agent || f.entry_agent || {},
      legs: { source: normLeg(f.source), target: normLeg(f.target), sink: normLeg(f.sink) },
      // Every server the private data can be read through. One is enough for the flow.
      targets: (Array.isArray(f.targets) && f.targets.length ? f.targets : [f.target]).map(normLeg),
      confidence: f.confidence === undefined ? 1 : Number(f.confidence),
      toolPaths: Number(f.tool_paths) || 0,
      advisories: f.advisories || [],
      resembles: f.resembles || [],
      summary: f.summary || "",
      isNew: fresh.has(String(f.id)),
      gateLost: gateLost.has(String(f.id)),
    };
    const p = f.path || { nodes: [], edges: [] };
    const roles = new Map();
    const order = new Map();
    (p.nodes || []).forEach((n, i) => {
      const id = String(n.id);
      if (!roles.has(id)) roles.set(id, new Set());
      for (const r of [].concat(n.role || n.roles || [])) roles.get(id).add(String(r));
      if (!order.has(id)) order.set(id, i);
      const known = model.byId.get(id);
      if (known && known.kind === "resource") {
        if (roles.get(id).has("untrusted")) known.roles.add("untrusted");
        if (roles.get(id).has("private")) known.roles.add("private");
        if (roles.get(id).has("external")) known.roles.add("external");
      }
    });
    flow.pathRoles = roles;
    flow.segments = buildSegments(model, flow, p.edges || [], roles, order);
    flow.nodeSet = new Set();
    for (const s of flow.segments) {
      flow.nodeSet.add(s.a);
      flow.nodeSet.add(s.b);
    }
    for (const id of roles.keys()) if (model.byId.has(id)) flow.nodeSet.add(id);
    return flow;
  }

  // Which leg(s) a path edge belongs to, and which way the information moves along it.
  function classify(edge, roles) {
    const ra = roles.get(edge.from) || new Set();
    const rb = roles.get(edge.to) || new Set();
    const out = [];
    const type = edge.type;
    if (type === "CAN_RELAY_TO") return [{ leg: edge.carries === "data" ? "private" : "relay", a: edge.from, b: edge.to }];
    if (type === "SENDS_TO") return [{ leg: "exfil", a: edge.from, b: edge.to }];
    if (type === "WRITES_TO") return [{ leg: "relay", a: edge.from, b: edge.to }];
    if (type === "READ_BY") {
      if (ra.has("untrusted") && rb.has("source_tool")) out.push({ leg: "untrusted", a: edge.from, b: edge.to });
      if (ra.has("private") && rb.has("private_tool")) out.push({ leg: "private", a: edge.from, b: edge.to });
      if (ra.has("relay_resource")) out.push({ leg: "relay", a: edge.from, b: edge.to });
      if (!out.length) out.push({ leg: ra.has("private") ? "private" : "untrusted", a: edge.from, b: edge.to });
      return out;
    }
    // CAN_CALL and anything else between an agent and a tool: the tool's role decides.
    const toolEnd = rb.has("agent") && !ra.has("agent") ? "from" : "to";
    const tool = edge[toolEnd];
    const agent = toolEnd === "to" ? edge.from : edge.to;
    const tr = roles.get(tool) || new Set();
    if (tr.has("source_tool")) out.push({ leg: "untrusted", a: tool, b: agent });
    if (tr.has("private_tool")) out.push({ leg: "private", a: tool, b: agent });
    if (tr.has("sink_tool")) out.push({ leg: "exfil", a: agent, b: tool });
    if (tr.has("relay_resource")) out.push({ leg: "relay", a: edge.from, b: edge.to });
    if (!out.length) out.push({ leg: "untrusted", a: edge.from, b: edge.to });
    return out;
  }

  function buildSegments(model, flow, pathEdges, roles, order) {
    const segments = [];
    const seen = new Set();
    const push = (leg, a, b) => {
      if (!model.byId.has(a) || !model.byId.has(b) || a === b) return;
      const k = leg + "\u0000" + a + "\u0000" + b;
      if (seen.has(k)) return;
      seen.add(k);
      segments.push({ leg, a, b });
    };
    for (const raw of pathEdges) {
      const edge = { from: String(raw.from), to: String(raw.to), type: String(raw.type || ""), via: raw.via };
      if (edge.type === "CAN_RELAY_TO") {
        const hop = flow.relay.find((r) => String(r.from) === edge.from && String(r.to) === edge.to && (!edge.via || String(r.via) === String(edge.via)));
        edge.hop = hop || flow.relay[0] || null;
        edge.carries = edge.hop && edge.hop.carries;
        if (!edge.via && edge.hop) edge.via = edge.hop.via;
      }
      for (const c of classify(edge, roles)) {
        const ka = model.byId.get(c.a);
        const kb = model.byId.get(c.b);
        if (!ka || !kb) continue;
        // An agent calls a tool through its server: draw the hop along that structure.
        const tool = ka.kind === "tool" ? c.a : kb.kind === "tool" ? c.b : null;
        const agent = ka.kind === "agent" ? c.a : kb.kind === "agent" ? c.b : null;
        const server = tool ? model.parent.get(tool) : null;
        if (tool && agent && server && model.byId.has(server) && model.parent.get(server) === agent) {
          if (c.a === tool) {
            push(c.leg, tool, server);
            push(c.leg, server, agent);
          } else {
            push(c.leg, agent, server);
            push(c.leg, server, tool);
          }
          continue;
        }
        // One agent hands content to another through a shared resource.
        if (edge.type === "CAN_RELAY_TO") {
          const hop = edge.hop || {};
          const via = edge.via !== undefined && model.byId.has(String(edge.via)) ? String(edge.via) : null;
          if (via) {
            const writer = relayTool(model, c.a, via, hop.writers, "WRITES_TO");
            const reader = relayTool(model, c.b, via, hop.readers, "READ_BY");
            chain(push, c.leg, [c.a, writer && model.parent.get(writer), writer, via, reader, reader && model.parent.get(reader), c.b]);
            continue;
          }
        }
        push(c.leg, c.a, c.b);
      }
    }
    return segments;
  }

  function chain(push, leg, ids) {
    const list = ids.filter(Boolean);
    for (let i = 0; i + 1 < list.length; i++) push(leg, list[i], list[i + 1]);
  }

  // The tool of `agent` that writes to / reads from the shared resource, if the graph shows it.
  function relayTool(model, agent, via, names, type) {
    for (const e of model.edges) {
      if (e.type !== type) continue;
      const tool = type === "WRITES_TO" ? e.from : e.to;
      const res = type === "WRITES_TO" ? e.to : e.from;
      if (res !== via) continue;
      const server = model.parent.get(tool);
      if (!server || model.parent.get(server) !== agent) continue;
      if (!names || !names.length || names.includes(model.byId.get(tool).name)) return tool;
    }
    return null;
  }

  // A leg is gone when its server is off or every tool that could play the part is off.
  function legBroken(leg, off) {
    if (!leg.server && !leg.toolIds.length) return false;
    if (leg.server && off.has(leg.server)) return true;
    return leg.toolIds.length > 0 && leg.toolIds.every((t) => off.has(t));
  }

  function brokenBy(flow, off) {
    if (!off || !off.size) return null;
    const hit = (leg) => (leg.server && off.has(leg.server) ? leg.server : leg.toolIds.find((t) => off.has(t)));
    for (const name of ["source", "sink"]) if (legBroken(flow.legs[name], off)) return hit(flow.legs[name]);
    if (flow.targets.every((t) => legBroken(t, off))) return hit(flow.targets[flow.targets.length - 1]) || hit(flow.targets[0]);
    return null;
  }

  // "Ask first" on the exit: the flow is still there, but a human sees the call.
  function gatedBy(flow, ask) {
    if (!ask || !ask.size) return null;
    const leg = flow.legs.sink;
    if (leg.server && ask.has(leg.server)) return leg.server;
    if (leg.toolIds.length && leg.toolIds.every((t) => ask.has(t))) return leg.toolIds[0];
    return null;
  }

  // Local what-if. `what` is { off: Set, ask: Set }. When the page is served by
  // `python -m trifecta web`, the app asks /api/report?exclude=&ask= as well and passes
  // the engine's answer as `remote` (flow id -> { gated }); flows missing from it are cut.
  function evaluate(model, what, remote) {
    const off = (what && what.off) || new Set();
    const ask = (what && what.ask) || new Set();
    const open = [];
    const cut = [];
    const gated = new Map(); // flow id -> what gates it ("" when the report already said so)
    for (const f of model.flows) {
      const by = brokenBy(f, off);
      const isOpen = remote ? remote.has(f.id) : !by;
      if (!isOpen) {
        cut.push({ flow: f, by: by || [...off].find((id) => f.nodeSet.has(id)) || null });
        continue;
      }
      open.push(f);
      const asked = gatedBy(f, ask);
      const isGated = remote ? !!remote.get(f.id).gated : f.gated || !!asked;
      if (isGated) gated.set(f.id, f.gated ? "" : asked || [...ask][0] || "");
    }
    return { open, cut, gated, total: model.flows.length, ungated: open.length - gated.size, ungatedTotal: model.flows.filter((f) => !f.gated).length };
  }

  function candidateRows(model) {
    const listed = model.report.chokepoints;
    if (Array.isArray(listed) && listed.length)
      return listed.map((c) => ({
        id: String(c.id),
        kind: c.kind || (model.byId.get(String(c.id)) || {}).kind || "tool",
        name: c.name || String(c.id).split("/").pop(),
        server: c.server || "",
        agent: c.agent || "",
        action: c.action || "disable",
        breaks: Number(c.breaks) || 0,
      }));
    const one = (id) => ({ off: new Set([id]) });
    // No list in the report: every tool and server that some flow depends on.
    const rows = [];
    for (const n of model.nodes) {
      if (n.kind !== "tool" && n.kind !== "server") continue;
      const breaks = model.flows.filter((f) => brokenBy(f, one(n.id).off)).length;
      if (!breaks) continue;
      const parts = n.id.split("/");
      rows.push({ id: n.id, kind: n.kind, name: n.name, server: n.kind === "tool" ? parts[parts.length - 2] || "" : "", agent: parts[0], action: "disable", breaks });
    }
    return rows;
  }

  // Ranked cut points: `breaks` as the report counts it, `removes` among flows open right now.
  function cutPoints(model, what, remote) {
    const off = (what && what.off) || new Set();
    const ask = (what && what.ask) || new Set();
    const { open } = evaluate(model, what, remote);
    const rows = candidateRows(model).map((c) => {
      const plus = new Set(off);
      plus.add(c.id);
      return Object.assign({}, c, {
        state: off.has(c.id) ? "off" : ask.has(c.id) ? "ask" : "on",
        removes: open.filter((f) => brokenBy(f, plus)).length,
      });
    });
    rows.sort((a, b) => b.breaks - a.breaks);
    return rows;
  }

  // The report's fix plan if it has one, else a greedy cover over the cut points.
  function fixPlan(model) {
    const plan = model.report.fix_plan;
    if (Array.isArray(plan) && plan.length)
      return plan.slice().sort((a, b) => (a.step || 0) - (b.step || 0)).map((s) => ({
        id: String(s.id),
        action: s.action === "require_approval" ? "ask" : "off",
        kind: s.kind || "server",
        detail: s.detail || "",
        breaks: Number(s.breaks) || 0,
        remaining: s.remaining,
        verified: !!s.verified,
      }));
    const off = new Set();
    const steps = [];
    for (;;) {
      const best = cutPoints(model, { off }).filter((r) => r.state === "on" && r.removes > 0).sort((a, b) => b.removes - a.removes)[0];
      if (!best) return steps;
      off.add(best.id);
      steps.push({ id: best.id, action: "off", kind: best.kind, detail: "", breaks: best.removes, remaining: evaluate(model, { off }).open.length, verified: false });
    }
  }

  // Everything switched off by `off`: the ids themselves plus the tools of an off server.
  function offNodes(model, off) {
    const out = new Set(off);
    for (const n of model.nodes) if (n.kind === "tool" && off.has(model.parent.get(n.id))) out.add(n.id);
    return out;
  }

  // Nodes worth drawing by default: everything except tools and resources no flow touches.
  function relevantNodes(model) {
    const keep = new Set();
    for (const f of model.flows) {
      for (const id of f.nodeSet) keep.add(id);
      for (const leg of Object.values(f.legs).concat(f.targets)) {
        if (model.byId.has(leg.server)) keep.add(leg.server);
        for (const t of leg.toolIds) if (model.byId.has(t)) keep.add(t);
        for (const r of leg.resources) if (model.byId.has(r)) keep.add(r);
      }
    }
    for (const n of model.nodes) if (n.kind === "agent" || n.kind === "server") keep.add(n.id);
    return keep;
  }

  const api = { LEGS, normalize, evaluate, cutPoints, fixPlan, offNodes, relevantNodes, brokenBy, gatedBy };
  root.TrifectaLogic = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
