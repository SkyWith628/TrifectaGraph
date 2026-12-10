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
    model.flows = (report.flows || []).map((f, i) => normalizeFlow(model, f, i, fresh));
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

  function normalizeFlow(model, f, index, fresh) {
    const flow = {
      id: String(f.id || `F-${index + 1}`),
      severity: String(f.severity || "medium").toLowerCase(),
      risk: Number(f.risk) || 0,
      gated: !!f.gated,
      hops: Number(f.hops) || (f.relay ? f.relay.length : 0),
      entryAgent: f.entry_agent || f.agent || {},
      agent: f.agent || f.entry_agent || {},
      relay: f.relay || [],
      legs: { source: normLeg(f.source), target: normLeg(f.target), sink: normLeg(f.sink) },
      toolPaths: Number(f.tool_paths) || 0,
      advisories: f.advisories || [],
      resembles: f.resembles || [],
      summary: f.summary || "",
      isNew: fresh.has(String(f.id)),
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
    if (type === "CAN_RELAY_TO") return [{ leg: "relay", a: edge.from, b: edge.to }];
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
      const edge = { from: String(raw.from), to: String(raw.to), type: String(raw.type || "") };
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
          const hop = flow.relay.find((r) => String(r.from) === c.a && String(r.to) === c.b) || flow.relay[0];
          const via = hop && model.byId.has(String(hop.via)) ? String(hop.via) : null;
          if (via) {
            const writer = relayTool(model, c.a, via, hop.writers, "WRITES_TO");
            const reader = relayTool(model, c.b, via, hop.readers, "READ_BY");
            chain(push, "relay", [c.a, writer && model.parent.get(writer), writer, via, reader, reader && model.parent.get(reader), c.b]);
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
    if (!off.size) return null;
    for (const name of ["source", "target", "sink"]) {
      const leg = flow.legs[name];
      if (legBroken(leg, off)) return leg.server && off.has(leg.server) ? leg.server : leg.toolIds.find((t) => off.has(t));
    }
    return null;
  }

  // Local what-if. When the page is served by `python -m trifecta web`, the app asks
  // /api/report?exclude=... instead and passes the surviving flow ids as `openIds`.
  function evaluate(model, off, openIds) {
    const open = [];
    const cut = [];
    for (const f of model.flows) {
      const by = brokenBy(f, off);
      const isOpen = openIds ? openIds.has(f.id) : !by;
      if (isOpen) open.push(f);
      else cut.push({ flow: f, by: by || [...off].find((id) => f.nodeSet.has(id)) || null });
    }
    return { open, cut, total: model.flows.length };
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
    // No list in the report: every tool and server that some flow depends on.
    const rows = [];
    for (const n of model.nodes) {
      if (n.kind !== "tool" && n.kind !== "server") continue;
      const breaks = model.flows.filter((f) => brokenBy(f, new Set([n.id]))).length;
      if (!breaks) continue;
      const parts = n.id.split("/");
      rows.push({ id: n.id, kind: n.kind, name: n.name, server: n.kind === "tool" ? parts[parts.length - 2] || "" : "", agent: parts[0], action: "disable", breaks });
    }
    return rows;
  }

  // Ranked cut points: `breaks` on the untouched estate, `removes` among flows open right now.
  function cutPoints(model, off, openIds) {
    const { open } = evaluate(model, off, openIds);
    const rows = candidateRows(model).map((c) => {
      const plus = new Set(off);
      plus.add(c.id);
      return Object.assign({}, c, { off: off.has(c.id), removes: open.filter((f) => brokenBy(f, plus)).length });
    });
    rows.sort((a, b) => b.breaks - a.breaks);
    return rows;
  }

  // The report's fix plan if it has one, else a greedy cover over the cut points.
  function fixPlan(model) {
    const plan = model.report.fix_plan;
    if (Array.isArray(plan) && plan.length)
      return plan.slice().sort((a, b) => (a.step || 0) - (b.step || 0)).map((s) => String(s.id));
    const off = new Set();
    const ids = [];
    for (;;) {
      const best = cutPoints(model, off).filter((r) => !r.off && r.removes > 0).sort((a, b) => b.removes - a.removes)[0];
      if (!best) return ids;
      off.add(best.id);
      ids.push(best.id);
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
      for (const leg of Object.values(f.legs)) {
        if (model.byId.has(leg.server)) keep.add(leg.server);
        for (const t of leg.toolIds) if (model.byId.has(t)) keep.add(t);
        for (const r of leg.resources) if (model.byId.has(r)) keep.add(r);
      }
    }
    for (const n of model.nodes) if (n.kind === "agent" || n.kind === "server") keep.add(n.id);
    return keep;
  }

  const api = { LEGS, normalize, evaluate, cutPoints, fixPlan, offNodes, relevantNodes, brokenBy };
  root.TrifectaLogic = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
