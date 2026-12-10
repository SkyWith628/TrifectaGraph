#!/usr/bin/env node
// Keeps the offline fallback in step with the report the engine produces.
//
//   node web/tools/build-sample.mjs            wrap web/sample-report.json into web/sample-report.js
//   node web/tools/build-sample.mjs --stub     first write a small stand-in report (SCHEMA.md shape),
//                                              for working on the UI before the engine exists
//
// web/sample-report.js lets index.html show the demo when it is opened straight from
// disk, where browsers refuse to fetch a JSON file.

import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const jsonPath = join(here, "../sample-report.json");
const jsPath = join(here, "../sample-report.js");

if (process.argv.includes("--stub")) writeFileSync(jsonPath, JSON.stringify(stub(), null, 1) + "\n");

const report = JSON.parse(readFileSync(jsonPath, "utf8"));
writeFileSync(
  jsPath,
  "// Generated from sample-report.json by web/tools/build-sample.mjs. Do not edit.\n" +
    `window.TRIFECTA_SAMPLE = ${JSON.stringify(report)};\n`,
);
console.log(`sample-report.js: ${report.flows.length} flows, ${report.graph.nodes.length} nodes`);

// ---------------------------------------------------------------------------------
// Stand-in estate. A miniature of the engine: enough to produce a report in the
// documented shape. The real numbers come from `python -m trifecta scan --json`.
function stub() {
  const R = {
    web: { name: "Public web", trust: "untrusted", sensitivity: "public", boundary: "external", why: "Anyone can publish a page." },
    public_repo: { name: "Public repos and issues", trust: "untrusted", sensitivity: "public", boundary: "external", why: "Anyone can open an issue." },
    private_repo: { name: "Private repositories", trust: "trusted", sensitivity: "private", boundary: "internal", why: "Source code and CI secrets." },
    inbox: { name: "Email inbox", trust: "untrusted", sensitivity: "private", boundary: "internal", why: "Anyone can send you mail." },
    outbox: { name: "Outgoing email", trust: "trusted", sensitivity: "internal", boundary: "external", why: "Mail leaves the company." },
    "db:orders": { name: "orders database", trust: "trusted", sensitivity: "private", boundary: "internal", why: "Customer names and payments." },
    secrets: { name: "SSH keys and .env files", trust: "trusted", sensitivity: "secret", boundary: "internal", why: "Credentials on disk." },
    "fs:/Users/demo/projects/shop": { name: "shop project folder", trust: "trusted", sensitivity: "internal", boundary: "internal", why: "Shared by two agents." },
    docs: { name: "Team notes", trust: "trusted", sensitivity: "internal", boundary: "internal", why: "" },
  };
  const SHOP = "fs:/Users/demo/projects/shop";
  const agents = [
    {
      id: "cursor", name: "Cursor", host: "cursor", config_file: "~/.cursor/mcp.json",
      servers: [
        { name: "fetch", approval: "auto", package: "mcp-server-fetch", tools: { fetch: [["read", "web"], ["send", "web"]] } },
        { name: "filesystem", approval: "auto", package: "@modelcontextprotocol/server-filesystem",
          tools: { read_file: [["read", SHOP]], edit_file: [["write", SHOP]], list_directory: [], search_files: [] } },
        { name: "github", approval: "ask", package: "@modelcontextprotocol/server-github",
          tools: { get_issue: [["read", "public_repo"]], get_file_contents: [["read", "private_repo"]], create_issue: [["send", "public_repo"]], list_commits: [] } },
        { name: "notes", approval: "ask", package: "mcp-remote", version: "0.1.14", tools: { search_notes: [["read", "docs"]] } },
      ],
    },
    {
      id: "claude-code", name: "Claude Code", host: "claude-code", config_file: "~/.claude.json",
      servers: [
        { name: "built-in", approval: "auto", builtin: true, tools: { Read: [["read", SHOP], ["read", "secrets"]], Edit: [["write", SHOP]], Glob: [], Grep: [] } },
        { name: "postgres", approval: "auto", package: "@modelcontextprotocol/server-postgres", tools: { query: [["read", "db:orders"]] } },
        { name: "github", approval: "auto", package: "@modelcontextprotocol/server-github",
          tools: { create_gist: [["send", "public_repo"]], issue_write: [["send", "public_repo"]] } },
      ],
    },
    {
      id: "claude-desktop", name: "Claude Desktop", host: "claude-desktop", config_file: "claude_desktop_config.json",
      servers: [
        { name: "gmail", approval: "ask", package: "gmail-mcp", tools: { read_inbox: [["read", "inbox"]], send_email: [["send", "outbox"]] } },
        { name: "time", approval: "auto", package: "mcp-server-time", tools: { get_current_time: [] } },
      ],
    },
  ];

  const nodes = [];
  const edges = [];
  for (const [id, r] of Object.entries(R)) nodes.push({ id, label: "Resource", kind: id.split(":")[0], ...r });
  const legsOf = {}; // agent id -> { source: [], target: [], sink: [], writes: {}, reads: {} }
  for (const a of agents) {
    nodes.push({ id: a.id, label: "Agent", name: a.name, host: a.host, config_file: a.config_file });
    const L = (legsOf[a.id] = { source: {}, target: {}, sink: {}, writes: {}, reads: {} });
    for (const s of a.servers) {
      const sid = `${a.id}/${s.name}`;
      nodes.push({ id: sid, label: "Server", name: s.name, package: s.package || "", version: s.version || "", builtin: !!s.builtin });
      edges.push({ from: a.id, to: sid, type: "USES" });
      for (const [tool, effects] of Object.entries(s.tools)) {
        const tid = `${sid}/${tool}`;
        nodes.push({ id: tid, label: "Tool", name: tool, basis: "kb" });
        edges.push({ from: sid, to: tid, type: "EXPOSES" });
        edges.push({ from: a.id, to: tid, type: "CAN_CALL", approval: s.approval });
        for (const [verb, res] of effects) {
          const add = (bucket) => {
            const leg = (bucket[sid] ||= { server: sid, server_name: s.name, tools: [], resources: [], approval: s.approval });
            if (!leg.tools.includes(tool)) leg.tools.push(tool);
            if (!leg.resources.includes(res)) leg.resources.push(res);
          };
          if (verb === "read") {
            edges.push({ from: res, to: tid, type: "READ_BY" });
            if (R[res].trust === "untrusted") add(L.source);
            if (["private", "secret"].includes(R[res].sensitivity)) add(L.target);
            (L.reads[res] ||= []).push(tool);
          } else if (verb === "write") {
            edges.push({ from: tid, to: res, type: "WRITES_TO" });
            (L.writes[res] ||= []).push(tool);
          } else {
            edges.push({ from: tid, to: res, type: "SENDS_TO" });
            if (R[res].boundary === "external") add(L.sink);
          }
        }
      }
    }
  }

  const relays = [];
  for (const a of agents)
    for (const b of agents) {
      if (a === b) continue;
      for (const res of Object.keys(legsOf[a.id].writes))
        if (legsOf[b.id].reads[res]) {
          relays.push({ from: a.id, to: b.id, via: res, writers: legsOf[a.id].writes[res], readers: legsOf[b.id].reads[res] });
          edges.push({ from: a.id, to: b.id, type: "CAN_RELAY_TO", via: res });
        }
    }

  const flows = [];
  const name = (id) => agents.find((a) => a.id === id).name;
  const make = (entry, agent, relay, source, target, sink) => {
    const gated = sink.approval !== "auto";
    const severity = gated ? "medium" : relay.length ? "high" : "critical";
    const risk = (gated ? 48 : relay.length ? 78 : 94) - flows.length;
    const src = source.resources[0], priv = target.resources[0], out = sink.resources[0];
    const st = `${source.server}/${source.tools[0]}`, pt = `${target.server}/${target.tools[0]}`, kt = `${sink.server}/${sink.tools[0]}`;
    const pnodes = [
      { id: src, label: "Resource", name: R[src].name, role: "untrusted" },
      { id: st, label: "Tool", name: source.tools[0], role: "source_tool" },
      { id: entry, label: "Agent", name: name(entry), role: "agent" },
    ];
    const pedges = [
      { from: src, to: st, type: "READ_BY" },
      { from: entry, to: st, type: "CAN_CALL" },
    ];
    for (const r of relay) {
      pnodes.push({ id: r.via, label: "Resource", name: R[r.via].name, role: "relay_resource" });
      pnodes.push({ id: r.to, label: "Agent", name: name(r.to), role: "agent" });
      pedges.push({ from: r.from, to: r.to, type: "CAN_RELAY_TO" });
    }
    pnodes.push(
      { id: priv, label: "Resource", name: R[priv].name, role: "private" },
      { id: pt, label: "Tool", name: target.tools[0], role: "private_tool" },
      { id: kt, label: "Tool", name: sink.tools[0], role: "sink_tool" },
      { id: out, label: "Resource", name: R[out].name, role: "external" },
    );
    pedges.push(
      { from: priv, to: pt, type: "READ_BY" },
      { from: agent, to: pt, type: "CAN_CALL" },
      { from: agent, to: kt, type: "CAN_CALL" },
      { from: kt, to: out, type: "SENDS_TO" },
    );
    const how = relay.length
      ? `${R[src].name} read by ${name(entry)} can reach ${name(agent)} through the ${R[relay[0].via].name}, where ${R[priv].name} can be read and sent to ${R[out].name}.`
      : `${R[src].name} read by ${name(agent)} can steer it into reading ${R[priv].name} and sending it to ${R[out].name}.`;
    flows.push({
      id: "F-" + (0x3f9a1c + flows.length * 0x1f3d).toString(16).slice(-6),
      severity, risk, gated, hops: relay.length,
      entry_agent: { id: entry, name: name(entry) },
      agent: { id: agent, name: name(agent) },
      relay,
      source: strip(source), target: strip(target), sink: { ...strip(sink), approval: sink.approval },
      tool_paths: source.tools.length * target.tools.length * sink.tools.length * (relay.length ? relay[0].writers.length * relay[0].readers.length : 1),
      advisories: [],
      resembles: sink.server_name === "github" && src === "public_repo"
        ? [{ id: "github-mcp-toxic-flow", title: "GitHub MCP toxic agent flow (Invariant Labs, 2025)", url: "https://invariantlabs.ai/blog/mcp-github-vulnerability" }]
        : [],
      summary: how + (gated ? " A human has to approve the send." : " No approval stands in the way."),
      path: { nodes: pnodes, edges: pedges },
    });
  };
  const strip = ({ server, server_name, tools, resources }) => ({ server, server_name, tools, resources });
  for (const a of agents) {
    const L = legsOf[a.id];
    for (const target of Object.values(L.target))
      for (const sink of Object.values(L.sink)) {
        for (const source of Object.values(L.source)) make(a.id, a.id, [], source, target, sink);
        for (const r of relays.filter((x) => x.to === a.id))
          for (const source of Object.values(legsOf[r.from].source)) make(r.from, a.id, [r], source, target, sink);
      }
  }
  flows.sort((x, y) => y.risk - x.risk);

  const broken = (f, off) =>
    [f.source, f.target, f.sink].some((leg) => off.has(leg.server) || leg.tools.every((t) => off.has(`${leg.server}/${t}`)));
  const candidates = nodes.filter((n) => n.label === "Tool" || n.label === "Server");
  const chokepoints = candidates
    .map((n) => {
      const [agent, server] = n.id.split("/");
      return { kind: n.label.toLowerCase(), id: n.id, name: n.name, server, agent, action: "disable",
               breaks: flows.filter((f) => broken(f, new Set([n.id]))).length, of: flows.length };
    })
    .filter((c) => c.breaks > 0)
    .sort((x, y) => y.breaks - x.breaks || (x.kind < y.kind ? 1 : -1))
    .slice(0, 8);
  const fix_plan = [];
  const off = new Set();
  let open = flows.slice();
  while (open.length) {
    const best = candidates
      .map((n) => ({ n, breaks: open.filter((f) => broken(f, new Set([...off, n.id]))).length }))
      .sort((x, y) => y.breaks - x.breaks || (x.n.label === "Tool" ? -1 : 1))[0];
    off.add(best.n.id);
    open = open.filter((f) => !broken(f, off));
    fix_plan.push({ step: fix_plan.length + 1, action: "disable", kind: best.n.label.toLowerCase(), id: best.n.id, breaks: best.breaks, remaining: open.length });
  }

  const by_severity = {};
  for (const f of flows) by_severity[f.severity] = (by_severity[f.severity] || 0) + 1;
  return {
    generated_at: "2026-12-10T07:00:00Z",
    stub: true,
    summary: {
      agents: agents.length, servers: nodes.filter((n) => n.label === "Server").length,
      tools: nodes.filter((n) => n.label === "Tool").length, resources: Object.keys(R).length,
      flows: flows.length, by_severity, tool_paths: flows.reduce((s, f) => s + f.tool_paths, 0), advisories: 1,
    },
    flows, chokepoints, fix_plan,
    advisories: [
      { advisory: "CVE-2025-6514", severity: "critical", title: "mcp-remote: command injection from a malicious MCP server",
        url: "https://nvd.nist.gov/vuln/detail/CVE-2025-6514", server: "cursor/notes", agent: "cursor",
        package: "mcp-remote", version: "0.1.14", fixed_in: "0.1.16" },
    ],
    new_since_last_scan: { servers: ["cursor/notes"], flows: flows.slice(0, 1).map((f) => f.id) },
    graph: { nodes, edges },
  };
}
