// Run with: node --test web/test/*.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const L = require("../logic.js");
const load = () => L.normalize(JSON.parse(readFileSync(new URL("../sample-report.json", import.meta.url))));
const off = (...ids) => ({ off: new Set(ids) });

test("the sample report loads and every flow has a drawable path", () => {
  const m = load();
  assert.ok(m.flows.length > 0);
  for (let i = 1; i < m.flows.length; i++) assert.ok(m.flows[i - 1].risk >= m.flows[i].risk, "sorted by risk");
  for (const f of m.flows) {
    const legs = new Set(f.segments.map((s) => s.leg));
    for (const leg of ["untrusted", "private", "exfil"]) assert.ok(legs.has(leg), `${f.id} has a ${leg} leg`);
    if (f.relay.some((r) => r.carries !== "data")) assert.ok(legs.has("relay"), `${f.id} draws its relay`);
    for (const s of f.segments) assert.ok(m.byId.has(s.a) && m.byId.has(s.b));
  }
});

test("turning the exit server off cuts every flow that leaves through it, and only those", () => {
  const m = load();
  const server = m.flows[0].legs.sink.server;
  const r = L.evaluate(m, off(server));
  assert.equal(r.open.length + r.cut.length, r.total);
  assert.ok(r.cut.some((c) => c.flow === m.flows[0]));
  for (const { flow } of r.cut) assert.ok([flow.legs.source, flow.legs.sink, ...flow.targets].some((leg) => leg.server === server));
  for (const f of r.open) assert.ok(f.legs.sink.server !== server && f.legs.source.server !== server);
});

test("private data reachable through several servers survives losing one of them", () => {
  const m = load();
  const f = m.flows.find((x) => x.targets.length > 1 && !x.targets.some((t) => t.server === x.legs.sink.server || t.server === x.legs.source.server));
  if (!f) return;
  assert.ok(L.evaluate(m, off(f.targets[0].server)).open.includes(f));
  assert.ok(!L.evaluate(m, off(...f.targets.map((t) => t.server))).open.includes(f));
});

test("the local what-if never cuts fewer flows than the report promises", () => {
  const m = load();
  const rows = L.cutPoints(m, off());
  assert.ok(rows.length > 0);
  for (const r of rows.filter((x) => x.action === "disable")) assert.ok(r.removes >= r.breaks, `${r.id}: report ${r.breaks}, local ${r.removes}`);
});

test("asking first on the exit gates a flow without removing it", () => {
  const m = load();
  const f = m.flows.find((x) => !x.gated);
  const r = L.evaluate(m, { off: new Set(), ask: new Set([f.legs.sink.server]) });
  assert.ok(r.open.includes(f));
  assert.ok(r.gated.has(f.id));
  assert.equal(r.open.length, r.total);
});

test("the fix plan leaves no flow without an approval gate", () => {
  const m = load();
  const before = L.evaluate(m, off());
  assert.equal(before.ungated, m.flows.filter((f) => !f.gated).length);
  const what = { off: new Set(), ask: new Set() };
  for (const step of L.fixPlan(m)) what[step.action].add(step.id);
  assert.equal(L.evaluate(m, what).ungated, 0);
});

test("the engine's answer overrides the local what-if", () => {
  const m = load();
  const remote = new Map([[m.flows[0].id, { gated: true }]]);
  const r = L.evaluate(m, off(), remote);
  assert.equal(r.open.length, 1);
  assert.equal(r.cut.length, m.flows.length - 1);
  assert.equal(r.ungated, 0);
});

test("tools no flow touches are left out of the default view", () => {
  const m = load();
  const keep = L.relevantNodes(m);
  assert.ok(m.nodes.filter((n) => n.kind === "tool").some((t) => !keep.has(t.id)));
  assert.ok(m.nodes.filter((n) => n.kind === "agent").every((a) => keep.has(a.id)));
});

test("a report without a graph is rejected with a useful message", () => {
  assert.throws(() => L.normalize({ flows: [] }), /graph\.nodes/);
});
