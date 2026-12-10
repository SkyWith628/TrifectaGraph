// Run with: node --test web/test/*.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const L = require("../logic.js");
const load = () => L.normalize(JSON.parse(readFileSync(new URL("../sample-report.json", import.meta.url))));

test("the sample report loads and every flow has a drawable path", () => {
  const m = load();
  assert.ok(m.flows.length > 0);
  for (let i = 1; i < m.flows.length; i++) assert.ok(m.flows[i - 1].risk >= m.flows[i].risk, "sorted by risk");
  for (const f of m.flows) {
    const legs = new Set(f.segments.map((s) => s.leg));
    for (const leg of ["untrusted", "private", "exfil"]) assert.ok(legs.has(leg), `${f.id} has a ${leg} leg`);
    assert.equal(legs.has("relay"), f.hops > 0, `${f.id} relay leg matches hops`);
    for (const s of f.segments) assert.ok(m.byId.has(s.a) && m.byId.has(s.b));
  }
});

test("turning a server off cuts every flow that needs it, and only those", () => {
  const m = load();
  const server = m.flows[0].legs.sink.server;
  const r = L.evaluate(m, new Set([server]));
  assert.equal(r.open.length + r.cut.length, r.total);
  assert.ok(r.cut.length > 0);
  for (const { flow, by } of r.cut) {
    assert.equal(by, server);
    assert.ok(Object.values(flow.legs).some((leg) => leg.server === server));
  }
  for (const f of r.open) assert.ok(Object.values(f.legs).every((leg) => leg.server !== server));
});

test("a leg with two tools survives until both are off", () => {
  const m = load();
  const f = m.flows.find((x) => x.legs.sink.toolIds.length === 2);
  assert.ok(f, "sample has a sink with two tools");
  const [a, b] = f.legs.sink.toolIds;
  assert.ok(L.evaluate(m, new Set([a])).open.includes(f));
  assert.ok(!L.evaluate(m, new Set([a, b])).open.includes(f));
});

test("the listed cut points agree with the local what-if", () => {
  const m = load();
  const rows = L.cutPoints(m, new Set());
  assert.ok(rows.length > 0);
  for (const r of rows) assert.equal(r.removes, r.breaks, `${r.id}: report says ${r.breaks}`);
});

test("the fix plan closes every flow", () => {
  const m = load();
  const ids = L.fixPlan(m);
  assert.equal(L.evaluate(m, new Set(ids)).open.length, 0);
});

test("flow ids from the API override the local what-if", () => {
  const m = load();
  const keep = new Set([m.flows[0].id]);
  const r = L.evaluate(m, new Set(), keep);
  assert.equal(r.open.length, 1);
  assert.equal(r.cut.length, m.flows.length - 1);
});

test("tools no flow touches are left out of the default view", () => {
  const m = load();
  const keep = L.relevantNodes(m);
  const tools = m.nodes.filter((n) => n.kind === "tool");
  assert.ok(tools.some((t) => !keep.has(t.id)));
  assert.ok(m.nodes.filter((n) => n.kind === "agent").every((a) => keep.has(a.id)));
});

test("a report without a graph is rejected with a useful message", () => {
  assert.throws(() => L.normalize({ flows: [] }), /graph\.nodes/);
});
