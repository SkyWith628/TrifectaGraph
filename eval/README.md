# Evaluation

Does the graph find what per-tool checks miss? We measure it on 47 labelled agent estates:

- **25 reproductions of public incidents and advisories** (GitHub MCP toxic flow, WhatsApp MCP tool
  poisoning, Supabase MCP, EchoLeak, CamoLeak, postmark-mcp, the December 2026 SQLite MCP and
  auth-fetch-mcp CVEs, the 531-site coding-agent campaign, and more). Every case links its sources.
- **5 synthetic multi-agent positives**: the flow crosses agents through a shared folder, memory
  or delegation. No single agent, server or tool holds all three legs.
- **17 controls**: 15 safe estates and 2 where the flow exists but its last step needs a human
  approval. Most controls are near misses of an incident (same servers, one leg removed).

[`CASES.md`](CASES.md) lists every case with its label and sources.
[`results/RESULTS.md`](results/RESULTS.md) holds the latest numbers.

A separate **held-out set** of 15 cases (9 more public incidents, 6 controls) lives in
[`heldout/`](heldout/). It was written after the engine was done and scored once against a
pinned commit: see [Held-out run](#held-out-run).

## Run it

```bash
python eval/run_eval.py            # print the table
python eval/run_eval.py --write    # refresh results/RESULTS.md, results/results.json, CASES.md
python -m pytest -q eval           # format, label and scoring checks
```

No database, network or API key is needed.

## What is compared

| Detector | What it looks at |
|---|---|
| Trifecta Graph | `trifecta.api.analyze(estate)`: the Relate graph and the Cypher path pattern in `SCHEMA.md` |
| Reference checker | `reference_checker.py`: an independent pure-Python fixed-point check over the same estate JSON |
| Baseline: one tool at a time | flags a tool that alone reads untrusted input, reads private data and sends out |
| Baseline: one tool + lint | the above, plus "server has a known advisory" and "server is unvetted" |
| Baseline: one server at a time | flags a server whose tools together hold all three legs |
| Baseline: flat capability inventory | flags an estate where the three legs exist anywhere |

The baselines stand for what a checker can know without relationships: who can call what,
which agent shares which resource with which, and whether a step asks a human first.

## Case format

```json
{
  "id": "github-mcp-toxic-flow",
  "title": "...", "kind": "incident", "date": "2025-05-26", "evidence": "researcher-demo",
  "source_url": "https://...", "sources": ["https://...", "..."],
  "summary": "...", "assumptions": "what we added that the source does not state",
  "known_advisories": {"<agent id>/<server name>": ["CVE-..."]},
  "expected": {
    "verdict": "exposed",
    "trifecta": true,
    "pattern": "cross-tool",
    "paths": [{"source": "public_repo", "target": "private_repo", "sink": "public_repo"}]
  },
  "estate": { "agents": [...], "resources": [...] }
}
```

- `estate` is the estate JSON from `SCHEMA.md`, passed to the detector unchanged. Cases are
  deterministic: host `custom`, no built-ins, explicit approvals, and tools declared with
  `effects` (two incident cases use `kind` so the knowledge base resolves the tools).
- `expected.verdict`: `exposed` (a flow exists and the sink needs no approval), `gated` (a flow
  exists, every sink asks first) or `safe` (no flow).
- `expected.paths`: resource ids for untrusted source, private target and external sink. A
  path counts as found when one reported flow covers all three (`tooldesc` matches
  `tooldesc:<server id>`).
- `expected.pattern`: `single-tool`, `cross-tool` (one server), `cross-server`, `relay`
  (injection crosses agents) or `data-relay` (the private data crosses agents too).
- `kind`: `incident`, `synthetic` or `control`. `evidence`: `in-the-wild`, `researcher-demo` or `cve`.

## Scoring

- Positive class: `exposed`. Detection rate = exposed cases flagged / all exposed cases.
- False positive rate = `safe` and `gated` cases reported as exposed / all such cases.
- For the two graph detectors the three-way verdict and the labelled paths are scored too,
  and their verdicts are compared case by case.

## Held-out run

The main set was visible while the engine was built, so it cannot show how the engine does on
cases it has not seen. The held-out set is the answer to that:

- 9 public incidents not in the main set (ServiceNow Now Assist agent-to-agent injection,
  Salesforce ForcedLeak, Claude Files API exfiltration, Cursor CurXecute, Slack MCP link
  unfurling, two calendar-invite attacks, Devin, Claude Code DNS exfiltration) and 6 controls.
- Cases and labels were written without running the engine on them and were pushed only
  after the measurement. The engine commit is recorded in `heldout/RESULTS.md`.
- Measured once. No engine or case change followed the run.

```bash
python eval/heldout/run_heldout.py --engine-commit <sha> --write
```

Results at commit `f9addd9`:

| Pass | Detection | False positives |
|---|---|---|
| Tool effects declared (as in the main set) | 9/9 | 0/6 |
| Names and descriptions only (engine classifies every tool) | 6/9 | 0/6 |

With declared effects the path search found every held-out flow and every labelled path
(13/13). With descriptions only it missed three incidents (ForcedLeak, CurXecute, ServiceNow)
and read one gated control as safe: the classifier did not give the tools on those paths the
effects they needed. On the main set the same descriptions-only pass detects 10 of 28, with 3
false alarms in 17. So the path reasoning generalises to the new
cases; classifying unknown tools from text is where detection is lost.

## Limits

- **The estates are our encoding of each write-up.** A real scan starts from config files; here
  the tool effects are declared, so this measures the path reasoning, not tool classification.
  Where we added something the source does not state (for example a fetch server as the sink
  for a CVE that only documents the injection), the case says so under `assumptions`.
- **Labels and the reference checker come from the same authors.** The reference checker
  agreeing with the labels shows the labels are consistent, not that they are right. The
  number that matters is the Relate/Cypher row, produced by code written separately.
- **The main set is not a held-out test.** The engine was finished with these cases visible, and one
  rule (private data carried across agents) was added after the case `hard-data-carrying-relay`
  pointed at the gap. Read 30/30 as "covers every shape in the set", not as an expected field rate.
  The held-out set is small (15 cases) and written by the same authors, with the same idea of
  what a flow is, so it tests generalisation to new incidents, not the labelling itself.
- **Tool classification is measured separately** (leave-one-server-out, in `results/RESULTS.md`).
  It is the weaker step: about one tool in three gets at least one leg wrong.
- **47 cases is a small set**, picked to cover the shapes seen in public reports, not sampled
  from real deployments. Rates here do not predict rates in the field.
- **`gated` is not `safe`.** The GitHub MCP demonstration worked against users who clicked
  "always allow". Gated flows are reported separately for that reason.
- **Out of scope:** bugs with no trifecta shape, such as cross-tenant access (Asana MCP, June
  2025) or build-pipeline compromise (Smithery, October 2025). Unvetted-server cases are
  modelled as "its tool descriptions are untrusted input, and data passed to it leaves".
