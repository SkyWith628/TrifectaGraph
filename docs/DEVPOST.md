# Devpost submission text (paste-ready)

Create a **new** Devpost project for this (do not overwrite the PathCart draft). Each heading below is one field.

**Project name:** Trifecta Graph

**Tagline (elevator pitch):** Every MCP server you installed is safe on its own. Trifecta Graph finds the paths between them where an attacker's text reaches your private data and leaves, and the smallest fix.

**Repository:** https://github.com/SkyWith628/TrifectaGraph

**Video:** (YouTube link, public, under 2 minutes)

## Inspiration

Every MCP server looks safe on its own. A web fetcher reads pages. A file server reads files. A GitHub server posts comments. The danger is the combination: an agent that can read attacker-controlled text, reach private data, and send something out has what Simon Willison named the *lethal trifecta*, and one hidden instruction in a web page or an issue is enough to walk your secrets out. The published GitHub MCP, Supabase/Cursor, WhatsApp MCP and EchoLeak incidents all have this shape.

No per-tool review can see it, because no single tool is the problem. The problem is a **path**: across servers, and often across agents, when one agent writes a file another one reads. Paths are what a graph database is for.

## What it does

Trifecta Graph reads the agent configuration already on your machine (Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, Gemini CLI, Codex CLI), read-only, and builds a Relate graph of what can reach what: agents, MCP servers, tools, approvals, and the resources each tool reads, writes or sends to.

Then it answers questions that only exist as relationships:

- **Is there a lethal-trifecta flow?** One Cypher path pattern finds every chain from an untrusted resource, through a tool, an agent (and up to two agent-to-agent hops), to a private resource and an external exit.
- **What is the smallest fix?** For the example machine: 28 flows, 1,247 tool-level paths, 8 flows where nothing asks a human. Two settings changes close all 8, and the tool re-runs the detection to prove it.
- **What did last week's change open?** Scans are stored in the graph, so "flows opened, flows closed, approval gates lost" is a query. In the demo, one new server and two widened allow rules took the machine from 0 unattended flows to 8.
- **Is a vulnerable server on a path?** Advisories are nodes linked to packages; a pinned version older than the fix gets a derived `VULNERABLE_TO` relationship.
- **What is this server nobody has seen before?** It is classified by hybrid search (vector + full-text, fused in Cypher) against labelled tool descriptions, and the evidence is stored as relationships. No API key.
- **Can the agent check itself?** A read-only MCP server lets the agent query its own risk graph, and a Claude Code hook asks for approval when the next call would complete a flow.

A web view draws the paths with their evidence and lets you switch servers and tools off to watch flows disappear.

## How we built it

- **Relate 1.6, embedded Python library, single-file store.** The demo graph, including its scan history, is committed as `data/trifecta.rl`, so judges can open it before running anything.
- **Detection is Cypher, not Python.** Python reads config files and prints. All queries are in `trifecta/queries.py`; `python -m trifecta cypher` lists them with the question each one answers, and the README maps questions to queries.
- **Relate features used:** quantified path patterns for relays between agents; `EXISTS {}` and `COUNT {}` subqueries for relay conditions and choke points; `CALL` subqueries and `UNION` for search fusion and scan diffs; `MERGE` rules that derive relationships (folder containment, inherited access, agent-to-agent relays, vulnerable versions); `VECTOR INDEX` and `FULLTEXT INDEX` with `SEARCH … SCORE AS`, fused by reciprocal rank; read-only access for the MCP server.
- **Evaluation:** 47 labelled configurations (25 reconstructed from published incidents and advisories, 5 synthetic multi-agent cases, 17 safe or gated controls). The graph query finds 30 of 30 exposed setups with 0 of 17 false alarms. Checking one tool at a time finds 6 of 30; one server at a time finds 17 of 30; a flat capability inventory finds all 30 but raises 8 false alarms. The cases were written alongside the detector, so this shows coverage of every path shape in the set, not a held-out benchmark.
- 129 tests. One dependency (`relate-db`).

## Why Relate

The risk is not a property of any node. It is a property of a path through agents, servers, tools and data, and the fix is a property of the set of all such paths. Relate being embedded means the scanner is one `pip install` with no server and nothing leaving the machine. The single file means a machine's risk graph is one artifact you can commit and diff. And the same file is handed back to the agent over MCP, so the connected context is used by the very thing it describes.

## Challenges we ran into

Deciding when a hand-over between agents really matters. A shared folder connects almost every pair of agents, so naive relay detection drowns in paths. The rule that worked is expressible only on the graph: a relay counts when it needs no approval *and* brings the next agent something it could not already read.

Deciding what an unknown tool can do without an LLM call, and being honest about it: inferred legs carry a confidence and their nearest neighbours as evidence (87% leg accuracy with whole servers held out).

## Accomplishments that we're proud of

The fix plan. It does not say "uninstall things"; for the example machine it says "these two allow rules are what removed the human from the loop", and verifies that by running the detection again.

## What we learned

Most "is my agent setup safe?" questions sound like yes/no and turn out to be path questions. Once the configuration is a graph, the explanation is the path itself, and every finding comes with a query anyone can paste and run.

## What's next

Introspecting live servers for their real tool lists, more client formats, and a shared, community-maintained catalog of tool capabilities.

## Built with

python, relate, relate-db, cypher, neo4j, mcp, vector-search, full-text-search, javascript, pytest

## Disclosure

All code was written during the hackathon period; no code is reused from earlier projects. The term "lethal trifecta" is Simon Willison's; toxic-flow analysis in Invariant Labs' `mcp-scan` is prior art we credit. Incident and advisory cases are reconstructed from public reports and cite their sources. AI tools: Claude (Anthropic) was used to write code and documentation. No LLM or paid service is needed to run the project.

## For judges

```bash
git clone https://github.com/SkyWith628/TrifectaGraph && cd TrifectaGraph
pip install -r requirements.txt
python -m trifecta web        # opens the committed graph at http://127.0.0.1:8770
python -m trifecta scan --home examples/demo-home --project examples/demo-home/projects/shop
python -m trifecta cypher     # every query, by name
```

No API key. Relate store: `data/trifecta.rl` (single file).
