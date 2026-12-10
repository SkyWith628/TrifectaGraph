# Devpost submission text (paste-ready)

Create a **new** Devpost project for this (do not overwrite the PathCart draft). Each heading below is one field.

**Project name:** Trifecta Graph

**Tagline (elevator pitch):** Finds the paths through your AI agents' tools where an attacker's text can reach your private data and get sent out, and the smallest config change that closes them.

**Repository:** https://github.com/SkyWith628/TrifectaGraph

**Video:** (YouTube link, public, under 2 minutes)

## Inspiration

I follow AI news every day for a side project of mine, AI Radar, and I have been building small things around agents for a while. The week I started this, the agent-security items kept coming: hidden text on hundreds of web pages telling coding agents to push the repository out, new advisories for MCP servers, malicious agent skills. What stayed with me was that in each report every tool involved looked fine by itself. The danger is the combination: an agent that can read attacker-controlled text, reach private data, and send something out has what Simon Willison named the *lethal trifecta*, and one hidden instruction in a web page or an issue is enough to walk your secrets out. The published GitHub MCP, Supabase/Cursor, WhatsApp MCP and EchoLeak incidents all have this shape.

Reviewing tools one at a time does not catch this, because usually no single tool has all three. The risk is a path across servers, and sometimes across agents when one writes a file another one reads. That made it a natural fit for a graph database.

## What it does

Trifecta Graph reads the agent configuration already on your machine (Claude Desktop, Claude Code, Cursor, VS Code, Windsurf, Gemini CLI, Codex CLI), read-only, and builds a Relate graph of what can reach what: agents, MCP servers, tools, approvals, and the resources each tool reads, writes or sends to.

Then it answers questions like these:

- **Is there a lethal-trifecta flow?** One Cypher path pattern finds every chain from an untrusted resource, through a tool, an agent (and up to two agent-to-agent hops), to a private resource and an external exit.
- **What is the smallest fix?** For the example machine: 28 flows, 1,247 tool-level paths, 8 flows where nothing asks a human. Two settings changes close all 8. The plan is found by trying every smaller combination, so it is the minimum, and the tool re-runs the detection to confirm it.
- **What did last week's change open?** Scans are stored in the graph, so "flows opened, flows closed, approval gates lost" is a query. In the demo, one new server and two widened allow rules took the machine from 0 unattended flows to 8.
- **Is a vulnerable server on a path?** Advisories are nodes linked to packages; a pinned version older than the fix gets a derived `VULNERABLE_TO` relationship.
- **What is this server nobody has seen before?** It is classified by hybrid search (vector + full-text, fused in Cypher) against labelled tool descriptions, and the evidence is stored as relationships. No API key.
- **Can the agent check itself?** A read-only MCP server lets the agent query its own risk graph, and a Claude Code hook asks for approval when the next call would complete a flow. In a real Claude Code session the hook asked before an allow-listed `curl` that would have posted `.env` out (the model had already refused the page's hidden instruction by itself; the hook is the layer that does not depend on that). The same file also works with Relate's own MCP server (`relate serve --mcp`, checked with Relate CLI 1.6.0).

A web view draws the paths with their evidence and lets you switch servers and tools off to watch flows disappear.

## How we built it

- **Relate 1.6, embedded Python library, single-file store.** The demo graph, including its scan history, is committed as `data/trifecta.rl`, so judges can open it before running anything.
- **Detection is done in Cypher.** The Python code parses config files and formats output. All queries are in `trifecta/queries.py`; `python -m trifecta cypher` lists them with the question each one answers, and the README maps questions to queries.
- **Relate features used:** quantified path patterns for relays between agents; `EXISTS {}` and `COUNT {}` subqueries for relay conditions and choke points; `CALL` subqueries and `UNION` for search fusion and scan diffs; `MERGE` rules that derive relationships (folder containment, inherited access, agent-to-agent relays, vulnerable versions); `VECTOR INDEX` and `FULLTEXT INDEX` with `SEARCH … SCORE AS`, fused by reciprocal rank; read-only access for the MCP server.
- **Evaluation:** 47 labelled configurations (25 reconstructed from published incidents and advisories, 5 synthetic multi-agent cases, 17 safe or gated controls). The graph query finds 30 of 30 exposed setups with 0 of 17 false alarms. Checking one tool at a time finds 6 of 30; one server at a time finds 17 of 30; a flat capability inventory finds all 30 but raises 8 false alarms. Those cases were written alongside the detector, so I also wrote 15 held-out cases afterwards (9 more published incidents, 6 controls) and ran them once against a fixed commit: 9 of 9 found and 0 of 6 false alarms when tool effects are declared, 6 of 9 and 0 of 6 when the engine gets only tool names and descriptions. The three misses are all tool-classification errors, which is the weakest part of the project.
- 164 tests. One dependency (`relate-db`).

## Why Relate

The risk is not on any one node. It is a path through agents, servers, tools and data, and finding the best fix means looking at all of those paths together. Because Relate is embedded, the scanner is one `pip install` with no server, and nothing leaves the machine. With the single-file store, a machine's risk graph is one file you can commit and diff. The same file is served back to the agent over MCP, so the agent can look up its own exposure.

## Challenges we ran into

Deciding when a hand-over between agents really matters. A shared folder connects almost every pair of agents, so naive relay detection drowns in paths. The rule I ended up with is easy to write as a graph pattern: a relay counts when it needs no approval *and* brings the next agent something it could not already read.

Deciding what an unknown tool can do without an LLM call. The vector index uses a hashed character n-gram embedding so that nothing needs a model or a key. That makes it lexical, close to full-text search, and the numbers say so: with whole servers held out, full-text gets a leg right 86% of the time, vector 85%, hybrid 87%. Inferred legs carry a confidence and their nearest neighbours as evidence.

## Accomplishments that we're proud of

The fix plan. Instead of telling you to uninstall servers, for the example machine it says "these two allow rules are what removed the human from the loop", and verifies that by running the detection again.

## What we learned

"Is my agent setup safe?" sounds like a yes/no question, but answering it meant following paths. Once the configuration was in a graph, each finding could be explained by showing its path, along with a query that reproduces it.

## What's next

Introspecting live servers for their real tool lists, more client formats, and a shared, community-maintained catalog of tool capabilities.

## Built with

python, relate, relate-db, cypher, neo4j, mcp, vector-search, full-text-search, javascript, pytest

## Disclosure

All code was written during the hackathon period; no code is reused from earlier projects. The term "lethal trifecta" is Simon Willison's; toxic-flow analysis in Invariant Labs' `mcp-scan` is prior art we credit. Incident and advisory cases are reconstructed from public reports and cite their sources. AI tools: Claude (Anthropic) was used to write code and documentation. The demo video's narration is an AI voice clone of my own voice, made with ElevenLabs (Eleven v4). No LLM or paid service is needed to run the project.

## For judges

```bash
git clone https://github.com/SkyWith628/TrifectaGraph && cd TrifectaGraph
pip install -r requirements.txt
python -m trifecta web        # opens the committed graph at http://127.0.0.1:8770
python -m trifecta scan --home examples/demo-home --project examples/demo-home/projects/shop
python -m trifecta cypher     # every query, by name
```

No API key. Relate store: `data/trifecta.rl` (single file).
