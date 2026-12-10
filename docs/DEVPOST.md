# Devpost submission text (paste-ready)

> Draft. Items marked `TBD` are filled from real runs before submission.

**Project name:** Trifecta Graph

**Tagline:** Your agent's tools are a graph. Trifecta Graph finds the paths where untrusted input, private data and an exit to the internet meet, and the one tool to switch off.

## Inspiration

Every MCP server you install looks safe on its own. A web fetcher reads pages. A filesystem server reads files. A Slack server posts messages. The danger is the combination: an agent that can read attacker-controlled text, reach private data, and send something out has what Simon Willison named the *lethal trifecta*, and a single hidden instruction in a web page is enough to walk your secrets out the door.

No per-tool scanner can see this, because no single tool is the problem. The problem is a **path** across servers, and paths are what a graph database is for.

## What it does

Trifecta Graph reads the agent configuration you already have (Claude Desktop, Claude Code, Cursor, VS Code), read-only, and builds a Relate graph of what connects to what:

`Agent → MCP server → Tool → Capability → Data / Sink`

Then it answers questions that are only expressible as relationships:

- **Is there a lethal-trifecta path?** One Cypher pattern finds every chain where a tool that ingests untrusted content, a tool that reads private data, and a tool that can send data out are reachable by the same agent.
- **What is the one thing to turn off?** A second query ranks tools by how many attack paths run through them: "disable this tool and TBD of TBD paths disappear".
- **What did yesterday's install change?** Scans are stored as graph snapshots, so "paths that are new since the last scan" is a query, too.
- **Is a known-vulnerable server on a path?** Published MCP server advisories are nodes linked to the servers they affect, and raise the severity of paths that cross them.
- **What is this tool I've never seen?** Unknown tools are classified by hybrid search (vector + full-text, fused in Cypher) against a labelled catalog of tool descriptions. No API key.
- **Can the agent check itself?** The same store is served over MCP, so an agent can ask, before a tool call, whether that call would complete a trifecta path.

A web view draws the paths, highlights the choke point and lets you toggle tools off to watch paths disappear.

## How we built it

- **Relate, embedded, single-file store** (`TBD path`). The exact graph in the demo is committed, so judges can open it without running anything.
- **Detection is Cypher, not Python.** The verdict comes out of graph pattern matching; Python only loads config files and prints results. Queries live in `TBD path` and the README maps every question to its query.
- **Relate features used:** TBD (quantified path patterns, `CALL` subqueries, `COLLECT {}`, vector + full-text indexes with `SEARCH … SCORE AS`, RRF fusion in Cypher, `relate serve --mcp`).
- **Evaluation:** TBD cases built from published incidents and advisories plus safe configurations. Trifecta Graph detects TBD of TBD risky configurations with TBD false positives; a per-tool baseline detects TBD, because cross-server paths are invisible to it.

## Why Relate

The risk is not a property of any node. It is a property of a path through agents, servers, tools and data, and the fix is a property of the set of all such paths. That is a graph query by nature. Relate being embedded means the scanner is one `pip install` with no server, the result is one file you can commit and diff, and the same file can be handed to the agent over MCP so the connected context is used by the thing it describes.

## Challenges

Deciding what a tool *can do* from its name and description alone, without an LLM call, and being honest about uncertainty: every classification carries its evidence, and the evaluation set measures where it is wrong.

## Accomplishments

TBD (numbers from the evaluation table).

## What we learned

Most "is my agent setup safe?" questions sound like yes/no and turn out to be path questions. Once the configuration is a graph, the explanation is the path itself.

## What's next

Runtime enforcement (deny the call that completes a path), more client config formats, and a shared catalog of tool capability labels.

## Built with

Python, Relate (relate-db), Cypher, Relate vector and full-text indexes, Relate MCP server, TBD.

## Disclosure

All code was written during the hackathon period (repository created 2026-12-10). No code is reused from earlier projects. The term "lethal trifecta" is Simon Willison's. Incident and advisory cases in `eval/` are reconstructed from public reports, cited per case. AI tools: Claude (Anthropic) was used to write code and documentation.

## For judges

TBD: the same 60-second block as the README.
