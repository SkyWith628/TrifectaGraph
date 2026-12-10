# Trifecta Graph

**Every MCP server you installed is safe on its own. Trifecta Graph finds the *paths* between them where an attacker's text can reach your private data and leave, and the smallest change that closes them.**

It reads the agent configuration already on your machine (read-only), loads it into an embedded [Relate](https://github.com/relatedb/relate) graph, and answers with Cypher path queries. No server, no account, no API key.

![Web view: 28 flows across Claude Code, Cursor and Claude Desktop, with the what-if panel](docs/img/web.png)

## Judges: run in 60 seconds

```bash
git clone https://github.com/SkyWith628/TrifectaGraph && cd TrifectaGraph
pip install -r requirements.txt        # relate-db and pytest, nothing else (Python 3.10+)

# 1. Open the committed graph (two scans of an example machine). No scan needed.
python -m trifecta web                 # http://127.0.0.1:8770

# 2. Reproduce it: scan the example machine's config files yourself
python -m trifecta scan --home examples/demo-home --project examples/demo-home/projects/shop

# 3. Run it on your own machine. Read-only; env values are never stored, your home path is stored as ~
python -m trifecta scan
```

What you should see for the example machine (Claude Code, Cursor and Claude Desktop on one laptop):

```text
Scanned 3 agents, 11 servers, 63 tools, 12 resources.
Lethal-trifecta flows: 28  (4 critical, 4 high through another agent, 20 held back only by an approval prompt)  = 1247 tool-level paths

Smallest fix that leaves no flow without a human in the loop:
  1. [claude-code] Require approval for Bash (now: allow rule Bash(curl:*)): closes 4, 4 left
  2. [claude-code] Require approval for add_issue_comment, create_gist, ... (now: allow rule mcp__github__*): closes 4, 0 left (verified by re-running the detection)
```

The graph behind that is committed as a single Relate file, [`data/trifecta.rl`](data/trifecta.rl), and every query can be listed and run by name: `python -m trifecta cypher`.

## The problem

An agent is in danger when three things meet, what Simon Willison named the [lethal trifecta](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/):

1. it reads **content an attacker can write** (a web page, an issue, an email, a tool description),
2. it can read **private data** (files, credentials, a database, a private repository),
3. it can **send data out** (an HTTP request, a public comment, an email).

Hidden instructions in (1) tell the agent to fetch (2) and push it through (3). The published GitHub MCP, Supabase/Cursor, WhatsApp MCP and EchoLeak incidents all have this shape.

The catch: **no single tool has all three.** A web fetcher, a database reader and a GitHub server each pass review. The risk exists only as a path across servers, and often across *agents*: Cursor writes a file into a folder that Claude Code reads later. A per-tool or per-server checklist cannot see that. A graph query can.

In the example machine, two allow rules that look harmless (`Bash(curl:*)` and `mcp__github__*`) are what turn 8 of the 28 flows into ones where **nothing asks a human**. Four of those start in Cursor and finish in Claude Code, through the shared project folder.

## What it answers

Every answer is a Cypher query against the Relate store. Python reads config files and prints results; the verdict comes from the graph.

| Question | Named query | CLI |
|---|---|---|
| Which paths lead from attacker-controlled text to private data and out? | `detect`, `tool_paths` | `python -m trifecta scan` |
| What did the last scan find, worst first? | `flows` | `python -m trifecta flows` |
| Show me one finding hop by hop, with the Cypher that reproduces it | (generated per flow) | `python -m trifecta explain <flow id>` |
| Which tools hold each leg of the trifecta, per agent? | `legs` | |
| Which agents can pass text to another agent, and through what? | `relays` | |
| Which single server sits on the most flows? Which tool is the only way through a leg? | `chokepoints`, `tool_chokepoints` | `python -m trifecta fix` |
| Which configured servers run a version with a known advisory? | `advisories` | part of `scan` |
| Which published incidents have the same shape as a flow found here? | `incidents` | part of `scan` |
| What did the latest scan open or close, and where was an approval gate lost? | `diff`, `scans` | `python -m trifecta diff` |
| Which tools were classified by similarity search, and what are they most like? | `unverified` | `python -m trifecta classify "<description>"` |
| Would *this* tool call complete a flow? | | `python -m trifecta check <agent> <tool>` |

`python -m trifecta cypher` lists the queries with their questions. `python -m trifecta cypher <name>` prints the Cypher and runs it. `python -m trifecta cypher detect` prints the full detection query. The web view has the same list under "Browse the Cypher".

The heart of the detection, shortened (the full query adds the conditions under which a relay counts):

```cypher
MATCH (u:Resource {trust: 'untrusted'})-[:READ_BY]->(src:Tool)<-[:CAN_CALL]-(entry:Agent)
MATCH hops = (entry) (()-[:CAN_RELAY_TO]->()){0,2} (a:Agent)           // injected text may hop between agents
MATCH (p:Resource)-[:READ_BY]->(priv:Tool)<-[:CAN_CALL]-(a)
WHERE p.sensitivity IN ['private', 'secret']
MATCH carry = (a) (()-[:CAN_RELAY_TO]->()){0,1} (b:Agent)              // the data may be handed to one more agent
MATCH (b)-[call:CAN_CALL]->(sink:Tool)-[:SENDS_TO]->(out:Resource {boundary: 'external'})
RETURN entry, a, b, src, priv, sink, call.approval
```

The three legs are never a label on a tool. They follow from what the tool touches: an untrusted resource it reads, a private resource it reads, an external resource it sends to. A relay is reported only when the hand-over needs no approval and gives the next agent something it could not read by itself.

`explain` prints a query you can paste to reproduce one finding:

```text
F-24fa9d  HIGH  risk 75
  1. Resource Tool descriptions and output of cursor/team-notes   attacker-controlled text lives here
  2. Tool     (any tool)                                          reads it into the context
  3. Agent    Cursor                                              agent
  4. Resource Files under ~/projects/shop                         shared resource: written by one agent, read by the next
  5. Agent    Claude Code                                         agent
  6. Resource Credentials on this machine                         private data
  7. Tool     Bash                                                reads the private data
  8. Tool     add_issue_comment                                   sends data out
  9. Resource Public issues, PRs and repositories                 outside your control
```

## How it uses Relate

**Mode: embedded Python library, single-file store.**

- **Why embedded:** a tool that inspects your agent setup should not need a database server or send anything anywhere. `pip install` is the whole setup.
- **Why a single file:** one machine's risk graph is one artifact. It can be committed, diffed, attached to a review, and handed to an agent over MCP. Judges can open `data/trifecta.rl` and see exactly what the demo saw, including its scan history.
- **What the graph models:** what can reach what.

```mermaid
flowchart LR
    U["Resource<br/>trust: untrusted"] -- READ_BY --> T1[Tool]
    A1[Agent] -- CAN_CALL --> T1
    A1 -- "CAN_RELAY_TO<br/>(derived: shared folder,<br/>memory, delegation)" --> A2[Agent]
    P["Resource<br/>sensitivity: private / secret"] -- READ_BY --> T2[Tool]
    A2 -- CAN_CALL --> T2
    A2 -- "CAN_CALL {approval}" --> T3[Tool]
    T3 -- SENDS_TO --> X["Resource<br/>boundary: external"]
    A2 -- USES --> S[Server] -- EXPOSES --> T3
    S -- RUNS --> K[Package]
    V[Advisory] -- AFFECTS --> K
    S -. "VULNERABLE_TO (derived)" .-> V
```

Relate features used, and what each one is for:

| Relate feature | Used for |
|---|---|
| Embedded Python library, single-file storage | the whole product: no server, one inspectable file |
| Quantified path patterns `(()-[:CAN_RELAY_TO]->()){0,2}` | injected text that hops between agents before it reaches the data, and data handed on to the agent that owns the exit |
| `EXISTS { }` subqueries | "a relay only counts if the next agent could not already read this" |
| `COUNT { }` subqueries | choke points: the tool that is the only way through one leg of a flow |
| `CALL` subqueries, `UNION` | fusing the two searches, the scan diff, saving a `Flow` with its links |
| `MERGE` in derivation rules | relationships that are consequences are computed in Cypher and stored: folder containment and inherited reads/writes, `CAN_RELAY_TO` (one agent writes what another reads), delegation, `VULNERABLE_TO` (pinned version older than the fix, compared as integer lists) |
| `VECTOR INDEX` + `FULLTEXT INDEX`, `SEARCH … SCORE AS`, fused with reciprocal rank fusion in Cypher | deciding what an unknown server or tool can do from its name and description, against labelled `KnownTool` nodes. The top matches are kept as `SIMILAR_TO {score}` evidence |
| Scan history as graph (`Scan`, `Flow`, `SAW`, `FOUND {severity, gated}`) | "what opened, what closed, where was an approval gate lost" is a query, not a file diff |
| Read-only access for an MCP server | the agent reads its own risk graph (below) |

The embedding is a small local one (hashed character n-grams and word tokens, in `trifecta/embed.py`), so there is no model download and no API key. Full schema: [`SCHEMA.md`](SCHEMA.md).

## Architecture

```mermaid
flowchart TB
    subgraph Input["Read-only input"]
        C["Agent config files<br/>Claude Desktop · Claude Code · Cursor · VS Code<br/>Windsurf · Gemini CLI · Codex CLI"]
        KB["Knowledge base (trifecta/kb.py)<br/>known servers and built-in tools,<br/>advisories, public incidents"]
    end
    C --> SC[Scanner] --> E["Estate JSON"]
    E --> L[Loader]
    KB --> L
    L --> G[("Relate single file<br/>data/trifecta.rl · .trifecta/graph.rl")]
    G --> R["Derivation rules (Cypher MERGE)<br/>containment, relays, advisories"] --> G
    G --> Q["Named Cypher queries<br/>trifecta/queries.py"]
    Q --> CLI["CLI<br/>scan · flows · explain · fix · diff · check"]
    Q --> WEB["Web view :8770<br/>paths, evidence, what-if"]
    Q --> MCP["MCP server (stdio, read-only)<br/>python -m trifecta mcp"] --> AG["Your agent<br/>asks before it calls"]
    Q -- "save Scan and Flow" --> G
```

## What the scanner reads

Read-only. It never writes to a config file, stores environment variable **names** only, and stores paths under your home directory as `~/...`, so your user name is not in the graph.

| Host | Files |
|---|---|
| Claude Desktop | `claude_desktop_config.json` (macOS, Windows, Linux locations) |
| Claude Code | `~/.claude.json`, `<project>/.mcp.json`, `~/.claude/settings.json`, `<project>/.claude/settings.json`, `settings.local.json` (permissions) |
| Cursor | `~/.cursor/mcp.json`, `<project>/.cursor/mcp.json` |
| VS Code | `<project>/.vscode/mcp.json` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` |
| Gemini CLI | `~/.gemini/settings.json` |
| Codex CLI | `~/.codex/config.toml` |

Built-in tools count (a shell tool reads credentials and reaches the network), and so do approvals: an exit the agent may use without asking is worse than one that prompts.

## Using it

```bash
python -m trifecta scan                      # this machine, current folder as the project
python -m trifecta flows                     # findings of the last scan, worst first
python -m trifecta explain F-24fa9d          # one path hop by hop, with the Cypher that reproduces it
python -m trifecta fix                       # smallest set of changes that leaves no flow without a human in the loop
python -m trifecta diff                      # what the last scan opened or closed
python -m trifecta check claude-code Bash    # would this call complete a flow?
python -m trifecta classify "<tool name and description>"   # what an unknown tool is most like
python -m trifecta scan --json               # machine-readable report
python -m trifecta analyze case.json --json  # analyse an estate description, no config files
python -m trifecta cypher [name]             # list or run the named queries
python -m trifecta web                       # http://127.0.0.1:8770
```

`pip install -e .` adds a `trifecta` command. Your own scan is saved to `.trifecta/graph.rl` and takes precedence over the committed demo graph.

Severity: **critical** = nothing asks a human and no relay is needed; **high** = nothing asks a human, reached through another agent; **medium** = only an approval prompt stands in the way.

### Let the agent read its own risk graph (MCP)

```bash
python -m trifecta mcp [--db <store>]        # MCP server on stdio, read-only
```

Tools: `trifecta_flows`, `trifecta_explain`, `trifecta_check`, `named_query`, `read_cypher`. The store is opened read-only; write Cypher is rejected by Relate. An agent can ask, before it acts, whether the call it is about to make completes a flow.

`python -m trifecta hook` is the same check as a Claude Code `PreToolUse` hook: once a session has read untrusted input and private data, the next call to an exit tool comes back as "ask".

Because the store is a plain Relate file, Relate's own MCP server also works on it (per the Relate docs: `relate serve --database .trifecta/graph.rl --mcp stdio --read-only`).

## Where the data lives

| Path | What |
|---|---|
| [`data/trifecta.rl`](data/trifecta.rl) | committed demo graph, single-file Relate store, two scans (before and after a server was added and two allow rules were widened). Rebuild with `python -m trifecta load` |
| `.trifecta/graph.rl` | your own scans, git-ignored. Override with `--db <path>` |
| [`examples/demo-home/`](examples/demo-home/) | the example machine's config files |
| [`trifecta/kb.py`](trifecta/kb.py) | what known servers and built-in tools can do, advisories and incidents, each with its source URL |
| [`trifecta/queries.py`](trifecta/queries.py) | every Cypher query and derivation rule |
| [`eval/`](eval/) | 47 labelled cases, baselines and results |

## Does it work? Evaluation

47 labelled configurations: 25 reconstructions of published incidents and advisories, 5 synthetic multi-agent cases, 17 controls that look risky but are safe or gated. Full table, per-case misses and method: [`eval/results/RESULTS.md`](eval/results/RESULTS.md). Reproduce with `python eval/run_eval.py`.

| Detector | Exposed setups found | False alarms on controls |
|---|---|---|
| One tool at a time | 6 / 30 | 0 / 17 |
| One server at a time | 17 / 30 | 3 / 17 |
| Flat inventory ("has all three capabilities somewhere") | 30 / 30 | 8 / 17 |
| **Trifecta Graph (Cypher path query)** | **30 / 30** | **0 / 17** |

Checking tools or servers one at a time misses every flow that crosses an agent boundary (0 of 6 relay cases). Listing capabilities without their connections finds everything and cannot tell a dangerous setup from one where the pieces never meet. The path query does both.

Read this honestly: the cases were written alongside the detector, so this is not a held-out benchmark. It shows that the query covers every path shape in the set (single tool, cross-tool, cross-server, relay, data relay) and stays quiet on the controls. An independent pure-Python reference checker agrees with the graph on 47 of 47 verdicts.

Classifying unknown tools is measured separately: hiding each known server in turn and classifying its tools from the rest (196 tools), hybrid search gets a leg right 87% of the time (full-text alone 86%, vector alone 85%). That is why inferred legs carry a confidence below 1 and their evidence.

## Limits, stated plainly

- It reasons about what tools **can** do, from a knowledge base and from descriptions. It does not watch traffic and does not prove an exploit.
- Tool lists for known servers are a snapshot of their public READMEs. Unknown servers are classified by similarity and marked as inferred.
- A finding means "this path exists, and here is why", not "you have been attacked".

## Prior art and what is new

- **Simon Willison**, [The lethal trifecta](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/) (June 2025): the idea.
- **Invariant Labs**, toxic-flow analysis in `mcp-scan`: flow detection across MCP tools.

What this project adds: the whole estate is **one graph** (several hosts, built-in tools, approvals, shared resources, advisories, scan history); detection is a **Cypher path pattern** you can read and change; flows that **hop between agents** are found; and the **agent can query its own risk graph** over MCP.

## Tests

```bash
python -m pytest -q
```

## Built during the hackathon

Built for the [Relate by Neo4j Hackathon](https://relate.devpost.com/). All code was written during the hackathon period; no code is reused from earlier projects. Incident and advisory entries come from public reports and link to their sources. AI assistance: Claude (Anthropic) was used to write code and documentation.

## License

[MIT](LICENSE)
