# Trifecta Graph

**Every MCP server you installed is safe on its own. Trifecta Graph finds the *paths* between them where an attacker's text can reach your private data and leave, and the one tool to switch off.**

It reads the agent configuration already on your machine (read-only), loads it into an embedded [Relate](https://github.com/relatedb/relate) graph, and answers with Cypher path queries. No server, no account, no API key.

## Judges: run in 60 seconds

```bash
git clone https://github.com/SkyWith628/TrifectaGraph && cd TrifectaGraph
pip install -r requirements.txt        # relate-db and pytest, nothing else (Python 3.10+)

# 1. Scan the bundled example machine (Cursor + Claude Code + Claude Desktop configs)
python -m trifecta scan --home examples/demo-home --project examples/demo-home/projects/shop

# 2. See it: attack paths, the choke point, and "what if I turn this off?"
python -m trifecta web                 # http://127.0.0.1:8770

# 3. Run it on your own machine. Read-only; environment variable values are never stored.
python -m trifecta scan
```

Want to look before you run? The exact graph from the demo is committed as a single Relate file: [`data/trifecta.rl`](data/trifecta.rl). Every query below can be listed and run by name with `python -m trifecta cypher`.

<!-- TODO(docs): screenshot of the web view once web/ lands -->

## The problem

An agent is in danger when three things meet, what Simon Willison named the [lethal trifecta](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/):

1. it reads **content an attacker can write** (a web page, an issue, an email),
2. it can read **private data** (files, a database, a private repository),
3. it can **send data out** (an HTTP request, a public comment, a chat post).

Hidden instructions in (1) tell the agent to fetch (2) and push it through (3). This is how the published GitHub MCP, Supabase/Cursor, WhatsApp MCP and EchoLeak incidents worked.

The catch: **no single tool has all three.** A web fetcher, a database reader and a GitHub server each pass review. The risk only exists as a path across servers, and often across *agents*: Cursor writes a file in a folder that Claude Code reads later. A per-tool or per-server checklist cannot see it. A graph query can.

## What it answers

Every answer is a Cypher query against the Relate store. Python loads config files and prints results; the verdict comes from the graph.

| Question | Query name | CLI |
|---|---|---|
| Is there a path from untrusted input, through private data, to a way out? | `flows` | `python -m trifecta flows` |
| Which exact tools does one finding run through, hop by hop? | `tool_path` | `python -m trifecta explain <flow id>` |
| Can one agent hand instructions to another through something they share? | `relay_edges` | part of `scan` |
| Which single tool or server lies on the most paths? What is the smallest set of changes that breaks them all? | `chokepoints` | `python -m trifecta fix` |
| Is a server with a published advisory sitting on a path? | `advisories` | part of `scan` |
| I have never seen this tool. What can it do? | `classify_tool` | part of `scan` |
| What did the server I installed yesterday open up? | `diff_scans` | `python -m trifecta diff` |
| Would *this* tool call, right now, complete a path? | `guard_check` | `python -m trifecta check <agent> <tool>` |

`python -m trifecta cypher` lists every query with its question; `python -m trifecta cypher <name>` prints the Cypher and runs it.

The core detection is one pattern. The three legs are never a label on a tool; they follow from what the tool touches:

```cypher
MATCH inject = (u:Resource {trust: 'untrusted'})-[:READ_BY]->(src:Tool)<-[:CAN_CALL]-(entry:Agent)
               (()-[:CAN_RELAY_TO]->()){0,2} (a:Agent)
MATCH leak = (p:Resource)-[:READ_BY]->(priv:Tool)<-[:CAN_CALL]-(a)-[call:CAN_CALL]->(sink:Tool)
             -[:SENDS_TO]->(out:Resource {boundary: 'external'})
WHERE p.sensitivity IN ['private', 'secret']
RETURN inject, leak, call.approval
```

Read it as: attacker-writable content enters an agent through some tool; that agent, or one it can relay to within two hops, can call a tool that reads something private *and* a tool that sends to somewhere external. `call.approval` says whether a human is asked before the last step, which sets the severity.

## How it uses Relate

**Mode: embedded Python library, single-file store.**

- **Why embedded:** a scanner that inspects your agent setup should not need a database server or send anything anywhere. `pip install` is the whole setup.
- **Why a single file:** one scan is one artifact. It can be committed, diffed, attached to a review, and handed to an agent over MCP. Judges can open `data/trifecta.rl` and see exactly what the demo saw.
- **What the graph models:** what can reach what.

```mermaid
flowchart LR
    U["Resource<br/>trust: untrusted<br/>(web page, issue, email)"] -- READ_BY --> T1[Tool]
    A1[Agent] -- CAN_CALL --> T1
    A1 -- "CAN_RELAY_TO<br/>(inferred: shared folder, memory, subagent)" --> A2[Agent]
    P["Resource<br/>sensitivity: private / secret"] -- READ_BY --> T2[Tool]
    A2 -- CAN_CALL --> T2
    A2 -- "CAN_CALL {approval}" --> T3[Tool]
    T3 -- SENDS_TO --> X["Resource<br/>boundary: external"]
    A2 -- USES --> S[Server] -- EXPOSES --> T3
    S -- RUNS --> K[Package]
    V[Advisory] -- AFFECTS --> K
```

Relate features used, and what each is for:

| Relate feature | Used for |
|---|---|
| Embedded Python library, single-file storage | the whole product: no server, one inspectable file |
| Quantified path patterns `(()-[:CAN_RELAY_TO]->()){0,2}` | injection that hops between agents before it reaches the data |
| `CALL` subqueries | counting paths per tool for choke points; per-flow tool paths |
| `MERGE` to materialise inferred relationships | `CAN_RELAY_TO` (agent A writes what agent B reads), `VULNERABLE_TO`, `SIMILAR_TO` are derived in Cypher and stored, so later queries stay one pattern |
| `VECTOR INDEX` + `FULLTEXT INDEX`, `SEARCH … SCORE AS`, fused with RRF in Cypher | classifying a tool nobody has labelled, by its description, against labelled `KnownTool` nodes. Local, no API key. The evidence is kept as `SIMILAR_TO {score}` |
| Scan history as graph (`Scan`, `Flow`, `SAW`, `FOUND`) | "what is new since last scan" is a query, not a file diff |
| MCP server (`relate serve --mcp`) | the agent reads its own risk graph (below) |

Full schema, node and relationship tables: [`SCHEMA.md`](SCHEMA.md).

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
    G --> Q["Named Cypher queries<br/>trifecta/queries.py"]
    Q --> CLI["CLI<br/>scan · flows · explain · fix · diff · check"]
    Q --> WEB["Web view :8770<br/>paths, choke point, what-if"]
    G --> MCP["relate serve --mcp --read-only"] --> AG["Your agent<br/>asks before it calls"]
    Q -- "MERGE inferred edges,<br/>save Scan and Flow" --> G
```

## What the scanner reads

Read-only. It never writes to a config file and stores environment variable **names** only, never values.

| Host | Files |
|---|---|
| Claude Desktop | `claude_desktop_config.json` (macOS, Windows, Linux locations) |
| Claude Code | `~/.claude.json`, `<project>/.mcp.json`, `~/.claude/settings.json`, `<project>/.claude/settings.json`, `settings.local.json` (permissions) |
| Cursor | `~/.cursor/mcp.json`, `<project>/.cursor/mcp.json` |
| VS Code | `<project>/.vscode/mcp.json` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` |
| Gemini CLI | `~/.gemini/settings.json` |
| Codex CLI | `~/.codex/config.toml` |

Built-in tools count too (a shell tool reads secrets and reaches the network), and so do approvals: a sink the agent may call without asking is worse than one that prompts.

## Using it

```bash
python -m trifecta scan                      # this machine, current folder as the project
python -m trifecta flows                     # findings of the last scan, worst first
python -m trifecta explain F-3f9a1c          # one path hop by hop, with the Cypher that found it
python -m trifecta fix                       # smallest set of changes that breaks every flow
python -m trifecta diff                      # what the last scan opened or closed
python -m trifecta check claude-code Bash    # would this call complete a flow?
python -m trifecta scan --json               # machine-readable report
python -m trifecta analyze case.json --json  # analyse an estate description, no config files
python -m trifecta cypher [name]             # list or run the named queries
python -m trifecta web                       # http://127.0.0.1:8770
```

Severity: **critical** = no human approval on the way out and no relay hop; **high** = no approval, reached through another agent; **medium** = the last step asks a human.

### Let the agent read its own risk graph (MCP)

The store is a plain Relate file, so Relate's own MCP server can expose it, read-only, to any MCP client:

```bash
curl -sSfL https://relatedb.ai/install.sh | bash          # Relate CLI (separate from the pip package)
relate serve --mcp stdio --database .trifecta/graph.rl --read-only
```

The agent can then run the same named queries before acting, for example "does calling this tool complete a path, given what I have already read in this session?"

## Where the data lives

| Path | What |
|---|---|
| [`data/trifecta.rl`](data/trifecta.rl) | committed demo graph (single-file Relate store). Rebuild with `python -m trifecta load` |
| `.trifecta/graph.rl` | your own scan, git-ignored. Override with `--db <path>` |
| `examples/demo-home/` | the example machine's config files the demo scans |
| `trifecta/kb.py` | what known servers and built-in tools can do, advisories, incidents, each with its source URL |
| `eval/` | evaluation cases and results |

## Does it work? Evaluation

<!-- TODO(docs): fill from eval/ once results are in. Do not publish numbers before then. -->
Cases reconstructed from published incidents and advisories, mixed with safe configurations, are in [`eval/`](eval/). The table compares the graph query with two naive checkers (`per tool`, `per server`) that look at one component at a time.

| Checker | Risky setups found | False alarms on safe setups |
|---|---|---|
| Per-tool checklist | TODO | TODO |
| Per-server checklist | TODO | TODO |
| **Trifecta Graph (path query)** | TODO | TODO |

## Limits, stated plainly

- It reasons about what tools **can** do, from a knowledge base and from descriptions. It does not watch traffic and does not prove an exploit.
- Tool lists for known servers are a snapshot of their public READMEs. Classifications of unknown tools are inferences and carry a confidence and their evidence.
- A finding means "this path exists and here is why", not "you have been attacked".

## Prior art and what is new

- **Simon Willison**, [The lethal trifecta](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/) (June 2025): the idea.
- **Invariant Labs**, toxic-flow analysis in `mcp-scan`: flow detection across MCP tools.

What this project adds: the whole estate is **one graph** (several hosts, built-in tools, approvals, shared resources, advisories, scan history); detection is a **Cypher path pattern** you can read and change; flows that **hop between agents** are found; and the **agent can query its own risk graph** over MCP.

## Tests

```bash
python -m pytest -q
```

## Built during the hackathon

Built for the [Relate by Neo4j Hackathon](https://relate.devpost.com/). All code was written during the hackathon period; no code is reused from earlier projects. Incident and advisory entries are taken from public reports and link to their sources. AI assistance: Claude (Anthropic) was used to write code and documentation.

## License

[MIT](LICENSE)
