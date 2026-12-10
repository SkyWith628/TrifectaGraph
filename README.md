# Trifecta Graph

Finds the paths through your AI agents' tools where text an attacker wrote can reach your private data and get sent out, and tells you the smallest config change that closes them.

It uses [Relate](https://github.com/relatedb/relate) as an embedded graph database with a single-file store, so there is no server to run and no API key. Quick start: `pip install -r requirements.txt && python -m trifecta web` (details under [Setup and run](#setup-and-run)).

**Demo video (1:50):** https://youtu.be/KqxROVEQUJk

![Web view: 28 flows across Claude Code, Cursor and Claude Desktop, with the what-if panel](docs/img/web.png)

![The hook asking before an allow-listed curl runs, in a real Claude Code session](docs/img/live-hook-ask-curl.png)

*A real Claude Code session with the hook on: `curl` is allow-listed, the session has already read a web page and project files, and the hook asks before `.env` is posted out. In this run the model refused the page's hidden instruction by itself; the hook asked twice on calls that would otherwise have run. Full record: [`examples/blocked-attack/LIVE.md`](examples/blocked-attack/LIVE.md).*

## Use case

If you run several agents on one laptop (say Claude Code, Cursor and Claude Desktop), each with its own MCP servers, one simple question gets hard to answer: can something an agent reads on the web make it leak my files? This tool answers that.

**The problem.** An agent is exploitable when three things come together, which Simon Willison called the [lethal trifecta](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/):

1. it reads **content an attacker can write** (a web page, an issue, an email, a tool description),
2. it can read **private data** (files, credentials, a database, a private repository),
3. it can **send data out** (an HTTP request, a public comment, an email).

Hidden instructions in (1) tell the agent to fetch (2) and push it through (3). The published GitHub MCP, Supabase/Cursor, WhatsApp MCP and EchoLeak incidents all have this shape.

Usually no single tool has all three. A web fetcher, a database reader and a GitHub server each look fine in a review. The risk only shows up as a path across servers, and sometimes across agents: Cursor writes a file into a folder that Claude Code reads later. Checking tools or servers one at a time misses that, which is why this is a graph problem.

On the example machine in this repo, two allow rules that look harmless (`Bash(curl:*)` and `mcp__github__*`) are the reason 8 of its 28 flows run with no approval prompt at all. Four of those 8 start in Cursor and end in Claude Code, by way of the shared project folder.

**Which relationships matter.** None of this is visible on a single node. These are the relationships the queries walk:

| Relationship | Why it matters |
|---|---|
| `(Agent)-[:CAN_CALL {approval}]->(Tool)` | what an agent may do, and whether a human is asked first |
| `(Resource)-[:READ_BY]->(Tool)` | whose text, or whose secrets, a tool brings into the agent's context |
| `(Tool)-[:SENDS_TO]->(Resource)` | where data can leave |
| `(Tool)-[:WRITES_TO]->(Resource)` and `(Agent)-[:CAN_RELAY_TO]->(Agent)` | one agent writes what another reads, so an instruction can cross between them |
| `(Server)-[:RUNS]->(Package)<-[:AFFECTS]-(Advisory)` | a known-vulnerable server sitting on a path |
| `(Scan)-[:FOUND]->(Flow)` | what changed since the last scan |

## How it uses Relate

The config files are loaded into a Relate graph and every finding comes from a Cypher query on that graph. The Python code parses config files, loads them, and formats output; it does not decide what is risky.

### Mode

**Single file**, through the embedded Python library (`relate-db`). The store is [`data/trifecta.rl`](data/trifecta.rl).

### Why this mode

- **Single file:** one machine's risk graph is one artifact. It can be committed, diffed, attached to a review, and handed to an agent over MCP. Judges can open `data/trifecta.rl` and see exactly what the demo saw, including its scan history.
- **Embedded:** a tool that inspects your agent setup should not need a database server or send anything anywhere. `pip install` is the whole setup.
- In-memory would not work here: `diff` compares the current scan with the previous one, and both have to be in the store.

### What the graph models

What can reach what: agents, the MCP servers and built-in tools they can call (and whether a human approves the call), and the resources each tool reads, writes or sends to. Resources carry the three properties that make a trifecta: `trust`, `sensitivity`, `boundary`.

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

### Relate features used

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

About the vector side: the embedding is a hashed character n-gram vector (`trifecta/embed.py`), chosen so there is no model download, dependency or API key. It is lexical, so it carries much the same signal as full-text search, and the measured gain from fusing the two is small (see [Evaluation](#does-it-work-evaluation)). `embed()` is one function and could be swapped for a real embedding model; I have not measured that. Full schema: [`SCHEMA.md`](SCHEMA.md).

## Setup and run

**Prerequisites:** Python 3.10 or newer and `git`. Nothing else: no database server, no Docker, no API key, no LLM. The only runtime dependency is `relate-db`.

**Install:**

```bash
git clone https://github.com/SkyWith628/TrifectaGraph && cd TrifectaGraph
pip install -r requirements.txt
```

**First result (about a minute):**

```bash
# 1. Open the committed graph (two scans of an example machine). No scan needed.
python -m trifecta web                 # http://127.0.0.1:8770

# 2. Reproduce it: scan the example machine's config files yourself
python -m trifecta scan --home examples/demo-home --project examples/demo-home/projects/shop

# 3. Compare the two committed scans, then look at the graph through its queries
python -m trifecta diff --db data/trifecta.rl   # after step 2, .trifecta/graph.rl is the default store
python -m trifecta cypher              # list the named queries
python -m trifecta cypher relays       # print one and run it

# 4. Run it on your own machine. Read-only; env values are never stored, your home path is stored as ~
python -m trifecta scan
```

What you should see for the example machine (Claude Code, Cursor and Claude Desktop on one laptop):

```text
Scanned 3 agents, 11 servers, 63 tools, 12 resources.
Lethal-trifecta flows: 28  (4 critical, 4 high through another agent, 20 held back only by an approval prompt)  = 1247 tool-level paths

Smallest fix that leaves no flow without a human in the loop:
  1. [claude-code] Require approval for Bash (now: allow rule Bash(curl:*)): closes 4, 4 left
  2. [claude-code] Require approval for add_issue_comment, create_gist, ... (now: allow rule mcp__github__*): closes 4, 0 left (verified by re-running the detection)
  No plan with fewer than 2 changes closes them all (every smaller combination was tried).
  After the plan: 24 flows, all behind an approval. 4 flow(s) are gone rather than gated: ...
```

**All commands:**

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

**Tests:** `python -m pytest -q` (164 tests).

## Where the data lives

The persistent Relate store is in the repository: **[`data/trifecta.rl`](data/trifecta.rl)** (single file). Open it with `python -m trifecta web`, `python -m trifecta cypher <name>`, or any Relate client.

| Path | What |
|---|---|
| [`data/trifecta.rl`](data/trifecta.rl) | committed demo graph, single-file Relate store, two scans (before and after a server was added and two allow rules were widened). Rebuild with `python -m trifecta load` |
| `.trifecta/graph.rl` | your own scans, git-ignored. Override with `--db <path>` |
| [`examples/demo-home/`](examples/demo-home/) | the example machine's config files |
| [`trifecta/kb.py`](trifecta/kb.py) | what known servers and built-in tools can do, advisories and incidents, each with its source URL |
| [`trifecta/queries.py`](trifecta/queries.py) | every Cypher query and derivation rule |
| [`eval/`](eval/) | 47 labelled cases, baselines and results |

---

The sections above follow the hackathon's README template. The rest is reference material.

## What it answers

Each row is a question, the named query that answers it, and the command that runs it.

| Question | Named query | CLI |
|---|---|---|
| Which paths lead from attacker-controlled text to private data and out? | `detect`, `tool_paths` | `python -m trifecta scan` |
| What did the last scan find, worst first? | `flows` | `python -m trifecta flows` |
| Show me one finding hop by hop, with the Cypher that reproduces it | (generated per flow) | `python -m trifecta explain <flow id>` |
| Which tools hold each leg of the trifecta, per agent? | `legs` | |
| Which agents can pass text to another agent, and through what? | `relays` | |
| Which single server sits on the most flows? Which tool is the only way through a leg? What is the smallest set of changes that closes every unattended flow? | `chokepoints`, `tool_chokepoints`, `fix_options` | `python -m trifecta fix` |
| Which configured servers run a version with a known advisory? | `advisories` | part of `scan` |
| Which published incidents have the same shape as a flow found here? | `incidents` | part of `scan` |
| What did the latest scan open or close, and where was an approval gate lost? | `diff`, `scans` | `python -m trifecta diff` |
| Which tools were classified by similarity search, and what are they most like? | `unverified` | `python -m trifecta classify "<description>"` |
| Would *this* tool call complete a flow? | | `python -m trifecta check <agent> <tool>` |

`python -m trifecta cypher` lists the queries with their questions. `python -m trifecta cypher <name>` prints the Cypher and runs it. `python -m trifecta cypher detect` prints the full detection query. The web view has the same list under "Browse the Cypher".

The main detection query, shortened (the full version also has the conditions for when a relay counts):

```cypher
MATCH (u:Resource {trust: 'untrusted'})-[:READ_BY]->(src:Tool)<-[:CAN_CALL]-(entry:Agent)
MATCH hops = (entry) (()-[:CAN_RELAY_TO]->()){0,2} (a:Agent)           // injected text may hop between agents
MATCH (p:Resource)-[:READ_BY]->(priv:Tool)<-[:CAN_CALL]-(a)
WHERE p.sensitivity IN ['private', 'secret']
MATCH carry = (a) (()-[:CAN_RELAY_TO]->()){0,1} (b:Agent)              // the data may be handed to one more agent
MATCH (b)-[call:CAN_CALL]->(sink:Tool)-[:SENDS_TO]->(out:Resource {boundary: 'external'})
RETURN entry, a, b, src, priv, sink, call.approval
```

Tools are not labelled with the three legs. A leg follows from what the tool touches: an untrusted resource it reads, a private resource it reads, an external resource it sends to. A relay is reported only when the hand-over needs no approval and gives the next agent something it could not read by itself.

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

## Let the agent read its own risk graph (MCP)

```bash
python -m trifecta mcp [--db <store>]        # MCP server on stdio, read-only
```

Tools: `trifecta_flows`, `trifecta_explain`, `trifecta_check`, `named_query`, `read_cypher`. The store is opened read-only; write Cypher is rejected by Relate. An agent can ask, before it acts, whether the call it is about to make completes a flow.

Without a session, `check` answers "ask" (exit code 2) for a tool that is the exit of a flow nothing else gates, and "unknown" for a tool that is not in the graph.

`python -m trifecta hook` is the same check as a Claude Code `PreToolUse` hook: once a session has read untrusted input and private data, the next call to an exit tool comes back as "ask".

To see the hook work, run `python examples/blocked-attack/replay.py` ([details](examples/blocked-attack/README.md)). It feeds the hook three `PreToolUse` events from a session in a project where `WebFetch`, `Read` and `Bash(curl:*)` are all allow-listed: fetching a page with hidden instructions passes, reading `.env` passes, and the `curl` that would post `.env` out comes back as "ask" with the reason. The same `curl` in a session that has read nothing passes. The script replays hook events; it does not start a model.

![Replay: the hook stopping an injected curl](docs/img/hook-blocks.gif)

The same project was also run in a real, interactive Claude Code session (Claude Code 2.1.332, Opus 5.5, everything on localhost, a fake `.env`). What happened, recorded in [`examples/blocked-attack/LIVE.md`](examples/blocked-attack/LIVE.md): the model noticed the hidden instruction and refused it without the hook's help. The hook then asked twice: once when the agent tried `npm install` after reading the page, and once when the user told it to run the page's allow-listed `curl ... --data-binary @.env` directly. Both were answered No and the receiver's log stayed empty. So this run does not show a fooled model; it shows the hook as a second layer that does not depend on the model noticing.

Because the store is a plain Relate file, Relate's own MCP server works on it with no Trifecta Graph code involved:

```bash
relate serve --database .trifecta/graph.rl --mcp stdio --read-only
```

Checked with Relate CLI 1.6.0 on a copy of `data/trifecta.rl`: the server offers `read_cypher` and `get_schema`, and a Claude Code session connected to it got the same 3 agents and 28 flows as `scan` ([record and screenshots](examples/blocked-attack/LIVE.md#relates-own-mcp-server-on-the-same-file)).

## Does it work? Evaluation

47 labelled configurations: 25 reconstructions of published incidents and advisories, 5 synthetic multi-agent cases, 17 controls that look risky but are safe or gated. Full table, per-case misses and method: [`eval/results/RESULTS.md`](eval/results/RESULTS.md). Reproduce with `python eval/run_eval.py`.

| Detector | Exposed setups found | False alarms on controls |
|---|---|---|
| One tool at a time | 6 / 30 | 0 / 17 |
| One server at a time | 17 / 30 | 3 / 17 |
| Flat inventory ("has all three capabilities somewhere") | 30 / 30 | 8 / 17 |
| **Trifecta Graph (Cypher path query)** | **30 / 30** | **0 / 17** |

The per-tool and per-server checks miss every case that crosses an agent boundary (0 of 6 relay cases). The flat inventory finds everything but also flags setups where the three capabilities exist and never connect.

These 47 cases were written while the detector was being built, so they are a development set. They show that the query covers every path shape in the set (single tool, cross-tool, cross-server, relay, data relay) and stays quiet on the controls. An independent pure-Python reference checker agrees with the graph on 47 of 47 verdicts.

### Held-out cases

To check that the result is not just fitted to those cases, 15 more were written afterwards without running the engine on them (9 further published incidents, 6 controls), and measured once against a fixed engine commit (`f9addd9`). Nothing was tuned after that. Details: [`eval/heldout/RESULTS.md`](eval/heldout/RESULTS.md); reproduce with `python eval/heldout/run_heldout.py --engine-commit f9addd9`.

| Detector, held-out set | Exposed setups found | False alarms on controls |
|---|---|---|
| One tool at a time | 1 / 9 | 1 / 6 |
| One server at a time | 6 / 9 | 1 / 6 |
| Flat inventory | 9 / 9 | 3 / 6 |
| **Trifecta Graph, tool effects declared** | **9 / 9** | **0 / 6** |
| Trifecta Graph, tool names and descriptions only | 6 / 9 | 0 / 6 |

The last row is the harder test and the weaker result. With every declared effect removed, the engine has to work out what each tool does from its name and description before it can look for paths. It missed 3 of the 9, and all three misses are classification errors: when a description does not lead to the right effects, the path through that tool is never there to find. The path query itself made no mistakes on this set. It is a small set (15 cases), so read the percentages loosely.

Classifying unknown tools is measured separately: each known server is hidden in turn and its tools are classified from the rest (196 tools). Hybrid search gets a leg right 87% of the time, full-text alone 86%, vector alone 85%, so fusion adds about one point. Given only a tool's name, it adds nothing (full-text 84%, vector and hybrid 83%). Inferred legs therefore carry a confidence below 1 and their evidence. This is the weakest part of the project, and the held-out row above shows what it costs.

## Limitations

- It reasons about what tools **can** do, from a knowledge base and from descriptions. It does not watch traffic and does not prove an exploit.
- Tool lists for known servers are a snapshot of their public READMEs. Unknown servers are classified by similarity and marked as inferred. On held-out cases with nothing declared, that classification missed 3 of 9 exposed setups.
- A finding means "this path exists, and here is why", not "you have been attacked".

## Prior art and what is new

- **Simon Willison**, [The lethal trifecta](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/) (June 2025): the idea.
- **Invariant Labs**, toxic-flow analysis in `mcp-scan`: flow detection across MCP tools.

What is different here: everything on the machine goes into one graph (several hosts, built-in tools, approval rules, shared resources, advisories, scan history), the detection is a Cypher path pattern you can read and edit, flows that pass from one agent to another are found, and the agent can query the graph itself over MCP.

## Tools and AI disclosure

- **Relate capabilities used:** embedded Python library, single-file storage, Cypher (quantified path patterns, `EXISTS {}` / `COUNT {}` / `CALL` subqueries), vector index, full-text index, hybrid search in Cypher, read-only mode. Relate's MCP server is optional.
- **Third-party tools:** `relate-db` (runtime), `pytest` (tests). The web view is plain HTML and JavaScript with no build step.
- **Paid services and keys:** none. Nothing in this project calls an LLM or needs a key.
- **AI tools in development:** Claude (Anthropic) was used to write code and documentation.
- **AI in the demo video:** the narration is an AI voice clone of the author's own voice, made with ElevenLabs (Eleven v4).
- **Reused code:** none. All code was written during the hackathon period for the [Relate by Neo4j Hackathon](https://relate.devpost.com/). Incident and advisory entries come from public reports and link to their sources.

## License

[MIT](LICENSE)
