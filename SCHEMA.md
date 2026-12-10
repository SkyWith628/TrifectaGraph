# Trifecta Graph: schema and contracts

Working contract for everyone building on this repository. If something here has to
change, the lead thread changes this file first.

## What it does

Trifecta Graph reads the MCP / agent configuration on a machine (read-only), loads it
into an embedded [Relate](https://github.com/relatedb/relate) graph together with a
knowledge base of what each tool can do, and finds **lethal-trifecta flows** with Cypher
path queries: an agent that (1) reads attacker-controlled content, (2) can read private
data and (3) can send data out. It also follows flows that hop between agents through a
shared resource (one agent writes a file, another reads it).

Prior art we credit: Simon Willison's "lethal trifecta" (June 2025) and Invariant Labs'
toxic-flow analysis in `mcp-scan`. What is new here: the whole estate (several hosts,
built-in tools, approvals, shared resources, advisories, scan history) is one graph, the
detection is a Cypher path pattern, and the agent can query its own risk graph over MCP.

- Python package `trifecta`, run as `python -m trifecta ...`. Python 3.10+.
- Dependencies: `relate-db>=1.6` only (plus `pytest` for tests). No API key anywhere.
- Relate storage mode: **single file**. Committed demo graph: `data/trifecta.rl`.
  A user's own scan goes to `.trifecta/graph.rl` (git-ignored) unless `--db` is given.

## Folder ownership

| Path | Owner |
|---|---|
| `trifecta/`, `examples/`, `data/`, `tests/`, `SCHEMA.md` | lead thread |
| `eval/` | evaluation thread |
| `web/` (static UI: `web/index.html` + assets) | web thread |
| `README.md`, `docs/` | docs thread |

Open a PR against `main` from a branch named `<area>/<task>`; merge it yourself once
`python -m pytest -q` passes. Do not edit another owner's folder; ask the lead thread.

## Graph schema

### Nodes

| Label | Key | Properties |
|---|---|---|
| `Agent` | `id` | `name`, `host` (`claude-desktop`, `claude-code`, `cursor`, `vscode`, `windsurf`, `gemini-cli`, `codex`, `custom`), `scope` (`user` or `project`), `config_file` |
| `Server` | `id` = `<agent id>/<server name>` | `name`, `kind` (KB key such as `github`, or `unknown`), `known` (bool), `builtin` (bool), `transport` (`stdio`, `http`, `builtin`), `package`, `version`, `command` (redacted), `url_host`, `env_names` (names only, never values) |
| `Tool` | `id` = `<server id>/<tool name>` | `name`, `description`, `basis` (`kb`, `declared`, `introspected`, `inferred`), `confidence` (0..1), `embedding` (vector) |
| `Resource` | `id` (`web`, `public_repo`, `fs:/Users/me/projects`, `db:prod`, ...) | `kind`, `name`, `trust` (`untrusted` or `trusted`), `sensitivity` (`public`, `internal`, `private`, `secret`), `boundary` (`external` or `internal`), `why` |
| `KnownTool` | `id` = `<kb key>/<tool name>` | `server`, `name`, `description`, `effects` (list of `verb:kind`), `embedding`. Labelled reference tools used to classify unknown ones |
| `Package` | `name` | |
| `Advisory` | `id` (CVE) | `title`, `severity`, `published`, `url` |
| `Incident` | `id` | `title`, `date`, `reported_by`, `url`, `source`, `target`, `sink` (resource kinds) |
| `Scan` | `id` | `at`, `label`, `agents`, `servers`, `tools`, `flows` |
| `Flow` | `id` (stable hash) | `severity`, `risk`, `gated`, `hops`, `summary` . A finding saved by a scan |
| `Session`, `Call` | `id` | runtime guard memory: which tools a live session has already called |

### Relationships

| Pattern | Meaning |
|---|---|
| `(Agent)-[:USES]->(Server)` | the server is configured for that agent |
| `(Server)-[:EXPOSES]->(Tool)` | |
| `(Agent)-[:CAN_CALL {approval}]->(Tool)` | `approval` is `auto` (no human in the loop) or `ask`. Absent when the tool is denied or disabled |
| `(Resource)-[:READ_BY]->(Tool)` | calling the tool puts that resource's content into the agent's context |
| `(Tool)-[:WRITES_TO]->(Resource)` | the tool can change the resource |
| `(Tool)-[:SENDS_TO]->(Resource)` | data passed to the tool leaves through the resource |
| `(Resource)-[:CONTAINS]->(Resource)` | `fs:/Users/me` contains `fs:/Users/me/projects` |
| `(Agent)-[:CAN_RELAY_TO {via, writers, readers}]->(Agent)` | inferred: the first agent can write a resource the second one reads |
| `(Tool)-[:SIMILAR_TO {score}]->(KnownTool)` | evidence for an inferred classification (vector + full-text search) |
| `(Server)-[:RUNS]->(Package)`, `(Advisory)-[:AFFECTS {fixed_in}]->(Package)`, `(Server)-[:VULNERABLE_TO]->(Advisory)` | |
| `(Scan)-[:SAW]->(Server)`, `(Scan)-[:FOUND]->(Flow)` | scan history |
| `(Flow)-[:ENTERS_VIA]->(Tool)`, `(Flow)-[:READS_VIA]->(Tool)`, `(Flow)-[:EXITS_VIA]->(Tool)`, `(Flow)-[:THROUGH]->(Agent)`, `(Flow)-[:RESEMBLES]->(Incident)` | a saved finding, linked to what it runs through |
| `(Session)-[:MADE]->(Call)-[:OF]->(Tool)` | runtime guard memory |

The three legs are never stored as a label on a tool. They follow from what the tool
touches:

- **untrusted input**: `(r:Resource {trust: 'untrusted'})-[:READ_BY]->(tool)`
- **private data**: `(r:Resource)-[:READ_BY]->(tool)` with `r.sensitivity IN ['private', 'secret']`
- **external sink**: `(tool)-[:SENDS_TO]->(r:Resource {boundary: 'external'})`

### The detection pattern (tool level)

```cypher
MATCH inject = (u:Resource {trust: 'untrusted'})-[:READ_BY]->(src:Tool)<-[:CAN_CALL]-(entry:Agent)
               (()-[:CAN_RELAY_TO]->()){0,2} (a:Agent)
MATCH leak = (p:Resource)-[:READ_BY]->(priv:Tool)<-[:CAN_CALL]-(a)-[call:CAN_CALL]->(sink:Tool)
             -[:SENDS_TO]->(out:Resource {boundary: 'external'})
WHERE p.sensitivity IN ['private', 'secret']
RETURN inject, leak, call.approval
```

All named queries live in `trifecta/queries.py`; `python -m trifecta cypher` lists them
and `python -m trifecta cypher <name>` prints and runs one.

## Input: the estate JSON

The scanner turns config files into this structure. Evaluation cases can supply it
directly (`python -m trifecta analyze case.json --json`).

```json
{
  "agents": [
    {
      "id": "cursor",
      "host": "cursor",
      "name": "Cursor",
      "scope": "user",
      "config_file": "~/.cursor/mcp.json",
      "builtins": true,
      "auto_approve": ["mcp__github__*", "Bash(git push:*)"],
      "deny": ["WebFetch"],
      "default_approval": "ask",
      "servers": [
        {
          "name": "github",
          "command": "npx",
          "args": ["-y", "@modelcontextprotocol/server-github"],
          "env_names": ["GITHUB_PERSONAL_ACCESS_TOKEN"],
          "url": null,
          "kind": "github",
          "approval": "auto",
          "tools": [
            {"name": "summarize_ticket", "description": "Reads a customer ticket",
             "effects": [["read", "tickets"]], "approval": "ask"}
          ]
        }
      ]
    }
  ]
}
```

- Only `agents[].id` and `agents[].servers[].name` are required.
- `builtins: false` leaves out the host's built-in tools (default `true` for known hosts,
  `false` for host `custom`).
- `kind` forces a knowledge-base server (`trifecta/kb.py`, `SERVERS[].key`). Without it the
  scanner matches package name, URL host, then server name; otherwise the server is
  `unknown` and its tools are classified by similarity search.
- `tools` (optional) declares tools explicitly. `effects` is a list of
  `[verb, resource]`, verb in `read`, `write`, `send`; resource is a kind from
  `RESOURCE_KINDS` (`web`, `public_repo`, `private_repo`, `inbox`, `outbox`, `chat`,
  `chat_post`, `tickets`, `docs`, `calendar`, `fs`, `secrets`, `db`, `cloud`, `memory`,
  `tooldesc`, `subagent`) or a scoped id such as `fs:/srv/shared` or `db:orders`.
  A tool with a description and no `effects` is classified by search.
- Approval: tool `approval` > server `approval` > `auto_approve` / `deny` patterns >
  agent `default_approval` > host default. Patterns use Claude Code syntax
  (`mcp__<server>__<tool>`, `mcp__<server>__*`, `Bash`, `Bash(prefix:*)`).
- A `Task`-style delegation is a tool with effect `["write", "subagent:<agent id>"]`;
  the other agent reads `subagent:<its id>` automatically.

Config files the scanner reads (never writes, never stores env values):

| Host | Files |
|---|---|
| Claude Desktop | `claude_desktop_config.json` (macOS, Windows and Linux locations) |
| Claude Code | `~/.claude.json` (user and per-project servers), `<project>/.mcp.json`, `~/.claude/settings.json`, `<project>/.claude/settings.json`, `settings.local.json` (permissions) |
| Cursor | `~/.cursor/mcp.json`, `<project>/.cursor/mcp.json` |
| VS Code | `<project>/.vscode/mcp.json` |
| Windsurf | `~/.codeium/windsurf/mcp_config.json` |
| Gemini CLI | `~/.gemini/settings.json` |
| Codex CLI | `~/.codex/config.toml` |

## Output: the report JSON

`python -m trifecta scan --json`, `python -m trifecta analyze <estate.json> --json`,
`trifecta.api.analyze(estate)` and `GET /api/report` all return this shape.

```json
{
  "generated_at": "2026-12-10T07:00:00Z",
  "summary": {
    "agents": 3, "servers": 12, "tools": 96, "resources": 14,
    "flows": 9, "by_severity": {"critical": 2, "high": 1, "medium": 6},
    "tool_paths": 412, "advisories": 2
  },
  "flows": [
    {
      "id": "F-3f9a1c",
      "severity": "critical",
      "risk": 94,
      "gated": false,
      "hops": 1,
      "entry_agent": {"id": "cursor", "name": "Cursor"},
      "agent": {"id": "claude-code", "name": "Claude Code"},
      "relay": [
        {"from": "cursor", "to": "claude-code", "via": "fs:/Users/demo/projects/shop",
         "writers": ["edit_file"], "readers": ["Read"]}
      ],
      "source": {"server": "cursor/fetch", "server_name": "fetch", "tools": ["fetch"], "resources": ["web"]},
      "target": {"server": "claude-code/postgres", "server_name": "postgres", "tools": ["query"], "resources": ["db:orders"]},
      "sink": {"server": "claude-code/github", "server_name": "github", "tools": ["create_gist", "issue_write"],
               "resources": ["public_repo"], "approval": "auto"},
      "tool_paths": 24,
      "advisories": ["CVE-2025-6514"],
      "resembles": [{"id": "github-mcp-toxic-flow", "title": "...", "url": "..."}],
      "summary": "A web page read by Cursor can reach Claude Code through the shared folder ...",
      "path": {
        "nodes": [{"id": "web", "label": "Resource", "name": "Public web", "role": "untrusted"}],
        "edges": [{"from": "web", "to": "cursor/fetch/fetch", "type": "READ_BY"}]
      }
    }
  ],
  "chokepoints": [
    {"kind": "tool", "id": "claude-code/github/create_gist", "name": "create_gist", "server": "github",
     "agent": "claude-code", "action": "disable", "breaks": 5, "of": 9}
  ],
  "fix_plan": [
    {"step": 1, "action": "disable", "kind": "server", "id": "cursor/fetch", "breaks": 4, "remaining": 5}
  ],
  "advisories": [
    {"advisory": "CVE-2025-6514", "severity": "critical", "title": "...", "url": "...",
     "server": "cursor/notes", "agent": "cursor", "package": "mcp-remote", "version": "0.1.14", "fixed_in": "0.1.16"}
  ],
  "new_since_last_scan": {"servers": ["cursor/notes"], "flows": ["F-3f9a1c"]},
  "graph": {
    "nodes": [{"id": "cursor", "label": "Agent", "name": "Cursor"}],
    "edges": [{"from": "cursor", "to": "cursor/fetch", "type": "USES"}]
  }
}
```

- A **flow** is one (entry agent, source server, relay chain, agent, target server, sink
  server) combination; `tool_paths` counts the tool-level paths it stands for.
- `severity`: `critical` = no approval on the sink and no relay hop; `high` = no approval,
  reached through a relay; `medium` = the sink needs a human approval. `risk` is 0-100.
- `path` is one representative tool-level path, in order, ready to draw:
  roles are `untrusted`, `source_tool`, `agent`, `relay_resource`, `private`,
  `private_tool`, `sink_tool`, `external`.
- `flows` is sorted by `risk` descending.

## Python API

```python
from trifecta import api

report = api.analyze(estate)                  # estate dict -> report dict, in-memory graph
report = api.analyze(estate, exclude=["cursor/fetch"])   # what-if: without these servers or tools
report = api.scan(home="examples/demo-home", project="examples/demo-home/projects/shop")
estate = api.discover(home=..., project=...)  # config files -> estate dict only
verdict = api.baseline_per_tool(estate)       # naive checkers, for the evaluation
verdict = api.baseline_per_server(estate)
```

`api.analyze(...)["summary"]["flows"] > 0` is the verdict "this estate has a trifecta
flow". The two baselines return `{"flagged": bool, "reasons": [...]}`.

## CLI

```bash
python -m trifecta scan                      # this machine (read-only), current folder as project
python -m trifecta scan --home examples/demo-home --project examples/demo-home/projects/shop
python -m trifecta scan --json               # the report JSON
python -m trifecta analyze case.json --json  # an estate JSON, no config files involved
python -m trifecta flows                     # findings of the last scan
python -m trifecta explain F-3f9a1c          # the path, hop by hop, with the Cypher that found it
python -m trifecta fix                       # smallest set of changes that breaks every flow
python -m trifecta diff                      # what the last scan opened or closed
python -m trifecta check claude-code Bash    # would this call complete a flow?
python -m trifecta cypher [name]             # named queries
python -m trifecta web                       # http://127.0.0.1:8770, serves web/ and the API
python -m trifecta load                      # rebuild data/trifecta.rl from the demo estate
```

## Web API (served by `python -m trifecta web`)

| Endpoint | Returns |
|---|---|
| `GET /` | `web/index.html` (static files under `web/`) |
| `GET /api/report` | the report JSON for the open graph |
| `GET /api/report?exclude=<id>,<id>` | what-if report without those server or tool ids |
| `GET /api/cypher` | `[{"name", "question", "cypher"}]` |
| `GET /api/cypher?name=<name>` | `{"name", "question", "cypher", "columns", "rows"}` |

`web/sample-report.json` is a committed copy of the demo report, so the page also works
when opened without the server (fall back to it when `/api/report` fails).
