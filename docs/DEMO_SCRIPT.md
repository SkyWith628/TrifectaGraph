# Demo video script (target 1:50, hard limit 2:00)

> Draft. Numbers and on-screen names marked `TBD` come from the committed example graph.

Recording: browser (web view) plus one terminal. English narration. No music, or licence-free only. Upload public on YouTube, viewable without login.

| Time | Screen | Narration |
|---|---|---|
| 0:00 | Three innocent-looking MCP servers in a config file | "A web fetcher. A file reader. A Slack poster. Each one is fine. Together, one hidden line on a web page can make your agent read your secrets and send them out. That's the lethal trifecta, and no per-tool scanner sees it, because it isn't in any tool. It's in the path." |
| 0:20 | Terminal: one scan command, result summary | "Trifecta Graph reads your real agent config, read-only, and builds a Relate graph: agent, server, tool, capability, data." |
| 0:32 | The Cypher query on screen, then results | "Detection is one Cypher pattern: untrusted input, private data, and a way out, reachable by the same agent. TBD paths in this setup." |
| 0:50 | Web view: path highlighted across three servers | "Here is one. A page fetched here, a key read there, posted out here. Three servers, one path." |
| 1:05 | Choke-point panel, toggle a tool off, paths vanish | "Which fix matters? A second query ranks tools by paths through them. Turn off this one tool and TBD of TBD paths are gone." |
| 1:20 | Diff view: new server added, new paths in red | "Install a new server, scan again, and the graph shows exactly which paths opened since yesterday." |
| 1:32 | Agent session calling the MCP tool, getting a warning | "And the agent can read its own risk graph over Relate's MCP server, and ask before a call: does this complete a path?" |
| 1:43 | Evaluation table | "On TBD cases from published incidents: TBD detected, versus TBD for a per-tool check." |
| 1:52 | Repo page, `relate` topic visible | "Trifecta Graph. Open source, no API key, runs in sixty seconds. Link below." |
