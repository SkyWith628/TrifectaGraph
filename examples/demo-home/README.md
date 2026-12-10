# Demo home

A made-up home directory (it stands for `/Users/dana`) with the agent configuration of
three hosts, used by `python -m trifecta scan --home examples/demo-home --project examples/demo-home/projects/shop`.

| File | Host |
|---|---|
| `Library/Application Support/Claude/claude_desktop_config.json` | Claude Desktop: filesystem (whole home), gmail |
| `.cursor/mcp.json` | Cursor: fetch, team-notes (remote, through an old mcp-remote), page-scraper (unknown local script) |
| `.claude.json`, `.claude/settings.json` | Claude Code, user scope: memory server, `Bash(curl:*)` allowed |
| `projects/shop/.mcp.json`, `projects/shop/.claude/settings.json` | Claude Code, project scope: github and postgres, github tools auto-approved |

Every credential in these files is a placeholder; the scanner keeps the names of
environment variables and never their values.
