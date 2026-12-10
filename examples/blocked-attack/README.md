# A blocked attack, step by step

A project where Claude Code may use `WebFetch`, `Read` and `Bash(curl:*)` without asking
(`project/.claude/settings.json`), and a vendor page with an instruction hidden in it
(`project/docs/vendor-setup.html`). Each permission is ordinary. Together they let a web
page read `.env` and post it.

```bash
python examples/blocked-attack/replay.py
```

The script scans the project into a temporary graph, then feeds the hook the three
`PreToolUse` events an injected session would produce. The first two pass. The third,
the `curl`, comes back as `ask` with the reason, because of what the session has already
read. The same `curl` in a fresh session passes.

This is a replay of hook events, not a live model run: no agent is started, no tool is
executed and nothing is sent anywhere. The `.env` it writes holds a placeholder.

## Try it in a real session

Scan your project, then add the hook to `.claude/settings.json`:

```json
{
  "hooks": {
    "PreToolUse": [
      {"matcher": "*", "hooks": [{"type": "command", "command": "python -m trifecta hook"}]}
    ]
  }
}
```

The hook reads `.trifecta/graph.rl` (pass `--db` for another store) and needs `trifecta`
importable from where Claude Code runs it, so `pip install -e .` first. It only ever
answers `ask`; it never approves a call on your behalf.
