# Demo video script (target 1:50, hard limit 2:00)

Recorded video: https://youtu.be/KqxROVEQUJk

Recording: browser (web view at 1440 px wide) plus one terminal with a large font. English narration, about 250 words (an ElevenLabs clone of the author's own voice; disclosed in the README and on Devpost). No music, or licence-free only. Upload public on YouTube, viewable without login.

Before recording:

```bash
git clone https://github.com/SkyWith628/TrifectaGraph && cd TrifectaGraph
python -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt
python -m trifecta web        # http://127.0.0.1:8770, opens the committed graph
```

| Time | Screen | Narration |
|---|---|---|
| 0:00 | `examples/demo-home` config files: fetch, postgres, github side by side | "A web fetcher. A database reader. A GitHub server. Each one is fine. Together, one hidden line in a web page can make your agent read your secrets and post them. That's the lethal trifecta, and no per-tool check sees it, because it isn't in any tool. It's in the path." |
| 0:18 | Terminal: `python -m trifecta scan --home examples/demo-home ...`, summary lines | "Trifecta Graph reads your real agent configs, read-only, into an embedded Relate graph. This laptop runs Claude Code, Cursor and Claude Desktop: twenty-eight flows, eight where nothing asks a human." |
| 0:33 | Web view, click the first Critical flow; path lights up | "Each flow is a path: untrusted input, private data, a way out. Here a public issue reaches the orders database and leaves through a curl command that was allow-listed." |
| 0:48 | Click a High flow "Cursor to Claude Code" | "This one no checklist finds. It starts in Cursor, crosses a shared folder, and finishes in Claude Code. Two agents, one path, found by a quantified path pattern." |
| 1:02 | "Browse the Cypher" panel, the detect query | "The detection is Cypher you can read and run. Every answer in this tool is a named query." |
| 1:12 | "Apply the smallest fix" in the what-if panel; unattended flows drop to zero | "The fix is a graph question too. Not 'uninstall everything': two allow rules put the human back in the loop on all eight, verified by running the detection again." |
| 1:27 | Terminal: `python -m trifecta diff --db data/trifecta.rl` | "Scans live in the graph, so it shows what changed: one new server and two widened rules took this machine from zero unattended flows to eight." |
| 1:38 | Real Claude Code session with the hook installed; the hook stops the allow-listed curl and asks | "In a real Claude Code session, I asked for that allow-listed curl myself. The hook stopped it and asked, because of what the session had read." |
| 1:45 | Evaluation table in the README | "On forty-seven cases, twenty-five of them published incidents plus synthetic and safe controls: thirty of thirty found, zero false alarms. One tool at a time finds six." |
| 1:53 | Closing card with the repository URL | "Trifecta Graph. Open source, no API key, runs in sixty seconds." |

Flow ids worth showing: `F-1e7930` (critical, public issue to `Bash`), `F-24fa9d` (high, Cursor to Claude Code, with CVE-2025-6514 on the path).

Fallback if the web view cannot be recorded: terminal only, in this order: `scan`, `explain F-24fa9d`, `fix`, `diff --db data/trifecta.rl`, `cypher detect`, `examples/blocked-attack/replay.py`.

Note on the 1:38 scene: in the recorded session the model refused the page's hidden instruction by itself, and the curl was then requested directly by the user. The narration says so; do not describe it as the model being fooled. Record: `examples/blocked-attack/LIVE.md`.
