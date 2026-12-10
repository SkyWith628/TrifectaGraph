# web/

The Trifecta Graph screen: one static page that reads the report JSON from
[`SCHEMA.md`](../SCHEMA.md). No build step, no CDN, no keys.

```bash
python -m trifecta web              # http://127.0.0.1:8770, live report
python -m http.server -d web 8770   # without the engine: committed sample report
```

Opening `web/index.html` from disk works too, and you can drop any report JSON on the page.

## What you get

- **Flows, worst first.** Pick one and the graph lights up its legs: amber for untrusted
  input, violet for private data, red for the way out. The right panel names the tool,
  the server and whether a human has to approve the call.
- **What if.** Set a tool or server to "Ask first" or "Off". Flows that lose a leg are
  cut; flows whose exit now asks a human count as gated. "Apply the smallest fix" plays
  the report's `fix_plan` step by step.
- **Since the last scan.** New servers, new flows, flows that lost their approval gate.
- **Cypher.** The query behind each answer, with result rows when the engine is running.

## Data sources

Tried in order: `?report=<url>`, `GET api/report`, `sample-report.json`, then the copy in
`sample-report.js` (browsers will not fetch JSON from `file://`). After changing
`sample-report.json`, run `node web/tools/build-sample.mjs`.

What-if is computed in the page so it stays instant. A flow is cut when its entry or exit
server is off, when every tool listed for that leg is off, or when every server it can
read private data through is off. It is gated when its exit asks first. If
`api/report?exclude=...&ask=...` is reachable, the engine's answer replaces the local one.

## Files

| File | |
|---|---|
| `index.html`, `styles.css` | Markup and styles. IBM Plex (OFL) is vendored in `fonts/`. |
| `logic.js` | Report parsing, what-if, cut-point ranking. No DOM. |
| `layout.js` | Force layout with a fixed seed. |
| `app.js` | Rendering and interaction. Report text is never inserted as HTML. |
| `test/logic.test.mjs` | `node --test web/test/*.mjs` |
