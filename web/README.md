# web/ : the TrifectaGraph screen

One static page that reads the report JSON described in [`SCHEMA.md`](../SCHEMA.md) and
shows three things:

1. **Flows, worst first.** Every way untrusted content can reach private data and leave.
2. **The path.** Pick a flow and the graph lights up its legs: amber for untrusted input,
   violet for private data, red for the way out. The panel on the right says which tool
   makes each leg possible, on which server, and whether a human has to approve the call.
3. **What if.** Set any tool or server to "Ask first" or "Off" and watch what happens:
   flows that lose a leg are cut, flows whose exit now asks a human count as gated.
   "Apply the smallest fix" plays the report's `fix_plan` one step at a time.

The header counts open flows and, separately, the ones that run with no approval at all.
The overview also says what changed since the previous scan.

"Browse the Cypher" shows the query behind the answer.

## Run it

```bash
python -m trifecta web        # http://127.0.0.1:8770, live report and what-if from the engine
```

No build step, no CDN, no keys. Without the engine the page still works:

```bash
python -m http.server -d web 8770   # serves the committed sample report
```

or open `web/index.html` straight from disk, or drop any report JSON on the page.

## Where the data comes from

The page tries, in order: `?report=<url>`, `GET api/report`, `sample-report.json`, and
finally the copy embedded in `sample-report.js` (browsers will not fetch JSON from
`file://`). After changing `sample-report.json`, refresh the embedded copy:

```bash
node web/tools/build-sample.mjs
```

What-if is computed in the page (a flow is cut when the server of its entry or exit leg
is off, when every tool listed for that leg is off, or when every server it can read
private data through is off; it is gated when its exit asks first). When
`api/report?exclude=<id>,<id>&ask=<id>` is available the page asks the engine as well and
shows its answer.

## Files

| File | What it holds |
|---|---|
| `index.html`, `styles.css` | Markup and look. Fonts are IBM Plex (OFL), vendored in `fonts/`. |
| `logic.js` | Report parsing, what-if, cut-point ranking. No DOM. |
| `layout.js` | Deterministic force layout: outside world on top, agents in the middle, private data at the bottom. |
| `app.js` | Rendering and interaction. Report text is never inserted as HTML. |
| `test/logic.test.mjs` | `node --test web/test/*.mjs` |
