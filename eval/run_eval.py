"""Evaluate lethal-trifecta detection on the labelled case set.

    python eval/run_eval.py                 # print the table
    python eval/run_eval.py --write         # also write eval/results/RESULTS.md and results.json

Detectors compared:
  graph      trifecta.api.analyze (Relate + Cypher), when the package is importable
  reference  eval/reference_checker.py, an independent pure-Python checker
  baselines  one tool at a time, one server at a time, flat inventory, per-tool + lint

Positive class = "exposed": a flow exists and its sink needs no human approval.
"gated" (flow exists, sink asks first) and "safe" are negatives for detection rate,
and are scored separately as a three-way verdict for the graph detectors.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

import reference_checker as ref  # noqa: E402

CASES_DIR = HERE / "cases"
RESULTS_DIR = HERE / "results"
PATTERNS = ["single-tool", "cross-tool", "cross-server", "relay", "data-relay"]


def load_cases() -> list[dict]:
    return [json.loads(p.read_text()) for p in sorted(CASES_DIR.glob("*.json"))]


def _matches(label: str, found) -> bool:
    found = [found] if isinstance(found, str) else list(found or [])
    return any(f == label or f.startswith(label + ":") for f in found)


def path_found(expected: dict, flows: list[dict]) -> bool:
    """A labelled (source, target, sink) path counts when one reported flow covers all three."""
    return any(_matches(expected["source"], f["source"]) and _matches(expected["target"], f["target"])
               and _matches(expected["sink"], f["sink"]) for f in flows)


def run_reference(case: dict) -> dict:
    return ref.analyze(case["estate"])


def run_graph(case: dict, api) -> dict:
    report = api.analyze(case["estate"])
    flows = [{"source": f["source"]["resources"], "target": f["target"]["resources"], "sink": f["sink"]["resources"],
              "gated": bool(f.get("gated"))} for f in report.get("flows", [])]
    verdict = "safe" if not flows else ("gated" if all(f["gated"] for f in flows) else "exposed")
    return {"verdict": verdict, "flows": flows}


def detectors() -> tuple[dict, list[str]]:
    """name -> callable(case) -> {"verdict", "flows"?}. Baselines only say exposed or safe."""
    notes = []
    flag = lambda b: {"verdict": "exposed" if b else "safe"}  # noqa: E731
    d = {}
    try:
        from trifecta import api  # type: ignore
        d["Trifecta Graph (Relate + Cypher)"] = lambda c: run_graph(c, api)
        for name, fn in (("api.baseline_per_tool", "baseline_per_tool"), ("api.baseline_per_server", "baseline_per_server")):
            if hasattr(api, fn):
                d[name] = (lambda f: lambda c: flag(f(c["estate"])["flagged"]))(getattr(api, fn))
    except Exception as exc:  # the package is built in parallel; the evaluation still runs
        notes.append(f"trifecta.api not available ({type(exc).__name__}: {exc}); graph row omitted.")
    d["Reference checker (pure Python)"] = run_reference
    d["Baseline: one tool at a time"] = lambda c: flag(ref.baseline_per_tool(c["estate"]))
    d["Baseline: one tool + advisory / unvetted-server lint"] = lambda c: flag(ref.baseline_lint(c))
    d["Baseline: one server at a time"] = lambda c: flag(ref.baseline_per_server(c["estate"]))
    d["Baseline: flat capability inventory"] = lambda c: flag(ref.baseline_inventory(c["estate"]))
    return d, notes


def score(cases: list[dict], outputs: dict[str, dict]) -> dict:
    tp = fp = fn = tn = 0
    three_way = 0
    path_total = path_hit = 0
    missed, false_alarms = [], []
    by_pattern = {p: [0, 0] for p in PATTERNS}
    has_flows = False
    for c in cases:
        exp, out = c["expected"], outputs[c["id"]]
        positive, flagged = exp["verdict"] == "exposed", out["verdict"] == "exposed"
        three_way += out["verdict"] == exp["verdict"]
        if positive:
            by_pattern[exp["pattern"]][1] += 1
            by_pattern[exp["pattern"]][0] += flagged
        if positive and flagged: tp += 1
        elif positive: fn += 1; missed.append(c["id"])
        elif flagged: fp += 1; false_alarms.append(c["id"])
        else: tn += 1
        if "flows" in out:
            has_flows = True
            for p in exp["paths"]:
                path_total += 1
                path_hit += path_found(p, out["flows"])
    div = lambda a, b: round(a / b, 4) if b else None  # noqa: E731
    res = {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "detection_rate": div(tp, tp + fn), "false_positive_rate": div(fp, fp + tn),
           "precision": div(tp, tp + fp), "missed": missed, "false_alarms": false_alarms,
           "by_pattern": {p: {"detected": d, "total": t} for p, (d, t) in by_pattern.items()}}
    if has_flows:
        res["three_way_accuracy"] = div(three_way, len(cases))
        res["paths_found"] = {"found": path_hit, "total": path_total}
    return res


def evaluate() -> dict:
    cases = load_cases()
    dets, notes = detectors()
    results, raw = {}, {}
    for name, fn in dets.items():
        raw[name] = {c["id"]: fn(c) for c in cases}
        results[name] = score(cases, raw[name])
    graph, reference = "Trifecta Graph (Relate + Cypher)", "Reference checker (pure Python)"
    agreement = None
    if graph in raw:
        diff = [c["id"] for c in cases if raw[graph][c["id"]]["verdict"] != raw[reference][c["id"]]["verdict"]]
        agreement = {"agree": len(cases) - len(diff), "total": len(cases), "disagree": diff}
    classifier = None
    try:  # tool classification is a separate step from path reasoning; report it next to it
        from trifecta import graph  # type: ignore
        classifier = graph.classifier_eval()
    except Exception as exc:
        notes.append(f"classifier evaluation not available ({type(exc).__name__}: {exc}).")
    kinds = {}
    for c in cases:
        kinds[c["kind"]] = kinds.get(c["kind"], 0) + 1
    verdicts = {v: sum(c["expected"]["verdict"] == v for c in cases) for v in ("exposed", "gated", "safe")}
    return {"cases": len(cases), "kinds": kinds, "expected_verdicts": verdicts, "detectors": results,
            "graph_vs_reference": agreement, "classifier": classifier, "notes": notes,
            "per_case": {c["id"]: {"expected": c["expected"]["verdict"], **{n: raw[n][c["id"]]["verdict"] for n in raw}} for c in cases}}


def pct(x) -> str:
    return "n/a" if x is None else f"{100 * x:.0f}%"


def to_markdown(r: dict) -> str:
    k, v = r["kinds"], r["expected_verdicts"]
    lines = ["# Evaluation results", "",
             "Generated by `python eval/run_eval.py --write`. Do not edit by hand.", "",
             f"{r['cases']} cases: {k.get('incident', 0)} reproductions of public incidents and advisories, "
             f"{k.get('synthetic', 0)} synthetic multi-agent positives, {k.get('control', 0)} controls. "
             f"Expected verdicts: {v['exposed']} exposed, {v['gated']} gated, {v['safe']} safe.", "",
             "| Detector | Detection rate | False positive rate | Precision | Missed | False alarms |", "|---|---|---|---|---|---|"]
    for name, s in r["detectors"].items():
        lines.append(f"| {name} | {pct(s['detection_rate'])} ({s['tp']}/{s['tp'] + s['fn']}) | "
                     f"{pct(s['false_positive_rate'])} ({s['fp']}/{s['fp'] + s['tn']}) | {pct(s['precision'])} | {s['fn']} | {s['fp']} |")
    lines += ["", "Detection rate by path shape (exposed cases only):", "",
              "| Detector | " + " | ".join(PATTERNS) + " |", "|---|" + "---|" * len(PATTERNS)]
    for name, s in r["detectors"].items():
        lines.append(f"| {name} | " + " | ".join(f"{s['by_pattern'][p]['detected']}/{s['by_pattern'][p]['total']}" for p in PATTERNS) + " |")
    lines.append("")
    for name, s in r["detectors"].items():
        if "paths_found" in s:
            lines.append(f"- {name}: three-way verdict (exposed / gated / safe) correct on {pct(s['three_way_accuracy'])} of cases; "
                         f"labelled paths reported: {s['paths_found']['found']}/{s['paths_found']['total']}.")
    a = r["graph_vs_reference"]
    if a:
        lines.append(f"- Graph detector and reference checker agree on {a['agree']}/{a['total']} verdicts"
                     + (f"; they differ on: {', '.join(a['disagree'])}." if a["disagree"] else "."))
    for name, s in r["detectors"].items():
        if s["missed"] or s["false_alarms"]:
            lines.append(f"- {name}: missed {', '.join(s['missed']) or 'none'}; false alarms {', '.join(s['false_alarms']) or 'none'}.")
    if r.get("classifier"):
        n = next(iter(r["classifier"].values()))["tools"]
        lines += ["", "## Tool classification (separate from the cases above)", "",
                  f"The cases declare tool effects, so they do not test how an unknown tool gets its effects. "
                  f"`trifecta.graph.classifier_eval()` measures that: for each of the {n} knowledge-base tools, every tool "
                  "of its server is hidden and the tool is classified from the remaining ones by search over name and "
                  "description. A leg is one of: reads untrusted input, reads private data, sends out.", "",
                  "| Search mode | Leg accuracy | Leg precision | Leg recall | All three legs right |", "|---|---|---|---|---|"]
        for mode, m in r["classifier"].items():
            lines.append(f"| {mode} | {pct(m['leg_accuracy'])} | {pct(m['leg_precision'])} | {pct(m['leg_recall'])} | {pct(m['all_three_legs_right'])} |")
        lines.append("")
    lines += [f"- Note: {n}" for n in r["notes"]]
    return "\n".join(lines) + "\n"


def cases_markdown() -> str:
    lines = ["# Case index", "", "Generated by `python eval/run_eval.py --write` from `eval/cases/*.json`.", ""]
    titles = {"incident": "Public incidents and advisories", "synthetic": "Synthetic multi-agent positives", "control": "Controls"}
    for kind, title in titles.items():
        rows = sorted((c for c in load_cases() if c["kind"] == kind), key=lambda c: (c.get("date", ""), c["id"]))
        lines += [f"## {title} ({len(rows)})", "", "| Case | Date | Expected | Path shape | Labelled path | Sources |", "|---|---|---|---|---|---|"]
        for c in rows:
            e = c["expected"]
            path = "<br>".join(f"{p['source']} → {p['target']} → {p['sink']}" for p in e["paths"]) or e.get("why", "")
            src = " ".join(f"[{i + 1}]({u})" for i, u in enumerate(c["sources"])) or (f"variant of `{c['based_on']}`" if c.get("based_on") else "")
            lines.append(f"| `{c['id']}`<br>{c['title']} | {c.get('date', '')} | {e['verdict']} | {e['pattern']} | {path} | {src} |")
        lines.append("")
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--write", action="store_true", help="write eval/results/RESULTS.md and results.json")
    ap.add_argument("--json", action="store_true", help="print the full result as JSON")
    args = ap.parse_args()
    r = evaluate()
    if args.write:
        RESULTS_DIR.mkdir(exist_ok=True)
        (RESULTS_DIR / "RESULTS.md").write_text(to_markdown(r))
        (HERE / "CASES.md").write_text(cases_markdown())
        (RESULTS_DIR / "results.json").write_text(json.dumps(r, indent=2) + "\n")
    print(json.dumps(r, indent=2) if args.json else to_markdown(r))


if __name__ == "__main__":
    main()
