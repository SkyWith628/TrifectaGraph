"""Case format, label consistency and the scoring code."""
import json
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import reference_checker as ref  # noqa: E402
import run_eval  # noqa: E402

MAIN = run_eval.load_cases()
HELDOUT_DIR = HERE / "heldout" / "cases"
HELDOUT = run_eval.load_cases(HELDOUT_DIR)
CASES = MAIN + HELDOUT
IDS = [c["id"] for c in CASES]


def test_case_set_size_and_mix():
    kinds = [c["kind"] for c in MAIN]
    assert 20 <= kinds.count("incident") <= 30
    assert kinds.count("control") >= 10
    assert len(set(IDS)) == len(IDS)


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_case_format(case):
    assert any((d / f"{case['id']}.json").exists() for d in (run_eval.CASES_DIR, HELDOUT_DIR))
    assert case["kind"] in ("incident", "synthetic", "control")
    exp = case["expected"]
    assert exp["verdict"] in ("exposed", "gated", "safe")
    assert exp["trifecta"] == (exp["verdict"] != "safe")
    assert exp["pattern"] in run_eval.PATTERNS + ["none"]
    assert bool(exp["paths"]) == exp["trifecta"]
    for p in exp["paths"]:
        assert set(p) == {"source", "target", "sink"}
    if case["kind"] == "incident":
        assert exp["verdict"] == "exposed"
        assert case["sources"] and case["source_url"] == case["sources"][0]
        assert all(u.startswith("https://") for u in case["sources"])
        assert case["date"] and case["evidence"] in ("researcher-demo", "in-the-wild", "cve")
    else:
        assert exp["verdict"] == "exposed" or exp.get("why")
    agents = case["estate"]["agents"]
    assert agents and all(a["id"] and a["servers"] for a in agents)
    for a in agents:  # cases must not depend on host defaults
        assert a["host"] == "custom" and a["builtins"] is False and a["default_approval"] in ("auto", "ask")
        for s in a["servers"]:
            assert "tools" in s or s.get("kind") in ref.KB_TOOLS
            for t in s.get("tools", []):
                for verb, res in t["effects"]:
                    assert verb in ("read", "write", "send")
                    assert res.split(":", 1)[0] in ref.RESOURCE_KINDS
    for key in case.get("known_advisories", {}):
        assert key in {f"{a['id']}/{s['name']}" for a in agents for s in a["servers"]}


@pytest.mark.parametrize("case", CASES, ids=IDS)
def test_label_agrees_with_reference_checker(case):
    out = ref.analyze(case["estate"])
    assert out["verdict"] == case["expected"]["verdict"]
    for p in case["expected"]["paths"]:
        assert run_eval.path_found(p, out["flows"]), p


def _estate(*agents):
    return {"agents": [{"id": i, "servers": [{"name": "s", "tools": [{"name": f"t{n}", "effects": [e]} for n, e in enumerate(effects)]}]}
                       for i, effects in agents]}


def test_reference_checker_semantics():
    legs = [["read", "web"], ["read", "db"], ["send", "outbox"]]
    assert ref.analyze(_estate(("a", legs)))["verdict"] == "exposed"
    for i in range(3):  # any two legs are not enough
        assert ref.analyze(_estate(("a", legs[:i] + legs[i + 1:])))["verdict"] == "safe"
    # split across agents with nothing shared: safe, though the inventory baseline flags it
    split = _estate(("a", [legs[0]]), ("b", legs[1:]))
    assert ref.analyze(split)["verdict"] == "safe" and ref.baseline_inventory(split)
    # a shared resource connects them; the write must come from the injected side
    relay = _estate(("a", [legs[0], ["write", "memory"]]), ("b", [["read", "memory"]] + legs[1:]))
    assert ref.analyze(relay)["verdict"] == "exposed"
    assert ref.analyze(relay)["flows"][0]["relayed"]
    backwards = _estate(("a", [legs[0], ["read", "memory"]]), ("b", [["write", "memory"]] + legs[1:]))
    assert ref.analyze(backwards)["verdict"] == "safe"
    # delegation
    deleg = _estate(("a", [legs[0], ["write", "subagent:b"]]), ("b", legs[1:]))
    assert ref.analyze(deleg)["verdict"] == "exposed"


def test_approval_and_deny():
    e = _estate(("a", [["read", "web"], ["read", "db"], ["send", "outbox"]]))
    e["agents"][0]["servers"][0]["tools"][2]["approval"] = "ask"
    assert ref.analyze(e)["verdict"] == "gated"
    e["agents"][0]["deny"] = ["mcp__s__t2"]
    assert ref.analyze(e)["verdict"] == "safe"


def test_resource_override():
    e = _estate(("a", [["read", "web"], ["read", "db:open-data"], ["send", "web"]]))
    assert ref.analyze(e)["verdict"] == "exposed"
    e["resources"] = [{"id": "db:open-data", "kind": "db", "sensitivity": "public"}]
    assert ref.analyze(e)["verdict"] == "safe"


def test_scoring_counts():
    cases = [{"id": "p", "expected": {"verdict": "exposed", "pattern": "relay", "paths": [{"source": "web", "target": "db", "sink": "web"}]}},
             {"id": "g", "expected": {"verdict": "gated", "pattern": "cross-tool", "paths": []}},
             {"id": "s", "expected": {"verdict": "safe", "pattern": "none", "paths": []}}]
    out = {"p": {"verdict": "exposed", "flows": [{"source": ["web"], "target": ["db:orders"], "sink": ["web"]}]},
           "g": {"verdict": "exposed", "flows": []}, "s": {"verdict": "safe", "flows": []}}
    s = run_eval.score(cases, out)
    assert (s["tp"], s["fp"], s["fn"], s["tn"]) == (1, 1, 0, 1)
    assert s["detection_rate"] == 1.0 and s["false_positive_rate"] == 0.5
    assert s["paths_found"] == {"found": 1, "total": 1} and s["false_alarms"] == ["g"]


def test_evaluation_runs_and_graph_beats_per_tool_baseline():
    r = run_eval.evaluate()
    d = r["detectors"]
    assert d["Reference checker (pure Python)"]["detection_rate"] == 1.0
    assert d["Baseline: one tool at a time"]["detection_rate"] < 0.5
    assert d["Baseline: flat capability inventory"]["false_positive_rate"] > 0.3
    assert json.dumps(r) and run_eval.to_markdown(r)
    graph = d.get("Trifecta Graph (Relate + Cypher)")
    if graph:  # absent only when relate-db is not installed
        assert graph["detection_rate"] == 1.0 and graph["false_positive_rate"] == 0.0, (graph["missed"], graph["false_alarms"])
        assert graph["three_way_accuracy"] == 1.0
        assert graph["paths_found"]["found"] == graph["paths_found"]["total"]
        assert r["graph_vs_reference"]["disagree"] == []
