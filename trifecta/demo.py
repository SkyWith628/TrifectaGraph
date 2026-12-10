"""Build the committed demo graph (data/trifecta.rl) from examples/demo-home.

Two scans are stored so that the history queries have something to show: the
estate as it was before two changes, then the estate as it is in the files.
"""

from __future__ import annotations

import copy
from pathlib import Path

from . import api, graph

BEFORE_LABEL = "before: no team-notes server, github and curl still needed approval"
NOW_LABEL = "now: team-notes added in Cursor; mcp__github__* and Bash(curl:*) allowed in Claude Code"
OPENED_RULES = {"mcp__github__*", "Bash(curl:*)"}


def estates() -> tuple[dict, dict]:
    now = api.discover(api.DEMO_HOME, api.DEMO_PROJECT)
    before = copy.deepcopy(now)
    for agent in before["agents"]:
        agent["servers"] = [s for s in agent["servers"] if s["name"] != "team-notes"]
        if agent.get("auto_approve"):
            agent["auto_approve"] = [r for r in agent["auto_approve"] if r not in OPENED_RULES]
    return before, now


def build(path: Path | str = api.DEMO_DB) -> dict:
    path = Path(path)
    if path.exists():
        path.unlink()
    before, now = estates()
    db = graph.connect(path)
    try:
        api.analyze(before, db=db, label=BEFORE_LABEL, at="2026-12-03T09:00:00Z")
        return api.analyze(now, db=db, label=NOW_LABEL, at="2026-12-10T09:00:00Z")
    finally:
        db.close()
