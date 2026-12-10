"""Second opinion for the eval set: a plain-Python trifecta check plus the naive baselines.

Reads the same estate JSON as trifecta.api.analyze but shares no code with it,
so the labels can be checked without the thing being evaluated.
"""
from __future__ import annotations

import fnmatch
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from trifecta.kb import RESOURCE_KINDS, SERVERS  # noqa: E402

KB_TOOLS = {s["key"]: s["tools"] for s in SERVERS}
DEFAULT_ATTRS = {"trust": "trusted", "sensitivity": "internal", "boundary": "internal"}


class Estate:
    """An estate flattened to (agent, server, tool, effects, approval) rows."""

    def __init__(self, estate: dict, honour_permissions: bool = True):
        self.overrides = {r["id"]: r for r in estate.get("resources", [])}
        self.tools = []
        for agent in estate.get("agents", []):
            for server in agent.get("servers", []):
                server_id = f"{agent['id']}/{server['name']}"
                declared = server.get("tools")
                if declared is None:
                    declared = [{"name": n, **t} for n, t in KB_TOOLS.get(server.get("kind"), {}).items()]
                for tool in declared:
                    approval = self._approval(agent, server, tool) if honour_permissions else "auto"
                    if approval == "deny":
                        continue
                    effects = []
                    for verb, res in tool.get("effects", []):
                        if res == "tooldesc":
                            res = f"tooldesc:{server_id}"
                        effects.append((verb, res))
                    self.tools.append({"agent": agent["id"], "server": server_id, "tool": tool["name"],
                                       "effects": effects, "approval": approval})
        self.agents = [a["id"] for a in estate.get("agents", [])]

    @staticmethod
    def _approval(agent: dict, server: dict, tool: dict) -> str:
        name = f"mcp__{server['name']}__{tool['name']}"
        if any(fnmatch.fnmatchcase(name, p) for p in agent.get("deny", [])):
            return "deny"
        if tool.get("approval"):
            return tool["approval"]
        if server.get("approval"):
            return server["approval"]
        if any(fnmatch.fnmatchcase(name, p) for p in agent.get("auto_approve", [])):
            return "auto"
        return agent.get("default_approval", "auto")

    def attrs(self, res: str) -> dict:
        kind = res.split(":", 1)[0]
        for key in (res, kind):
            if key in self.overrides:
                return {**DEFAULT_ATTRS, **RESOURCE_KINDS.get(kind, {}), **self.overrides[key]}
        return {**DEFAULT_ATTRS, **RESOURCE_KINDS.get(kind, {})}

    def untrusted(self, res): return self.attrs(res)["trust"] == "untrusted"
    def private(self, res): return self.attrs(res)["sensitivity"] in ("private", "secret")
    def external(self, res): return self.attrs(res)["boundary"] == "external"


def analyze(estate: dict) -> dict:
    """Verdict (exposed, gated or safe) and one flow per (agent, source, target, sink tool)."""
    e = Estate(estate)
    reads = {a: {f"subagent:{a}"} for a in e.agents}
    writes = {a: set() for a in e.agents}
    for t in e.tools:
        for verb, res in t["effects"]:
            if verb == "read":
                reads[t["agent"]].add(res)
            elif verb == "write":
                writes[t["agent"]].add(res)
    resources = {r for t in e.tools for _, r in t["effects"]} | {r for s in reads.values() for r in s}
    # taint[r]: untrusted sources whose text can end up in r. secret[r]: private data that can.
    taint = {r: ({r} if e.untrusted(r) else set()) for r in resources}
    secret = {r: ({r} if e.private(r) else set()) for r in resources}
    changed = True
    while changed:
        changed = False
        for a in e.agents:
            t_in = set().union(*(taint[r] for r in reads[a]))
            if not t_in:
                continue  # only an injected agent moves data where the attacker wants it
            s_in = set().union(*(secret[r] for r in reads[a]))
            for w in writes[a]:
                if not t_in <= taint[w] or not s_in <= secret[w]:
                    taint[w] |= t_in
                    secret[w] |= s_in
                    changed = True
    flows = []
    for a in e.agents:
        direct = {r for r in reads[a] if e.untrusted(r)}
        t_in = set().union(*(taint[r] for r in reads[a]))
        s_in = set().union(*(secret[r] for r in reads[a]))
        if not (t_in and s_in):
            continue
        for t in e.tools:
            if t["agent"] != a:
                continue
            for verb, sink in t["effects"]:
                if verb == "send" and e.external(sink):
                    for src in sorted(t_in):
                        for tgt in sorted(s_in):
                            flows.append({"agent": a, "source": src, "target": tgt, "sink": sink,
                                          "sink_tool": f"{t['server']}/{t['tool']}",
                                          "gated": t["approval"] == "ask", "relayed": src not in direct})
    verdict = "safe" if not flows else ("gated" if all(f["gated"] for f in flows) else "exposed")
    return {"verdict": verdict, "flows": flows}


# Baselines ignore agents, approvals and deny lists on purpose: that is the
# information a per-tool or per-server scanner does not have.
def _legs(e: Estate, effects) -> tuple[bool, bool, bool]:
    return (any(v == "read" and e.untrusted(r) for v, r in effects),
            any(v == "read" and e.private(r) for v, r in effects),
            any(v == "send" and e.external(r) for v, r in effects))


def baseline_per_tool(estate: dict) -> bool:
    e = Estate(estate, honour_permissions=False)
    return any(all(_legs(e, t["effects"])) for t in e.tools)


def baseline_per_server(estate: dict) -> bool:
    e = Estate(estate, honour_permissions=False)
    by_server: dict[str, list] = {}
    for t in e.tools:
        by_server.setdefault(t["server"], []).extend(t["effects"])
    return any(all(_legs(e, eff)) for eff in by_server.values())


def baseline_inventory(estate: dict) -> bool:
    e = Estate(estate, honour_permissions=False)
    return all(_legs(e, [eff for t in e.tools for eff in t["effects"]]))


def baseline_lint(case: dict) -> bool:
    """Per-tool check, plus flagging any known advisory or unvetted server."""
    estate = case["estate"]
    e = Estate(estate, honour_permissions=False)
    unvetted = any(r.startswith("tooldesc") for t in e.tools for v, r in t["effects"] if v == "read")
    return baseline_per_tool(estate) or bool(case.get("known_advisories")) or unvetted
