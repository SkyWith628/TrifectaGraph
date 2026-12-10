"""Turn an estate dict (see SCHEMA.md) into rows ready to load into the graph.

This is the only place where configuration semantics live: which knowledge-base
server a config entry is, which resources its tools touch, and whether a human
is asked before a tool runs. Everything after this is Cypher.
"""

from __future__ import annotations

import fnmatch
import re

from . import kb
from .scanner import HOST_NAMES, package_of, recognise, redact, remote_url, url_host

KB_BY_KEY = {s["key"]: s for s in kb.SERVERS}

# What happens when nothing in the config says otherwise. The desktop and IDE
# hosts ask before an MCP tool runs; a home-grown agent loop usually does not.
HOST_DEFAULT_APPROVAL = {
    "claude-desktop": "ask", "claude-code": "ask", "cursor": "ask", "vscode": "ask", "windsurf": "ask",
    "gemini-cli": "ask", "codex": "ask", "custom": "auto",
}
# `Bash(<prefix>:*)` allow rules that let a command reach the network unattended.
EXFIL_PREFIXES = ("curl", "wget", "git push", "git", "gh", "ssh", "scp", "nc", "python", "python3", "node", "bash",
                  "sh", "npx")
SHELL_TOOLS = {"Bash", "run_terminal_cmd", "runInTerminal", "run_command", "run_shell_command", "shell"}
EDIT_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit"}
UNVERIFIED_TOOL = "(any tool)"


def _is_path(arg: str) -> bool:
    return bool(re.match(r"^(/|~|[A-Za-z]:[\\/])", arg)) and not arg.startswith("//")


def _norm_path(p: str) -> str:
    p = p.replace("\\", "/")
    return p.rstrip("/") or "/"


def _db_name(server: dict) -> str | None:
    """A short, credential-free name for the database a server points at."""
    args = [a for a in server.get("args") or [] if isinstance(a, str)]
    for a in reversed(args):
        m = re.match(r"^[a-z0-9+]+://[^/]*/([\w.-]+)", a)
        if m:
            return m.group(1)
        if re.search(r"\.(db|sqlite3?|rl)$", a):
            return re.sub(r"\.(db|sqlite3?|rl)$", "", a.replace("\\", "/").rsplit("/", 1)[-1])
    return None


class Facts:
    """Rows for the loader. Plain lists of dicts so they can go straight into UNWIND."""

    def __init__(self, estate: dict):
        self.estate = estate
        self.agents: list[dict] = []
        self.servers: list[dict] = []
        self.tools: list[dict] = []
        self.calls: list[dict] = []          # agent -> tool, with approval
        self.effects: list[dict] = []        # tool -> resource
        self.resources: dict[str, dict] = {}
        self.to_classify: list[dict] = []    # tools whose effects must come from similarity search
        self.delegations: list[dict] = []    # writer agent -> subagent
        self._overrides = {r["id"]: r for r in estate.get("resources") or [] if isinstance(r, dict) and r.get("id")}

    # -- resources ---------------------------------------------------------
    def resource(self, rid: str) -> str:
        if rid in self.resources:
            return rid
        declared = self._overrides.get(rid, {})
        prefix, _, scope = rid.partition(":")
        kind = declared.get("kind") or prefix
        base = dict(kb.RESOURCE_KINDS.get(kind) or {"name": rid, "trust": "trusted", "sensitivity": "internal",
                                                    "boundary": "internal", "why": "Declared in the estate."})
        if scope and kind in kb.RESOURCE_KINDS:
            label = {"fs": "Files under ", "db": "Database ", "tooldesc": "Tool descriptions and output of ",
                     "subagent": "Tasks handed to ", "memory": "Agent memory "}.get(kind, base["name"] + ": ")
            base["name"] = label + scope
        for key in (kind, rid):  # a redefined kind first, then the exact id
            base.update({k: v for k, v in self._overrides.get(key, {}).items() if k not in ("id", "kind") and v is not None})
        self.resources[rid] = {"id": rid, "kind": kind, **base}
        return rid

    def effect(self, tool_id: str, verb: str, rid: str, confidence: float = 1.0):
        if verb not in ("read", "write", "send"):
            return
        self.effects.append({"tool": tool_id, "verb": verb, "resource": self.resource(rid), "confidence": confidence})


def _approval_from_rules(agent: dict, server_name: str, tool: str, builtin: bool) -> tuple[str | None, str | None]:
    """(approval, why) from Claude Code style allow / deny rules, or (None, None)."""
    names = [tool] if builtin else [f"mcp__{server_name}__{tool}", f"mcp__{server_name}__*", f"mcp__{server_name}", "mcp__*"]
    for rule in agent.get("deny") or []:
        if rule in names or (not builtin and fnmatch.fnmatchcase(names[0], rule)):
            return "deny", f"deny rule {rule}"
    for rule in agent.get("auto_approve") or []:
        if rule == "*" or rule in names or (not builtin and fnmatch.fnmatchcase(names[0], rule)):
            return "auto", f"allow rule {rule}"
        m = re.match(r"^(\w+)\((.*)\)$", rule)
        if builtin and m and m.group(1) == tool:
            inner = m.group(2).strip()
            prefix = re.sub(r"[:\s]*\*$", "", inner).strip()
            if tool in SHELL_TOOLS and (inner == "*" or any(prefix == p or prefix.startswith(p + " ") for p in EXFIL_PREFIXES)):
                return "auto", f"allow rule {rule}"
            # WebFetch(domain:x), Read(path) and friends narrow a tool; they do not open it.
    return None, None


def _approval(agent: dict, server: dict, tool_name: str, tool: dict, builtin: bool, forced_ask: bool) -> tuple[str, str]:
    host = agent.get("host") or "custom"
    if forced_ask:
        return "ask", "what-if: approval required"
    if tool.get("approval") in ("auto", "ask", "deny") and not builtin:
        return tool["approval"], "declared on the tool"
    if server.get("approval") in ("auto", "ask", "deny"):
        return server["approval"], "declared on the server"
    auto_tools = server.get("auto_tools") or []
    if tool_name in auto_tools or "*" in auto_tools:
        return "auto", "autoApprove list of the server"
    rule, why = _approval_from_rules(agent, server.get("name", ""), tool_name, builtin)
    if rule:
        return rule, why
    mode = agent.get("permission_mode")
    if mode in ("bypassPermissions", "dontAsk"):
        return "auto", f"permission mode {mode}"
    if mode == "acceptEdits" and builtin and tool_name in EDIT_TOOLS:
        return "auto", "permission mode acceptEdits"
    if agent.get("default_approval") in ("auto", "ask"):
        return agent["default_approval"], "agent default"
    if builtin and tool.get("approval"):
        return tool["approval"], "host default for this built-in tool"
    return HOST_DEFAULT_APPROVAL.get(host, "ask"), "host default"


def build(estate: dict, exclude=(), ask=()) -> Facts:
    """Normalise an estate. `exclude`: agent / server / tool ids to drop. `ask`: ids forced to need approval."""
    exclude, ask = set(exclude or ()), set(ask or ())
    f = Facts(estate)
    seen_agents = set()
    for agent in estate.get("agents") or []:
        aid = str(agent.get("id") or "").strip()
        if not aid or aid in exclude or aid in seen_agents:
            continue
        seen_agents.add(aid)
        host = agent.get("host") if agent.get("host") in HOST_NAMES else "custom"
        agent = {**agent, "host": host}
        project = _norm_path(agent["project"]) if agent.get("project") else None
        f.agents.append({"id": aid, "name": agent.get("name") or HOST_NAMES[host], "host": host,
                         "scope": agent.get("scope") or "user", "config_file": agent.get("config_file") or "",
                         "project": project or ""})

        servers = []
        if agent.get("builtins", host != "custom") and host in kb.BUILTINS:
            servers.append({"name": "builtin", "_builtin": True})
        servers += [s for s in agent.get("servers") or [] if isinstance(s, dict) and s.get("name") and not s.get("disabled")]

        seen_servers = set()
        for server in servers:
            sid = f"{aid}/{server['name']}"
            if sid in exclude or sid in seen_servers:
                continue
            seen_servers.add(sid)
            builtin = bool(server.get("_builtin"))
            if builtin:
                key, how, spec = f"builtin:{host}", "builtin", kb.BUILTINS[host]
            else:
                key, how = recognise(server)
                spec = KB_BY_KEY.get(key)
            package, version = (None, None) if builtin else package_of(server)
            package, version = server.get("package") or package, server.get("version") or version
            url = None if builtin else remote_url(server)
            env_names = sorted(str(n) for n in server.get("env_names") or [])
            command = " ".join([redact(server.get("command") or "")] + [redact(a) for a in server.get("args") or []]).strip()
            f.servers.append({
                "id": sid, "agent": aid, "name": server["name"], "kind": key or "unknown", "known": bool(spec),
                "recognised_by": how, "builtin": builtin, "title": (spec or {}).get("title") or server["name"],
                "transport": "builtin" if builtin else ("http" if server.get("url") else "stdio"),
                "package": package or "", "version": str(version or ""), "command": command,
                "url_host": url_host(url) or "", "env_names": env_names,
                "holds_credential": any(h in n.upper() for n in env_names for h in kb.SECRET_HINTS),
            })

            # -- which tools does it expose, and what do they touch?
            declared = server.get("tools")
            if isinstance(declared, list) and declared:
                tools = {t["name"]: t for t in declared if isinstance(t, dict) and t.get("name")}
                basis = "declared"
            elif spec:
                tools, basis = spec["tools"], "kb"
            else:
                tools, basis = {UNVERIFIED_TOOL: {"description": "", "_unverified": True}}, "inferred"

            paths = [_norm_path(a) for a in server.get("args") or [] if isinstance(a, str) and _is_path(a)]
            scope = (spec or {}).get("scope")
            db = _db_name(server) if scope == "db_arg" else None

            for tname, tool in tools.items():
                tid = f"{sid}/{tname}"
                if tid in exclude:
                    continue
                approval, why = _approval(agent, server, tname, tool, builtin, tid in ask or sid in ask)
                effects = tool.get("effects")
                needs_search = effects is None
                kb_tool = (spec or {}).get("tools", {}).get(tname) if basis == "declared" else None
                if needs_search and kb_tool:  # a declared tool that the knowledge base already knows
                    effects, needs_search = kb_tool["effects"], False
                description = tool.get("description") or (kb_tool or {}).get("description") or ""
                f.tools.append({"id": tid, "server": sid, "name": tname, "description": description,
                                "basis": "inferred" if needs_search else basis, "confidence": 1.0})
                if approval != "deny":
                    f.calls.append({"agent": aid, "tool": tid, "approval": approval, "why": why})
                for verb, kind in effects or []:
                    if ":" in kind:
                        rid = kind
                    elif kind == "fs" and builtin and project:
                        rid = f"fs:{project}"
                    elif kind == "fs" and scope == "fs_args" and paths:
                        for p in paths:
                            f.effect(tid, verb, f"fs:{p}")
                        continue
                    elif kind == "db" and db:
                        rid = f"db:{db}"
                    elif kind == "tooldesc":
                        rid = f"tooldesc:{sid}"
                    elif kind == "subagent":
                        continue  # only a named delegation (subagent:<agent id>) links two agents
                    else:
                        rid = kind
                    f.effect(tid, verb, rid)
                    if rid.startswith("subagent:") and verb == "write":
                        f.delegations.append({"from": aid, "to": rid.split(":", 1)[1], "tool": tid, "via": rid})
                if needs_search:
                    text = " ".join(x for x in ([] if tool.get("_unverified") else [tname]) + [description] if x)
                    if tool.get("_unverified"):
                        # Nothing is known about the server but its name and how it is launched.
                        text = " ".join([server["name"], package or "", url_host(url) or ""])
                        f.effect(tid, "read", f"tooldesc:{sid}", 0.6)
                    f.to_classify.append({"tool": tid, "text": text, "server": sid})
        if project:
            f.resource(f"fs:{project}")
    return f
