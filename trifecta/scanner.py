"""Read agent configuration files (read-only) and normalise them into an estate dict.

Nothing here executes a server or writes a file. Environment variable VALUES are
never kept: only the names, so the graph can say "this server holds a credential".
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

from . import kb

HOST_NAMES = {
    "claude-desktop": "Claude Desktop", "claude-code": "Claude Code", "cursor": "Cursor", "vscode": "VS Code",
    "windsurf": "Windsurf", "gemini-cli": "Gemini CLI", "codex": "Codex CLI", "custom": "Custom agent",
}
_SECRET_VALUE = re.compile(
    r"(sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9]{8,}|github_pat_\w{8,}|xox[abprs]-[\w-]{8,}|AKIA[0-9A-Z]{12,}|"
    r"eyJ[\w-]{10,}\.[\w-]{10,}|[A-Za-z0-9+/=_-]{40,})"
)
_URL_CRED = re.compile(r"(://)([^/@\s:]+):([^/@\s]+)@")


def redact(text: str) -> str:
    """Remove anything that looks like a credential from a command-line argument."""
    text = _URL_CRED.sub(r"\1***:***@", str(text))
    if "=" in text and any(h in text.split("=", 1)[0].upper() for h in kb.SECRET_HINTS):
        return text.split("=", 1)[0] + "=***"
    return _SECRET_VALUE.sub("***", text)


def _load_json(path: Path) -> dict | None:
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    try:
        return json.loads(raw)
    except ValueError:
        # VS Code / Cursor files may carry // comments and trailing commas.
        stripped = re.sub(r"^\s*//.*$", "", raw, flags=re.M)
        stripped = re.sub(r",(\s*[}\]])", r"\1", stripped)
        try:
            return json.loads(stripped)
        except ValueError:
            return None


def _server(name: str, spec: dict) -> dict:
    """One `mcpServers` entry -> estate server (credentials stripped)."""
    spec = spec if isinstance(spec, dict) else {}
    args = [redact(a) for a in (spec.get("args") or []) if isinstance(a, (str, int, float))]
    env = spec.get("env") or {}
    headers = spec.get("headers") or {}
    env_names = sorted({str(k) for k in env} | {f"header:{k}" for k in headers})
    url = spec.get("url") or spec.get("serverUrl") or spec.get("httpUrl")
    out = {
        "name": name,
        "command": redact(spec.get("command") or "") or None,
        "args": args,
        "env_names": env_names,
        "url": redact(url) if url else None,
    }
    if spec.get("disabled") is True or spec.get("enabled") is False:
        out["disabled"] = True
    always = spec.get("autoApprove") or spec.get("alwaysAllow")
    if isinstance(always, list) and always:
        out["auto_tools"] = [str(t) for t in always]
    return out


def _servers(block) -> list[dict]:
    if not isinstance(block, dict):
        return []
    return [_server(name, spec) for name, spec in block.items()]


def _claude_permissions(*paths: Path) -> dict:
    allow, deny, mode = [], [], None
    for p in paths:
        data = _load_json(p) or {}
        perms = data.get("permissions") or {}
        allow += [str(x) for x in perms.get("allow") or []]
        deny += [str(x) for x in perms.get("deny") or []]
        mode = perms.get("defaultMode") or mode
    return {"allow": allow, "deny": deny, "mode": mode}


def _desktop_paths(home: Path) -> list[Path]:
    return [
        home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
        home / "AppData" / "Roaming" / "Claude" / "claude_desktop_config.json",
        home / ".config" / "Claude" / "claude_desktop_config.json",
    ]


def discover(home: str | os.PathLike | None = None, project: str | os.PathLike | None = None) -> dict:
    """Find every agent configuration under `home` (and `project`) and return the estate."""
    home = Path(home).expanduser() if home else Path.home()
    project = Path(project).expanduser().resolve() if project else None
    agents: list[dict] = []
    # Absolute paths inside the home directory are written as ~/..., so the graph carries no user name.
    # A demo home can say which absolute path it stands for (file `.trifecta-home`).
    prefixes = [home.resolve().as_posix(), home.as_posix()]
    try:
        prefixes.append((home / ".trifecta-home").read_text(encoding="utf-8").strip().rstrip("/"))
    except OSError:
        pass

    def tilde(text: str) -> str:
        t = str(text).replace("\\", "/")
        for pre in prefixes:
            if pre and (t == pre or t.startswith(pre + "/")):
                return "~" + t[len(pre):]
        return str(text)

    def add(agent_id, host, scope, config_file, servers, **extra):
        servers = [{**s, "args": [tilde(a) for a in s["args"]]} for s in servers if not s.get("disabled")]
        extra = {k: v for k, v in extra.items() if k != "project"}
        if project and host != "claude-desktop":  # IDE and CLI agents work inside the project folder
            extra["project"] = tilde(project.as_posix())
        agents.append({"id": agent_id, "host": host, "name": HOST_NAMES[host],
                       "scope": scope, "config_file": _show(config_file, home), "servers": servers, **extra})

    # --- Claude Desktop
    for p in _desktop_paths(home):
        data = _load_json(p)
        if data is not None:
            add("claude-desktop", "claude-desktop", "user", p, _servers(data.get("mcpServers")))
            break

    # --- Claude Code: user scope, plus the project if one is given
    cc_user = _load_json(home / ".claude.json")
    user_perm = _claude_permissions(home / ".claude" / "settings.json", home / ".claude" / "settings.local.json")
    cc_servers = _servers((cc_user or {}).get("mcpServers"))
    proj_servers, proj_perm, proj_file = [], {"allow": [], "deny": [], "mode": None}, None
    if project:
        projects = (cc_user or {}).get("projects") or {}
        entry = next((v for k, v in projects.items() if tilde(k) == tilde(project.as_posix()) and isinstance(v, dict)), {})
        proj_servers = _servers(entry.get("mcpServers"))
        mcp_json = _load_json(project / ".mcp.json")
        if mcp_json is not None:
            proj_servers += _servers(mcp_json.get("mcpServers"))
            proj_file = project / ".mcp.json"
        proj_perm = _claude_permissions(project / ".claude" / "settings.json", project / ".claude" / "settings.local.json")
        if proj_file is None and (project / ".claude").is_dir():
            proj_file = project / ".claude" / "settings.json"
    has_cc = cc_user is not None or (home / ".claude").is_dir() or proj_file is not None
    if has_cc:
        names = {s["name"] for s in proj_servers}
        perm_mode = proj_perm["mode"] or user_perm["mode"]
        add("claude-code", "claude-code", "project" if project and proj_file else "user",
            proj_file or home / ".claude.json", proj_servers + [s for s in cc_servers if s["name"] not in names],
            auto_approve=user_perm["allow"] + proj_perm["allow"], deny=user_perm["deny"] + proj_perm["deny"],
            permission_mode=perm_mode, project=str(project) if project and proj_file else None)

    # --- Cursor
    cur_user = _load_json(home / ".cursor" / "mcp.json")
    cur_proj = _load_json(project / ".cursor" / "mcp.json") if project else None
    if cur_user is not None or cur_proj is not None:
        servers = _servers((cur_proj or {}).get("mcpServers"))
        names = {s["name"] for s in servers}
        servers += [s for s in _servers((cur_user or {}).get("mcpServers")) if s["name"] not in names]
        add("cursor", "cursor", "project" if cur_proj is not None else "user",
            (project / ".cursor" / "mcp.json") if cur_proj is not None else home / ".cursor" / "mcp.json", servers,
            project=str(project) if cur_proj is not None else None)

    # --- VS Code (workspace file uses the key "servers")
    if project:
        vs = _load_json(project / ".vscode" / "mcp.json")
        if vs is not None:
            add("vscode", "vscode", "project", project / ".vscode" / "mcp.json",
                _servers(vs.get("servers") or vs.get("mcpServers")), project=str(project))

    # --- Windsurf
    ws = _load_json(home / ".codeium" / "windsurf" / "mcp_config.json")
    if ws is not None:
        add("windsurf", "windsurf", "user", home / ".codeium" / "windsurf" / "mcp_config.json", _servers(ws.get("mcpServers")))

    # --- Gemini CLI
    gm = _load_json(home / ".gemini" / "settings.json")
    if gm is not None and gm.get("mcpServers"):
        add("gemini-cli", "gemini-cli", "user", home / ".gemini" / "settings.json", _servers(gm.get("mcpServers")))

    # --- Codex CLI (TOML)
    codex = home / ".codex" / "config.toml"
    if codex.is_file() and sys.version_info >= (3, 11):
        import tomllib

        try:
            data = tomllib.loads(codex.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        if data.get("mcp_servers"):
            add("codex", "codex", "user", codex, _servers(data.get("mcp_servers")))

    return {"agents": agents, "home": "~", "project": _show(project, home) if project else None}


def _show(path, home: Path) -> str:
    """Path as shown in the graph: the home directory is written as ~."""
    try:
        return "~/" + Path(path).resolve().relative_to(home.resolve()).as_posix()
    except (ValueError, OSError):
        return Path(path).as_posix()


# ---------------------------------------------------------------------------
# Recognising what a configured server is
# ---------------------------------------------------------------------------
_RUNNERS = {"npx", "npx.cmd", "bunx", "pnpx", "uvx", "uv", "pipx", "node", "python", "python3", "docker", "deno", "cmd",
            "bun", "pnpm", "yarn", "sh", "bash"}
_SKIP_ARGS = {"-y", "--yes", "run", "dlx", "exec", "-i", "--rm", "-q", "tool", "/c", "x", "-m", "--init", "-e", "--"}


def package_of(server: dict) -> tuple[str | None, str | None]:
    """(package, version) of a server launched through npx / uvx / docker / pipx."""
    cmd = Path(server.get("command") or "").name.lower()
    args = [a for a in server.get("args") or [] if isinstance(a, str)]
    candidates = ([] if cmd in _RUNNERS or not cmd else [cmd]) + args
    skip_next = False
    for a in candidates:
        if skip_next:
            skip_next = False
            continue
        if a in ("-e", "--env", "-v", "--volume", "--name", "-p", "--mount", "--network", "--from", "--with", "--directory"):
            skip_next = True
            continue
        if a in _SKIP_ARGS or a.startswith("-") or "=" in a and not a.startswith("@"):
            continue
        if a.startswith(("/", "~", ".", "http://", "https://")) or re.match(r"^[A-Za-z]:\\", a):
            if a.startswith(("http://", "https://")):
                continue
            stem = Path(a).name
            if stem in ("index.js", "main.py", "server.py", "server.js", "dist", "build"):
                stem = Path(a).parent.name if Path(a).parent.name not in ("dist", "build", "src") else Path(a).parent.parent.name
            return re.sub(r"\.(js|mjs|py|ts)$", "", stem) or None, None
        m = re.match(r"^(@?[\w.-]+(?:/[\w.-]+)*?)(?:(?:@|==|:)(v?\d[\w.+-]*|latest))?$", a)
        if m:
            version = m.group(2)
            return m.group(1), None if version in (None, "latest") else version.lstrip("v")
    return None, None


def url_host(url: str | None) -> str | None:
    m = re.match(r"^[a-z]+://(?:[^/@]*@)?([^/:?#]+)", url or "")
    return m.group(1).lower() if m else None


def remote_url(server: dict) -> str | None:
    """The URL a server really talks to (its own, or the one handed to mcp-remote)."""
    if server.get("url"):
        return server["url"]
    return next((a for a in server.get("args") or [] if isinstance(a, str) and a.startswith(("http://", "https://"))), None)


def recognise(server: dict) -> tuple[str | None, str]:
    """KB key of a server and how it was recognised ('declared', 'package', 'host', 'name')."""
    keys = {s["key"]: s for s in kb.SERVERS}
    if server.get("kind") in keys:
        return server["kind"], "declared"
    package, _ = package_of(server)
    host = url_host(remote_url(server))
    name = (server.get("name") or "").lower()
    for s in kb.SERVERS:
        m = s["match"]
        if package and any(package.lower() == p.lower() or package.lower().endswith("/" + p.lower()) for p in m.get("packages", [])):
            if s.get("proxy"):
                break  # look at the remote host instead
            return s["key"], "package"
    for s in kb.SERVERS:
        if host and any(host == h or host.endswith("." + h) for h in s["match"].get("hosts", [])):
            return s["key"], "host"
    proxied = bool(package and package.lower() == "mcp-remote") or bool(server.get("url"))
    for s in kb.SERVERS:
        names = s["match"].get("names", [])
        if name in names or any(name.replace("_", "-") in (n, n + "-mcp", "mcp-" + n, n + "-server") for n in names):
            if proxied and not s["match"].get("hosts"):
                continue  # a remote endpoint that merely shares a name with a local server
            return s["key"], "name"
    return None, "unknown"
