"""Local web server: the static UI under web/ plus a small JSON API (see SCHEMA.md)."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

from . import api, graph, queries

WEB = api.ROOT / "web"
MIME = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8",
        ".mjs": "text/javascript; charset=utf-8", ".json": "application/json; charset=utf-8", ".svg": "image/svg+xml",
        ".png": "image/png", ".ico": "image/x-icon", ".woff2": "font/woff2", ".woff": "font/woff", ".txt": "text/plain; charset=utf-8"}


def cypher_list() -> list[dict]:
    return [{"name": name, "question": q["question"], "cypher": q["cypher"].strip()} for name, q in queries.QUERIES.items()]


def cypher_run(db, name: str) -> dict | None:
    q = queries.QUERIES.get(name)
    if not q:
        return None
    result = graph.rows(db, q["cypher"])
    columns = list(result[0].keys()) if result else []
    return {"name": name, "question": q["question"], "cypher": q["cypher"].strip(), "columns": columns,
            "rows": [[r[c] for c in columns] for r in result]}


def make_handler(db):
    cache: dict[str, dict] = {}

    class Handler(BaseHTTPRequestHandler):
        def _send(self, status: int, body: bytes, ctype: str):
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, payload, status: int = 200):
            self._send(status, json.dumps(payload, default=str).encode(), MIME[".json"])

        def do_GET(self):  # noqa: N802
            url = urlparse(self.path)
            qs = parse_qs(url.query)
            path = url.path.rstrip("/") or "/"
            try:
                if path.endswith("/api/report") or path == "/api/report":
                    ids = [i for part in qs.get("exclude", []) for i in part.split(",") if i]
                    ask = [i for part in qs.get("ask", []) for i in part.split(",") if i]
                    key = ",".join(sorted(ids)) + "|" + ",".join(sorted(ask))
                    if key not in cache:
                        if ids or ask:  # what-if: same estate without these ids, in a scratch in-memory graph
                            cache[key] = api.analyze(graph.last_estate(db) or {"agents": []}, exclude=ids, ask=ask)
                        else:
                            cache[key] = api.report(db, save=False)
                    return self._json(cache[key])
                if path.endswith("/api/cypher"):
                    name = (qs.get("name") or [""])[0]
                    if not name:
                        return self._json(cypher_list())
                    result = cypher_run(db, name)
                    return self._json(result) if result else self._json({"error": f"no query named {name}"}, 404)
                rel = unquote(url.path).lstrip("/") or "index.html"
                target = (WEB / rel).resolve()
                if WEB.resolve() not in target.parents and target != WEB.resolve():
                    return self._send(403, b"forbidden", MIME[".txt"])
                if target.is_dir():
                    target = target / "index.html"
                if not target.is_file():
                    return self._send(404, b"not found", MIME[".txt"])
                return self._send(200, target.read_bytes(), MIME.get(target.suffix.lower(), "application/octet-stream"))
            except Exception as exc:  # keep the server up; show the error to the page
                return self._json({"error": f"{type(exc).__name__}: {exc}"}, 500)

        def log_message(self, fmt, *args):  # quiet
            pass

    return Handler


def serve(db, host: str = "127.0.0.1", port: int = 8770) -> None:
    # Single-threaded on purpose: a Relate connection belongs to the thread that opened it.
    server = HTTPServer((host, port), make_handler(db))
    print(f"Trifecta Graph: http://{host}:{port}  (Ctrl+C to stop)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
