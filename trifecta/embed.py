"""Tiny lexical embedding: hashed character n-grams and word tokens.

No model download and no API key: the vector only has to put "Fetch a URL from the
internet" next to "Retrieve the content of a web page address". Tool names and
descriptions are short and formulaic, which is the regime where character n-grams
work well. Swap `embed` for a sentence-embedding model if you have one.
"""

from __future__ import annotations

import hashlib
import math
import re

DIM = 256

# Words that say the same thing in tool descriptions; folded before hashing.
_SYNONYMS = {
    "retrieve": "read", "retrieves": "read", "get": "read", "gets": "read", "fetch": "read", "fetches": "read",
    "list": "read", "lists": "read", "search": "read", "searches": "read", "query": "read", "view": "read",
    "returns": "read", "return": "read", "load": "read", "download": "read", "extract": "read", "show": "read",
    "create": "write", "creates": "write", "update": "write", "updates": "write", "edit": "write", "modify": "write",
    "insert": "write", "delete": "write", "append": "write", "save": "write", "store": "write", "add": "write",
    "send": "send", "sends": "send", "post": "send", "posts": "send", "publish": "send", "reply": "send",
    "upload": "send", "share": "send", "notify": "send", "email": "mail", "emails": "mail", "inbox": "mail",
    "url": "web", "urls": "web", "website": "web", "webpage": "web", "page": "web", "internet": "web",
    "http": "web", "https": "web", "browser": "web", "navigate": "web", "scrape": "web", "crawl": "web",
    "file": "file", "files": "file", "directory": "file", "folder": "file", "path": "file", "filesystem": "file",
    "sql": "database", "table": "database", "tables": "database", "database": "database", "rows": "database",
    "message": "message", "messages": "message", "channel": "message", "chat": "message", "thread": "message",
    "issue": "ticket", "issues": "ticket", "ticket": "ticket", "tickets": "ticket", "comment": "ticket",
    "command": "shell", "terminal": "shell", "shell": "shell", "execute": "shell", "run": "shell", "exec": "shell",
}
_STOP = {"a", "an", "the", "of", "in", "on", "to", "for", "and", "or", "with", "from", "by", "as", "is", "its",
         "this", "that", "your", "you", "it", "be", "can", "all", "one", "more", "given", "specified", "specific"}


def tokens(text: str) -> list[str]:
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)  # camelCase
    words = re.findall(r"[a-z0-9]+", text.lower().replace("_", " ").replace("-", " "))
    return [_SYNONYMS.get(w, w) for w in words if w not in _STOP]


def _bucket(feature: str) -> tuple[int, float]:
    h = hashlib.md5(feature.encode()).digest()
    return int.from_bytes(h[:4], "little") % DIM, 1.0 if h[4] & 1 else -1.0


def embed(text: str) -> list[float]:
    """L2-normalised vector of length DIM."""
    vec = [0.0] * DIM
    toks = tokens(text)
    for w in toks:
        i, s = _bucket("w:" + w)
        vec[i] += 2.0 * s  # whole words count double
        padded = f"^{w}$"
        for n in range(len(padded) - 2):
            i, s = _bucket("g:" + padded[n : n + 3])
            vec[i] += s
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [v / norm for v in vec]


def fulltext_query(text: str) -> str:
    """The same folded tokens, as a plain OR query for the full-text index."""
    seen = []
    for w in tokens(text):
        if w not in seen and len(w) > 1:
            seen.append(w)
    return " ".join(seen[:24])
