"""Pseudonymise identifiers before an alert leaves the network.

IP addresses, usernames and host names are replaced with stable tokens
(``IP_1``, ``USER_1``, ``HOST_1``) so a remote model still sees which values
repeat, but never the values themselves.
"""

from __future__ import annotations

import copy
import re
from typing import Any

IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

USER_KEYS = frozenset({"srcuser", "dstuser", "user"})
HOST_KEYS = frozenset({"hostname", "name"})


class Redactor:
    def __init__(self) -> None:
        self._maps: dict[str, dict[str, str]] = {"IP": {}, "USER": {}, "HOST": {}}

    def token(self, kind: str, value: str) -> str:
        seen = self._maps[kind]
        if value not in seen:
            seen[value] = f"{kind}_{len(seen) + 1}"
        return seen[value]

    def redact(self, doc: dict[str, Any]) -> dict[str, Any]:
        """Return a redacted deep copy of a Wazuh alert document."""
        out = copy.deepcopy(doc)
        # Collect named values first so they are replaced inside free text too.
        names: list[tuple[str, str]] = []
        data = out.get("data") or {}
        for key in USER_KEYS:
            if isinstance(data.get(key), str) and data[key]:
                names.append(("USER", data[key]))
        for section in ("agent", "manager", "predecoder"):
            part = out.get(section) or {}
            for key in HOST_KEYS:
                if isinstance(part.get(key), str) and part[key]:
                    names.append(("HOST", part[key]))
        redacted: dict[str, Any] = self._walk(out, names)
        return redacted

    def _walk(self, node: Any, names: list[tuple[str, str]]) -> Any:
        if isinstance(node, dict):
            return {k: self._walk(v, names) for k, v in node.items()}
        if isinstance(node, list):
            return [self._walk(v, names) for v in node]
        if isinstance(node, str):
            return self._scrub(node, names)
        return node

    def _scrub(self, text: str, names: list[tuple[str, str]]) -> str:
        text = IPV4.sub(lambda m: self.token("IP", m.group(0)), text)
        # Longest first so "alice2" is not half-replaced by "alice".
        for kind, value in sorted(names, key=lambda kv: -len(kv[1])):
            text = re.sub(rf"\b{re.escape(value)}\b", self.token(kind, value), text)
        return text
