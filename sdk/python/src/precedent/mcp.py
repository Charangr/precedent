"""Model Context Protocol (MCP) server exposing Precedent to AI assistants.

Lets Claude Desktop, Claude Code, Cursor and other MCP clients check text and
commands *inside the tools people already use*. Speaks JSON-RPC 2.0 over stdio
(newline-delimited), no extra dependencies.

    {"mcpServers": {"precedent": {"command": "precedent-mcp",
                                  "env": {"PRECEDENT_API_KEY": "pk_live_...",
                                          "PRECEDENT_BASE_URL": "https://your-instance"}}}}
"""
from __future__ import annotations

import json
import os
import sys
from typing import Any, Callable, TextIO

from . import __version__
from .client import Precedent, PrecedentError

PROTOCOL_VERSION = "2024-11-05"

TOOLS = [
    {"name": "scan_text",
     "description": "Check text (a prompt, a retrieved document, an email, a model reply) for prompt injection, "
                    "personal data, secrets and harmful requests. Returns verdict allow/review/block, risk and findings.",
     "inputSchema": {"type": "object", "properties": {
         "text": {"type": "string", "description": "Text to check"},
         "mode": {"type": "string", "enum": ["input", "output"], "default": "input"}},
         "required": ["text"]}},
    {"name": "check_command",
     "description": "Check a shell command or tool call before running it (destructive deletes, credential access, "
                    "data exfiltration, reverse shells, pipe-to-shell).",
     "inputSchema": {"type": "object", "properties": {"command": {"type": "string"}}, "required": ["command"]}},
    {"name": "redact",
     "description": "Return the text with personal data and secrets replaced by labels such as [EMAIL].",
     "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]}},
]


def _summary(r) -> str:
    lines = [f"Verdict: {r.verdict.upper()} (risk {r.risk:.2f})"]
    for f in r.findings[:8]:
        lines.append(f"- {f.get('scanner')}/{f.get('rule')} [{f.get('severity')}]: {f.get('evidence')}")
    if r.llm_rationale:
        lines.append(f"Reasoning: {r.llm_rationale}")
    return "\n".join(lines)


class MCPServer:
    def __init__(self, client_factory: Callable[[], Precedent] = Precedent) -> None:
        self._factory = client_factory
        self._client: Precedent | None = None

    @property
    def client(self) -> Precedent:
        if self._client is None:
            self._client = self._factory()
        return self._client

    def handle(self, msg: dict) -> dict | None:
        method, msg_id = msg.get("method"), msg.get("id")
        if msg_id is None:  # notification (e.g. notifications/initialized): no response
            return None
        try:
            if method == "initialize":
                result: Any = {"protocolVersion": PROTOCOL_VERSION, "capabilities": {"tools": {}},
                               "serverInfo": {"name": "precedent", "version": __version__}}
            elif method == "tools/list":
                result = {"tools": TOOLS}
            elif method == "tools/call":
                result = self._call(msg.get("params", {}))
            elif method == "ping":
                result = {}
            else:
                return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": f"Unknown method {method}"}}
        except PrecedentError as exc:
            result = {"content": [{"type": "text", "text": f"Precedent API error: {exc}"}], "isError": True}
        return {"jsonrpc": "2.0", "id": msg_id, "result": result}

    def _call(self, params: dict) -> dict:
        name, args = params.get("name"), params.get("arguments") or {}
        if name == "scan_text":
            text = _summary(self.client.scan(args["text"], mode=args.get("mode", "input")))
        elif name == "check_command":
            text = _summary(self.client.scan(args["command"], mode="tool"))
            scope = os.getenv("PRECEDENT_SCOPE")  # optional JSON scope for this assistant's task
            if scope:
                res = self.client._request("POST", "/v1/scope/check", {"scope": json.loads(scope), "commands": [args["command"]]})
                text += f"\nScope ({json.loads(scope).get('name', 'task')}): {res['verdict'].upper()}"
                text += "".join(f"\n- {d['rule']}: {d['reason']}" for d in res["decisions"] if d["verdict"] != "allow")
        elif name == "redact":
            text = self.client.scan(args["text"]).redacted_text
        else:
            return {"content": [{"type": "text", "text": f"Unknown tool {name}"}], "isError": True}
        return {"content": [{"type": "text", "text": text}], "isError": False}

    def serve(self, stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout) -> None:
        for line in stdin:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                reply: dict | None = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}}
            else:
                reply = self.handle(msg)
            if reply is not None:
                stdout.write(json.dumps(reply) + "\n")
                stdout.flush()


def main() -> None:
    MCPServer().serve()


if __name__ == "__main__":
    main()
