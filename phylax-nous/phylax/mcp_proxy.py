"""MCP proxy: sits between an AI app (Cursor, a Grok bot) and an MCP server.

Analogy: a mailroom clerk between two offices. Every envelope still gets
delivered, but the clerk logs it, and in "enforce" mode holds back envelopes
that break the rules.

MCP over stdio sends one JSON-RPC message per line. We read each line, look
for "tools/call" requests and their responses, and pass everything else
through untouched.

Usage (Cursor's mcp.json "command"/"args" point here):
    python -m phylax mcp-proxy --agent trader-tay --server brokerage -- npx -y some-mcp-server
"""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import threading
import time
from typing import IO, Optional

from .events import Event
from .recorder import Recorder


def _error_reply(msg_id, text: str) -> str:
    return json.dumps({
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32001, "message": text},
    })


def _blocked_text(ev: Event) -> str:
    why = "; ".join(r["detail"] for r in ev.reasons if r["verdict"] in ("block", "review"))
    return f"Blocked by Phylax-Nous ({ev.key}): {why or 'policy'} [event {ev.id}]"


class McpProxy:
    def __init__(self, recorder: Recorder, agent: str, server: str, command: list[str],
                 client_in: IO[str] = None, client_out: IO[str] = None):
        self.rec = recorder
        self.agent = agent
        self.server = server
        exe = shutil.which(command[0]) or command[0]  # finds npx.cmd on Windows
        self.command = [exe] + command[1:]
        self.client_in = client_in or sys.stdin
        self.client_out = client_out or sys.stdout
        self.pending: dict = {}  # request id -> (Event, start time)
        self._out_lock = threading.Lock()
        self.child: Optional[subprocess.Popen] = None

    def _to_client(self, line: str) -> None:
        with self._out_lock:
            self.client_out.write(line.rstrip("\n") + "\n")
            self.client_out.flush()

    # client -> server
    def _pump_requests(self) -> None:
        for line in self.client_in:
            forward = line
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                msg = None
            if isinstance(msg, dict) and msg.get("method") == "tools/call":
                params = msg.get("params") or {}
                ev = Event(agent=self.agent, channel="mcp", target=self.server,
                           action=str(params.get("name", "?")), args=params.get("arguments"))
                if not self.rec.check(ev):
                    self.rec.blocked(ev)
                    self._to_client(_error_reply(msg.get("id"), _blocked_text(ev)))
                    continue
                if "id" in msg:
                    self.pending[msg["id"]] = (ev, time.perf_counter())
            try:
                self.child.stdin.write(forward if forward.endswith("\n") else forward + "\n")
                self.child.stdin.flush()
            except (BrokenPipeError, OSError):
                break
        try:
            self.child.stdin.close()
        except OSError:
            pass

    # server -> client
    def _pump_responses(self) -> None:
        for line in self.child.stdout:
            out = line
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                msg = None
            if isinstance(msg, dict) and msg.get("id") in self.pending and (
                "result" in msg or "error" in msg
            ):
                ev, t0 = self.pending.pop(msg["id"])
                if "error" in msg:
                    self.rec.finish(ev, error=RuntimeError(json.dumps(msg["error"])), started=t0)
                else:
                    self.rec.finish(ev, result=msg["result"], started=t0)
                    if ev.outcome == "quarantined":
                        # Quarantine: do not hand a suspicious answer to the agent.
                        out = _error_reply(msg["id"], "Tool result quarantined. " + _blocked_text(ev))
            self._to_client(out)

    def run(self) -> int:
        self.child = subprocess.Popen(
            self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=sys.stderr, text=True, encoding="utf-8", bufsize=1,
        )
        t_out = threading.Thread(target=self._pump_responses, daemon=True)
        t_out.start()
        try:
            self._pump_requests()
            t_out.join()
            return self.child.wait()
        finally:
            self.rec.close()
