"""The flight recorder: judge each agent action, then write it to the log.

Log format: one JSON object per line (JSONL) in
    <PHYLAX_HOME>/logs/agent-events.jsonl
Wazuh reads that file directly (see ../wazuh/).
"""
from __future__ import annotations

import functools
import inspect
import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Callable, Optional

from .baseline import Baseline
from .events import Event, text_of
from .judge import Judge

HERE = Path(__file__).resolve().parent.parent


class PhylaxBlocked(RuntimeError):
    """Raised instead of running a call that the judge blocked."""

    def __init__(self, event: Event):
        self.event = event
        why = "; ".join(r["detail"] for r in event.reasons if r["verdict"] in ("block", "review"))
        super().__init__(f"Phylax stopped {event.key}: {why}")


def phylax_home() -> Path:
    return Path(os.environ.get("PHYLAX_HOME", Path.home() / ".phylax"))


def load_policy(path: Optional[str] = None) -> dict:
    candidates = [path, os.environ.get("PHYLAX_POLICY"),
                  str(phylax_home() / "policy.json"),
                  str(HERE / "config" / "policy.example.json")]
    for c in candidates:
        if c and Path(c).exists():
            return json.loads(Path(c).read_text(encoding="utf-8"))
    return {"mode": "observe", "agents": {}}


def load_intel(home: Path) -> dict:
    p = home / "intel.json"
    if p.exists():
        try:
            return json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            pass
    return {}


class Recorder:
    def __init__(
        self,
        policy: Optional[dict] = None,
        home: Optional[Path] = None,
        llm_reviewer: Optional[Callable[[Event], Optional[dict]]] = None,
        approver: Optional[Callable[[Event], bool]] = None,
    ):
        self.home = Path(home) if home else phylax_home()
        self.policy = policy if policy is not None else load_policy()
        self.baseline = Baseline(self.home / "baseline.json",
                                 int(self.policy.get("learning_events", 200)))
        self.judge = Judge(self.policy, self.baseline, load_intel(self.home), llm_reviewer)
        self.approver = approver
        self.log_path = self.home / "logs" / "agent-events.jsonl"
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._since_save = 0

    @property
    def enforce(self) -> bool:
        return self.policy.get("mode", "observe") == "enforce"

    # ---------- writing ----------
    def write(self, ev: Event) -> None:
        line = json.dumps(ev.to_log(), default=str)
        with self._lock:
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        self.baseline.observe(ev.agent, ev.key, ev.ts, ev.verdict)
        self._since_save += 1
        if self._since_save >= 20:
            self.baseline.save()
            self._since_save = 0

    def close(self) -> None:
        self.baseline.save()

    # ---------- the two phases ----------
    def check(self, ev: Event) -> bool:
        """Judge before the call. Returns True if the call may go ahead."""
        self.judge.before(ev)
        if not self.enforce:
            return True
        if ev.verdict == "block":
            return False
        if ev.verdict == "review":
            ok = bool(self.approver and self.approver(ev))
            ev.reasons.append({"rule": "human_decision", "asi": "ASI09",
                               "verdict": "allow" if ok else "block",
                               "detail": "approved by a human" if ok else "no human approval given"})
            if not ok:
                ev.verdict = "block"
            return ok
        return True

    def finish(self, ev: Event, result: Any = None, error: Optional[BaseException] = None,
               started: Optional[float] = None) -> Event:
        if started is not None:
            ev.latency_ms = round((time.perf_counter() - started) * 1000, 1)
        if error is not None:
            ev.outcome = "error"
            ev.result_preview = f"{type(error).__name__}: {error}"[:500]
        else:
            ev.outcome = "ok"
            ev.result_preview = text_of(result, 500)
            n = len(ev.reasons)
            self.judge.after(ev, result)
            if self.enforce and any(r["verdict"] in ("review", "block") for r in ev.reasons[n:]):
                ev.outcome = "quarantined"  # the answer itself looks dangerous
        self.write(ev)
        return ev

    def blocked(self, ev: Event) -> Event:
        ev.outcome = "blocked"
        self.write(ev)
        return ev

    # ---------- easy entry points ----------
    def run(self, agent: str, channel: str, target: str, action: str, args: Any,
            fn: Callable, *a, session: str = "", **kw):
        """Judge, run fn(*a, **kw), record. Raises PhylaxBlocked if stopped."""
        ev = Event(agent=agent, channel=channel, target=target, action=action,
                   args=args, session=session)
        if not self.check(ev):
            self.blocked(ev)
            raise PhylaxBlocked(ev)
        t0 = time.perf_counter()
        try:
            result = fn(*a, **kw)
        except BaseException as exc:
            self.finish(ev, error=exc, started=t0)
            raise
        self.finish(ev, result=result, started=t0)
        if ev.outcome == "quarantined":
            raise PhylaxBlocked(ev)
        return result

    def watch(self, agent: str, target: str = "local", channel: str = "tool",
              action: Optional[str] = None):
        """Decorator for an agent's tool functions.

            @rec.watch(agent="trader-tay-scout", target="broker")
            def place_order(symbol, qty, price): ...
        """
        def deco(fn):
            name = action or fn.__name__

            @functools.wraps(fn)
            def wrapper(*a, **kw):
                try:  # name every argument, so limits like qty<=100 work
                    args = dict(inspect.signature(fn).bind_partial(*a, **kw).arguments)
                except TypeError:
                    args = {**kw, "_positional": list(a)}
                return self.run(agent, channel, target, name, args, fn, *a, **kw)
            return wrapper
        return deco
