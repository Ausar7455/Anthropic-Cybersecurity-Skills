"""The learning part: what is "normal" for each agent, plus your feedback.

Analogy: a new security guard spends the first weeks learning who usually
comes in and when. After that, a stranger at 3 a.m. stands out. Your feedback
("that was fine" / "that was bad") is the supervisor correcting the guard.
"""
from __future__ import annotations

import json
import math
import os
import threading
from collections import deque
from pathlib import Path
from typing import Any


def _minute(ts: str) -> str:
    return ts[:16]  # "2026-12-05T21:30"


class Baseline:
    def __init__(self, path: Path, learning_events: int = 200):
        self.path = Path(path)
        self.learning_events = learning_events
        self._lock = threading.Lock()
        self.data: dict[str, Any] = {"agents": {}}
        if self.path.exists():
            try:
                self.data = json.loads(self.path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                pass
        self.data.setdefault("agents", {})
        # Live per-minute counters (not saved; rebuilt as the agent runs).
        self._recent: dict[str, deque] = {}

    # ---------- reading ----------
    def agent(self, name: str) -> dict:
        a = self.data["agents"].setdefault(name, {})
        a.setdefault("events_seen", 0)
        a.setdefault("actions", {})          # action key -> times seen
        a.setdefault("rate_mean", 0.0)       # calls per active minute
        a.setdefault("rate_m2", 0.0)         # running variance helper
        a.setdefault("rate_n", 0)
        a.setdefault("approved", [])         # action keys you marked fine
        a.setdefault("denied", [])           # action keys you marked bad
        a.setdefault("suppressed", [])       # "rule|action key" pairs you silenced
        return a

    def is_learning(self, agent: str) -> bool:
        return self.agent(agent)["events_seen"] < self.learning_events

    def is_novel(self, agent: str, key: str) -> bool:
        a = self.agent(agent)
        return key not in a["actions"] and key not in a["approved"]

    def rate_limit(self, agent: str, floor: int) -> float:
        """Calls per minute above which we call it a spike (mean + 3 std dev)."""
        a = self.agent(agent)
        if a["rate_n"] < 5:
            return float(floor)
        std = math.sqrt(a["rate_m2"] / max(a["rate_n"] - 1, 1))
        return max(float(floor), a["rate_mean"] + 3 * std)

    def current_rate(self, agent: str, ts: str) -> int:
        q = self._recent.get(agent)
        if not q:
            return 0
        m = _minute(ts)
        return sum(1 for t in q if t == m)

    # ---------- learning ----------
    def observe(self, agent: str, key: str, ts: str, verdict: str) -> None:
        """Count an event. Blocked events never teach the baseline."""
        with self._lock:
            a = self.agent(agent)
            q = self._recent.setdefault(agent, deque(maxlen=5000))
            m = _minute(ts)
            if q and q[-1] != m:
                # A minute just closed: fold its count into the running average.
                self._fold_rate(a, sum(1 for t in q if t == q[-1]))
            q.append(m)
            if verdict == "block":
                return
            a["events_seen"] += 1
            a["actions"][key] = a["actions"].get(key, 0) + 1

    @staticmethod
    def _fold_rate(a: dict, count: int) -> None:
        a["rate_n"] += 1
        delta = count - a["rate_mean"]
        a["rate_mean"] += delta / a["rate_n"]
        a["rate_m2"] += delta * (count - a["rate_mean"])

    def feedback(self, agent: str, key: str, label: str, rules: list[str]) -> None:
        """Apply your judgment: label is 'benign' or 'malicious'."""
        with self._lock:
            a = self.agent(agent)
            if label == "benign":
                if key not in a["approved"]:
                    a["approved"].append(key)
                if key in a["denied"]:
                    a["denied"].remove(key)
                for r in rules:
                    pair = f"{r}|{key}"
                    if pair not in a["suppressed"]:
                        a["suppressed"].append(pair)
            elif label == "malicious":
                if key not in a["denied"]:
                    a["denied"].append(key)
                if key in a["approved"]:
                    a["approved"].remove(key)
                a["suppressed"] = [p for p in a["suppressed"] if not p.endswith(f"|{key}")]
            else:
                raise ValueError("label must be 'benign' or 'malicious'")

    def save(self) -> None:
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.data, indent=2), encoding="utf-8")
            os.replace(tmp, self.path)
