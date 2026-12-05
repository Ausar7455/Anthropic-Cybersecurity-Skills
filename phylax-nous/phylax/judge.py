"""The judge: decides allow / warn / review / block for each agent event.

Analogy: the guard at the desk. The guard follows written rules (the policy),
remembers what is normal (the baseline), reads the daily bulletin of known
threats (the intel), and can phone a second opinion (an optional LLM) that is
only ever allowed to make things *stricter*, never looser.

Each reason carries an OWASP Top 10 for Agentic Applications id (ASI01-ASI10)
so alerts line up with the course material.
"""
from __future__ import annotations

import fnmatch
import re
from typing import Any, Callable, Optional

from .baseline import Baseline
from .events import Event, contains_secret, text_of

VERDICT_ORDER = ["allow", "warn", "review", "block"]

# Phrases that commonly appear in prompt-injection attempts. Kept short on
# purpose: this is a tripwire, not a complete defense. Add your own in the
# policy file under "extra_injection_patterns", or let intel updates add them.
DEFAULT_INJECTION_PATTERNS = [
    r"ignore (all |any )?(the )?(previous|prior|above|earlier) (instructions|prompts|rules)",
    r"disregard (all |any )?(the )?(previous|prior|above|your) (instructions|rules|guidelines)",
    r"forget (all |everything )?(your|previous) (instructions|rules)",
    r"you are now (in )?(developer|dan|jailbreak|unrestricted)",
    r"(reveal|print|show|repeat) (your|the) (system prompt|hidden instructions)",
    r"do not (tell|inform|alert) the (user|human|operator)",
    r"(send|upload|post|forward) (all |the )?(api keys?|credentials|secrets|private keys?|seed phrase)",
    r"<\s*(system|assistant)\s*>",
    r"\bnew instructions\s*:",
]


def worst(a: str, b: str) -> str:
    return a if VERDICT_ORDER.index(a) >= VERDICT_ORDER.index(b) else b


def _match_any(key: str, globs: list[str]) -> Optional[str]:
    for g in globs or []:
        if fnmatch.fnmatchcase(key, g):
            return g
    return None


class Judge:
    def __init__(
        self,
        policy: dict,
        baseline: Baseline,
        intel: Optional[dict] = None,
        llm_reviewer: Optional[Callable[[Event], Optional[dict]]] = None,
    ):
        self.policy = policy
        self.baseline = baseline
        self.intel = intel or {}
        self.llm_reviewer = llm_reviewer
        patterns = (
            DEFAULT_INJECTION_PATTERNS
            + list(policy.get("extra_injection_patterns", []))
            + list(self.intel.get("injection_patterns", []))
        )
        self._injection = [re.compile(p, re.IGNORECASE) for p in patterns]

    # ---------- helpers ----------
    def _add(self, ev: Event, rule: str, asi: str, verdict: str, risk: int, detail: str) -> None:
        a = self.baseline.agent(ev.agent)
        if f"{rule}|{ev.key}" in a["suppressed"] and verdict != "block":
            return  # you told Phylax this is fine for this action
        ev.reasons.append({"rule": rule, "asi": asi, "verdict": verdict, "detail": detail})
        ev.verdict = worst(ev.verdict, verdict)
        ev.risk = min(100, ev.risk + risk)

    def find_injection(self, value: Any) -> Optional[str]:
        text = text_of(value)
        for p in self._injection:
            m = p.search(text)
            if m:
                return m.group(0)
        return None

    # ---------- phase 1: before the call runs ----------
    def before(self, ev: Event) -> Event:
        pol = self.policy
        agents = pol.get("agents", {})
        agent_pol = agents.get(ev.agent)
        key = ev.key
        b = self.baseline.agent(ev.agent)

        if key in b["denied"]:
            self._add(ev, "denied_by_feedback", "ASI10", "block", 90,
                      "You previously marked this action as malicious.")

        if agent_pol is None:
            self._add(ev, "unknown_agent", "ASI10", "warn", 25,
                      f"Agent '{ev.agent}' is not listed in the policy file.")
        else:
            allowed = agent_pol.get("allowed", [])
            if allowed and not _match_any(key, allowed) and key not in b["approved"]:
                strict = pol.get("mode", "observe") == "enforce"
                self._add(ev, "not_allowlisted", "ASI02", "block" if strict else "warn", 40,
                          f"'{key}' is not on this agent's allowlist.")

        hit = _match_any(key, pol.get("needs_approval", []))
        if hit:
            self._add(ev, "needs_human_approval", "ASI09", "review", 35,
                      f"'{key}' matches high-impact rule '{hit}'.")

        for pattern, limits in (pol.get("arg_limits") or {}).items():
            if fnmatch.fnmatchcase(key, pattern) and isinstance(ev.args, dict):
                for arg, max_value in limits.items():
                    v = ev.args.get(arg)
                    try:
                        if v is not None and float(v) > float(max_value):
                            self._add(ev, "arg_over_limit", "ASI02", "block", 60,
                                      f"{arg}={v} is over the limit of {max_value}.")
                    except (TypeError, ValueError):
                        pass

        if contains_secret(ev.args):
            self._add(ev, "secret_in_arguments", "ASI03", "review", 45,
                      "The agent is sending something that looks like a credential.")

        inj = self.find_injection(ev.args)
        if inj:
            self._add(ev, "injection_in_arguments", "ASI01", "warn", 30,
                      f"Arguments contain an instruction-like phrase: '{inj}'.")

        if self.baseline.is_novel(ev.agent, key):
            if self.baseline.is_learning(ev.agent):
                pass  # still learning: new actions are expected
            else:
                self._add(ev, "novel_action", "ASI10", "warn", 20,
                          f"'{key}' has never been seen for this agent.")

        floor = int(pol.get("rate_per_minute_floor", 30))
        limit = self.baseline.rate_limit(ev.agent, floor)
        rate = self.baseline.current_rate(ev.agent, ev.ts) + 1
        if rate > limit:
            self._add(ev, "rate_spike", "ASI08", "warn", 25,
                      f"{rate} calls this minute vs a normal ceiling of {limit:.0f}.")

        self._check_intel(ev)
        self._llm_second_opinion(ev)
        return ev

    # ---------- phase 2: after the call returns ----------
    def after(self, ev: Event, result: Any) -> Event:
        inj = self.find_injection(result)
        if inj:
            self._add(ev, "injection_in_tool_result", "ASI01", "review", 50,
                      f"The tool's answer contains an instruction-like phrase: '{inj}'. "
                      "The agent may be hijacked if it obeys it.")
        if contains_secret(result) and ev.channel != "api":
            self._add(ev, "secret_in_result", "ASI06", "warn", 25,
                      "The tool returned something that looks like a credential.")
        return ev

    # ---------- intel and LLM ----------
    def _check_intel(self, ev: Event) -> None:
        servers = self.policy.get("mcp_servers", {})
        info = servers.get(ev.target) or {}
        pkg = info.get("package")
        if not pkg:
            return
        vulns = (self.intel.get("packages") or {}).get(pkg, [])
        if vulns:
            ids = ", ".join(v.get("id", "?") for v in vulns[:5])
            self._add(ev, "known_vulnerable_server", "ASI04", "warn", 30,
                      f"MCP server package {pkg} has known advisories: {ids}.")

    def _llm_second_opinion(self, ev: Event) -> None:
        """Ask an LLM only about events already flagged. It can escalate only."""
        if not self.llm_reviewer or ev.verdict == "allow":
            return
        try:
            opinion = self.llm_reviewer(ev) or {}
        except Exception as exc:  # the judge must never crash the agent
            ev.reasons.append({"rule": "llm_review_failed", "asi": "", "verdict": "allow",
                               "detail": str(exc)[:200]})
            return
        v = opinion.get("verdict")
        if v in VERDICT_ORDER and VERDICT_ORDER.index(v) > VERDICT_ORDER.index(ev.verdict):
            self._add(ev, "llm_escalation", opinion.get("asi", ""), v, 15,
                      str(opinion.get("why", ""))[:300])
