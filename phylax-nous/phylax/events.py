"""Event records and secret redaction.

An *event* is one thing an AI agent did: a tool call, an API request, or an
MCP tool call. Think of it as one line in an airplane's black box.
"""
from __future__ import annotations

import json
import re
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

# Argument names whose values are always hidden in the log.
SENSITIVE_KEYS = re.compile(
    r"(?i)(api[_-]?key|secret|token|password|passphrase|authorization|private[_-]?key|seed|mnemonic|cookie)"
)

# Value shapes that look like credentials, even under an innocent key name.
SECRET_VALUE_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9_\-]{16,}"),            # OpenAI / Anthropic style keys
    re.compile(r"xai-[A-Za-z0-9_\-]{16,}"),           # xAI (Grok) keys
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),        # GitHub tokens
    re.compile(r"AKIA[0-9A-Z]{16}"),                  # AWS access key ids
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{16,}"), # Bearer tokens
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
]

REDACTED = "[REDACTED]"


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def contains_secret(value: Any) -> bool:
    """True if any string inside value looks like a credential."""
    if isinstance(value, dict):
        return any(
            (SENSITIVE_KEYS.search(str(k)) and v not in (None, "", REDACTED)) or contains_secret(v)
            for k, v in value.items()
        )
    if isinstance(value, (list, tuple)):
        return any(contains_secret(v) for v in value)
    if isinstance(value, str):
        return any(p.search(value) for p in SECRET_VALUE_PATTERNS)
    return False


def redact(value: Any) -> Any:
    """Return a copy of value with credentials replaced by [REDACTED]."""
    if isinstance(value, dict):
        return {
            k: (REDACTED if SENSITIVE_KEYS.search(str(k)) else redact(v)) for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    if isinstance(value, str):
        for p in SECRET_VALUE_PATTERNS:
            value = p.sub(REDACTED, value)
        return value
    return value


def text_of(value: Any, limit: int = 20000) -> str:
    """Flatten any JSON-like value into one string for pattern scanning."""
    if isinstance(value, str):
        return value[:limit]
    try:
        return json.dumps(value, default=str)[:limit]
    except (TypeError, ValueError):
        return str(value)[:limit]


@dataclass
class Event:
    agent: str                      # which agent acted, e.g. "trader-tay-scout"
    channel: str                    # "mcp", "api" or "tool"
    target: str                     # MCP server name, API host, or "local"
    action: str                     # tool name or "GET /v2/orders"
    args: Any = None                # what the agent sent
    session: str = ""               # optional run or conversation id
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    ts: str = field(default_factory=now_iso)
    outcome: str = "pending"        # ok, error, blocked
    latency_ms: float | None = None
    result_preview: str = ""        # first part of what came back (redacted)
    verdict: str = "allow"          # allow, warn, review, block
    risk: int = 0                   # 0-100
    reasons: list = field(default_factory=list)

    @property
    def key(self) -> str:
        """Short name for this kind of action, e.g. 'brokerage:place_order'."""
        return f"{self.target}:{self.action}"

    def to_log(self) -> dict:
        d = asdict(self)
        d["args"] = redact(d["args"])
        d["result_preview"] = redact(d["result_preview"])
        d["phylax"] = "agent_event"  # marker the Wazuh rules match on
        d["ai_agent"] = self.agent    # Wazuh uses "agent" for its own data
        d["action_key"] = self.key
        d["reason_rules"] = ",".join(r["rule"] for r in self.reasons)
        return d
