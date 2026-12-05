"""Threat intel updater: pulls new vulnerabilities from public community feeds.

Analogy: the morning bulletin pinned at the guard desk.

Sources (both free, no account needed):
  * CISA Known Exploited Vulnerabilities (KEV): flaws attackers are using now.
    https://www.cisa.gov/known-exploited-vulnerabilities-catalog
  * OSV.dev: open-source advisories by package (npm, PyPI, ...), which is how
    most MCP servers are installed. https://osv.dev

Run it daily (Windows Task Scheduler or cron):
    python -m phylax intel-update
"""
from __future__ import annotations

import json
import re
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
OSV_QUERY_URL = "https://api.osv.dev/v1/query"
USER_AGENT = "phylax-nous-intel/0.1"


def _get_json(src: str, body: Any = None, timeout: int = 30) -> Any:
    """Read JSON from an https URL or a local file path (handy for testing)."""
    if not src.startswith(("http://", "https://")):
        return json.loads(Path(src).read_text(encoding="utf-8"))
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(src, data=data, headers={
        "User-Agent": USER_AGENT, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 (fixed https URLs)
        return json.loads(r.read().decode("utf-8"))


def _safe_patterns(items: list) -> list[str]:
    """Accept community regexes only if short and valid (bad regexes can hang)."""
    ok = []
    for p in items:
        if isinstance(p, str) and 3 <= len(p) <= 200:
            try:
                re.compile(p)
                ok.append(p)
            except re.error:
                pass
    return ok


def update(home: Path, policy: dict, kev_src: str = KEV_URL, osv_src: str = OSV_QUERY_URL) -> dict:
    """Refresh <home>/intel.json and return a summary of what is new."""
    path = home / "intel.json"
    old = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}
    intel: dict[str, Any] = {
        "updated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "packages": {}, "kev_watch_hits": [], "injection_patterns": [],
    }
    summary: dict[str, Any] = {"errors": [], "new_kev": [], "new_package_vulns": []}

    # 1) CISA KEV, filtered to the products you said you use.
    watch = [w.lower() for w in policy.get("watch_products", [])]
    try:
        kev = _get_json(kev_src)
        seen = set(old.get("kev_seen", []))
        for v in kev.get("vulnerabilities", []):
            hay = f"{v.get('vendorProject', '')} {v.get('product', '')}".lower()
            if watch and any(w in hay for w in watch):
                item = {k: v.get(k) for k in ("cveID", "vendorProject", "product",
                                              "dateAdded", "shortDescription", "requiredAction")}
                intel["kev_watch_hits"].append(item)
                if v.get("cveID") not in seen:
                    summary["new_kev"].append(item)
        intel["kev_seen"] = sorted({h["cveID"] for h in intel["kev_watch_hits"]})
        intel["kev_catalog_version"] = kev.get("catalogVersion")
    except Exception as exc:
        summary["errors"].append(f"KEV: {exc}")
        intel["kev_watch_hits"] = old.get("kev_watch_hits", [])
        intel["kev_seen"] = old.get("kev_seen", [])

    # 2) OSV advisories for each MCP server package in your policy.
    for name, info in (policy.get("mcp_servers") or {}).items():
        pkg, eco = info.get("package"), info.get("ecosystem", "npm")
        if not pkg:
            continue
        try:
            q = {"package": {"name": pkg, "ecosystem": eco}}
            if info.get("version"):
                q["version"] = info["version"]
            res = _get_json(osv_src, q) if osv_src.startswith("http") else \
                _get_json(osv_src).get(pkg, {})
            vulns = [{"id": v.get("id"), "summary": v.get("summary", ""),
                      "modified": v.get("modified")} for v in res.get("vulns", [])]
            intel["packages"][pkg] = vulns
            old_ids = {v["id"] for v in (old.get("packages") or {}).get(pkg, [])}
            for v in vulns:
                if v["id"] not in old_ids:
                    summary["new_package_vulns"].append({"server": name, "package": pkg, **v})
        except Exception as exc:
            summary["errors"].append(f"OSV {pkg}: {exc}")
            intel["packages"][pkg] = (old.get("packages") or {}).get(pkg, [])

    # 3) Optional community prompt-injection pattern lists (JSON array of regexes).
    for src in policy.get("injection_pattern_feeds", []):
        try:
            intel["injection_patterns"] += _safe_patterns(_get_json(src))
        except Exception as exc:
            summary["errors"].append(f"patterns {src}: {exc}")
    intel["injection_patterns"] = sorted(set(intel["injection_patterns"]))

    home.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(intel, indent=2), encoding="utf-8")
    summary["updated"] = intel["updated"]
    return summary
