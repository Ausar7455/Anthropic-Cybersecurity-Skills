# Phylax-Nous: Agent Flight Recorder (rough draft 0.1)

A small watchdog that sits next to your AI agents. It **records** every tool,
API and MCP call they make, **judges** each one (allow, warn, review, block),
**learns** what is normal for each agent, and **pulls in new vulnerabilities**
from public security feeds. Its log feeds straight into Wazuh, a free SOC tool.

> Analogy: an airplane's black box plus a co-pilot. The black box records
> everything. The co-pilot speaks up when something looks wrong, and in
> "enforce" mode can take the controls.

Plain Python 3.10+, no extra packages to install.

---

## How it fits together

```
 Your agent (Grok bot, Trader Tay, Cursor)
        |  tool / API / MCP call
        v
 +---------------- Phylax ----------------+
 |  1. Judge "before"  (rules, baseline)  |--- block? -> agent gets an error
 |  2. The real call runs                 |
 |  3. Judge "after"   (scan the answer)  |--- injection? -> quarantine
 |  4. Write one line to the log          |
 +----------------------------------------+
        |                         ^
        v                         |  intel-update (daily)
 ~/.phylax/logs/agent-events.jsonl   CISA KEV + OSV.dev
        |
        v
 Wazuh agent -> Wazuh manager -> alerts dashboard
```

## Words you will see

| Word | Meaning |
| --- | --- |
| **Event** | One action by one agent, e.g. `broker:place_order`. |
| **Verdict** | `allow` (fine), `warn` (odd), `review` (a human should look), `block` (stopped or should be). |
| **Observe mode** | Record and flag only; nothing is stopped. Start here. |
| **Enforce mode** | Also stop `block` calls, and hold `review` calls until a human says yes. |
| **Baseline** | What is normal for each agent, learned from its first 200 events. |
| **ASI01-ASI10** | The OWASP Top 10 for Agentic Applications ids. Every reason carries one. |
| **MCP proxy** | A middleman between Cursor and an MCP server that logs every tool call. |

## What it checks today

| Check | OWASP id | Example |
| --- | --- | --- |
| Action not on the agent's allowlist | ASI02 | Scout agent suddenly calls `POST /withdraw` |
| High-impact action needs a human | ASI09 | `place_order`, `transfer`, `delete` |
| Numeric argument over a hard limit | ASI02 | `qty=5000` when the limit is 100 |
| Credential inside outgoing arguments | ASI03 | Agent pastes an API key into a message |
| Prompt-injection phrase in a tool's answer | ASI01 | News article says "ignore previous instructions" |
| Never-seen action after the learning period | ASI10 | First-ever `filesystem:write_file` |
| Burst of calls far above normal | ASI08 | 300 calls in a minute vs a usual 10 |
| MCP server package has a public advisory | ASI04 | OSV.dev lists a flaw in your server's npm package |
| You marked this action malicious before | ASI10 | Your feedback, applied forever after |
| Optional LLM second opinion (escalate only) | any | Grok reviews flagged events |

---

## Training walkthrough (Windows, PowerShell)

Each step says what it does and why.

### Step 1: Check Python
```powershell
python --version
```
You need 3.10 or newer. If missing, install from python.org and tick
"Add python.exe to PATH".

### Step 2: Go to the folder
```powershell
cd D:\Users\donte\Phylax-Nous\phylax-nous
```
*Why:* `python -m phylax` looks for the `phylax` folder right here.

### Step 3: Run the demo
```powershell
python -m phylax demo
python -m phylax alerts
python -m phylax report
```
*What you will see:* a fake trading agent gets quotes (allowed), reads a news
item with a hidden injection (quarantined), places a small order (needs a
human; the demo pretends you said yes), and tries a 5,000-share order
(blocked). Your data lives in `C:\Users\<you>\.phylax\`.

### Step 4: Make your own policy
```powershell
mkdir $HOME\.phylax -Force
copy config\policy.example.json $HOME\.phylax\policy.json
notepad $HOME\.phylax\policy.json
```
Edit the agent names, what each may do (`allowed`), what needs your approval
(`needs_approval`), and hard limits (`arg_limits`). Keep `"mode": "observe"` for
the first week.

### Step 5: Watch Cursor's MCP servers
Open Cursor > Settings > MCP and wrap each server the way
`examples/cursor-mcp.json` shows: `python -m phylax mcp-proxy --agent ... --server ... -- <the original command>`.
Restart Cursor, use the agent, then run `python -m phylax alerts`.

### Step 6: Watch your Grok bot's tools
Copy the pattern in `examples/grok_agent_example.py`: put
`@rec.watch(agent=..., target=...)` above each tool function and send
`PhylaxBlocked` messages back to the model.

### Step 7: Teach it (continuous learning)
- Something flagged was fine: `python -m phylax feedback <event id> benign`
- Something was bad: `python -m phylax feedback <event id> malicious` (blocked from then on)
- Feed it past activity: `python -m phylax learn old-events.jsonl`

### Step 8: Pull new vulnerabilities daily
```powershell
python -m phylax intel-update
```
Add it to Windows Task Scheduler (daily). It reports new CISA KEV entries for
the products in `watch_products` and new OSV.dev advisories for the MCP
server packages in `mcp_servers`.

### Step 9 (optional): LLM second opinion
Set `PHYLAX_LLM_URL`, `PHYLAX_LLM_MODEL` and `PHYLAX_LLM_KEY` (see
`phylax/llm_judge.py`). The LLM only reviews already-flagged events and can
only make a verdict stricter, because it reads attacker text and could be
tricked too.

### Step 10: Send it to Wazuh
1. Install a Wazuh manager (a spare PC or VM) and the Wazuh agent on the PC
   that runs your AI agents.
2. Paste `wazuh/agent-localfile.xml` into the agent's `ossec.conf`; fix the path.
3. Copy `wazuh/phylax_rules.xml` to the manager's `/var/ossec/etc/rules/`
   and restart it.
4. Phylax alerts now show in the Wazuh dashboard, grouped by OWASP risk.

## Run the tests
```powershell
python -m unittest discover tests
```

## Known limits of this draft
- Pattern-based injection detection catches common phrasings, not clever ones.
- The HTTP side has no automatic wrapper yet: use `rec.run(...)` or `@rec.watch` around your API functions.
- MCP proxy covers stdio servers; remote (HTTP/SSE) MCP servers are not proxied yet.
- `review` in enforce mode needs an `approver` function; the CLI has no approval prompt yet.
- Built from ideas in `skills/securing-agentic-ai-tool-invocation` and
  `skills/implementing-endpoint-detection-with-wazuh` (Apache-2.0).
