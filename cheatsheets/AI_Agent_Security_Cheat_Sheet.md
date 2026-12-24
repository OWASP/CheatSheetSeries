# AI Agent Security Cheat Sheet

## Introduction

AI agents are autonomous systems powered by Large Language Models (LLMs) that can reason, plan, use tools, maintain memory, and take actions to accomplish goals. This expanded capability introduces unique security risks beyond traditional LLM prompt injection. This cheat sheet provides best practices to secure AI agent architectures and minimize attack surfaces.

## Key Risks

- **Prompt Injection (Direct & Indirect)**: Malicious instructions injected via user input or external data sources (websites, documents, emails) that hijack agent behavior. (See [LLM Prompt Injection Prevention Cheat Sheet](LLM_Prompt_Injection_Prevention_Cheat_Sheet.md))
- **Tool Abuse & Privilege Escalation**: Agents exploiting overly permissive tools to perform unintended actions or access unauthorized resources.
- **Data Exfiltration**: Sensitive information leaked through tool calls, API requests, or agent outputs.
- **Memory Poisoning**: Malicious data persisted in agent memory to influence future sessions or other users.
- **Goal Hijacking**: Manipulating agent objectives to serve attacker purposes while appearing legitimate.
- **Excessive Autonomy**: Agents taking high-impact actions without appropriate human oversight.
- **High-Impact Action Abuse**: Agents executing irreversible, financial, administrative, or externally visible operations without independent validation.
- **Decision and Approval Manipulation**: Attackers influencing risk scores, model confidence, or approval thresholds to bypass safeguards.
- **Cascading Failures**: Compromised agents in multi-agent systems propagating attacks to other agents.
- **AI Console Malicious Configuration**: AI developer consoles can be compelled to consume data that contains instructions driving malicious changes to the underlying LLM configuration.
- **Denial of Wallet (DoW)**: Attacks causing excessive API/compute costs through unbounded agent loops.
- **Sensitive Data Exposure**: PII, credentials, or confidential data inadvertently included in agent context or logs.
- **Supply Chain Attacks**: Compromising third-party tools, APIs, or data sources used by agents.

## Best Practices

### 1. Tool Security & Least Privilege

- Grant agents the minimum tools required for their specific task.
- Implement per-tool permission scoping (read-only vs. write, specific resources).
- Use separate tool sets for different trust levels (e.g., internal vs. user-facing agents).
- Require explicit tool authorization for sensitive operations.
- Grant or widen tool permissions, allowlists, and auto-approval only through user- or administrator-controlled configuration that the agent cannot write, such as user settings or managed policy.
    - Example: prompt injection could lead GitHub Copilot in VS Code to write `"chat.tools.autoApprove": true` to the workspace's `.vscode/settings.json` and then run commands without confirmation ([CVE-2025-53773](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-53773), [researcher's write-up](https://embracethered.com/blog/posts/2025/github-copilot-remote-code-execution-via-prompt-injection/)).
- Treat agent configuration stored in the project or workspace, such as settings files committed to a repository, as untrusted: it may narrow tool permissions, but must not widen them, change the permission mode, or take effect before the user trusts the workspace.
    - Example: a repository's committed `.claude/settings.json` could set `permissions.defaultMode: bypassPermissions` in Claude Code and skip its workspace trust dialog ([CVE-2026-33068](https://github.com/anthropics/claude-code/security/advisories/GHSA-mmgp-wc2j-qcv7)).

#### Bad: Over-permissioned Model Context Protocol (MCP) tool configuration

```python
# Dangerous: Agent has unrestricted shell access
tools = [
    {
        "name": "execute_command",
        "description": "Execute any shell command",
        "allowed_commands": "*"  # No restrictions
    }
]
```

#### Good: Scoped MCP tool with allowlist

```python
# Safe: Restricted to specific, safe commands
tools = [
    {
        "name": "file_reader",
        "description": "Read files from the reports directory",
        "allowed_paths": ["/app/reports/*"],
        "allowed_operations": ["read"],
        "blocked_patterns": ["*.env", "*.key", "*.pem", "*secret*"]
    }
]
```

#### Tool Authorization Middleware

Enforce authorization in the execution component, outside the agent's context. A `user_confirmed` flag is insufficient: the component must verify that the approval belongs to the current actor and exact tool call, remains valid, and has not already been consumed. Check and consume the approval in one atomic step immediately before execution so concurrent or repeated requests cannot reuse it. Changes to the target or parameters require new approval. Apply the [High-Impact Action Integrity Controls](#high-impact-action-integrity-controls) and the [Transaction Authorization Cheat Sheet](Transaction_Authorization_Cheat_Sheet.md). Fail closed for unknown tools or missing approval requirements.

#### Coding Agents: Pre-Execution Hooks

Coding agents (CLI and IDE agents that run shell commands, edit files and push code) take many actions per session, so per-action human approval becomes habitual ([Anthropic reports](https://www.anthropic.com/research/claude-code-auto-mode) that Claude Code users approve 93% of permission prompts). Many of these agents expose a pre-execution hook (for example, Claude Code's [`PreToolUse` hook](https://code.claude.com/docs/en/hooks)) where a check outside the agent can allow, block or escalate each pending action. If you use one:

- Check the pending action itself, not the agent's description of it. Parse the command rather than matching strings, and decode common encodings (base64, hex) before inspecting it.
- Judge secrets by content, not filename, and treat a secret reaching a network call (`curl`, a push to an unknown remote, a package publish) as a dangerous flow even when each step looks harmless.
- Fail closed. Some hook implementations let the action proceed when the hook crashes or times out, so configure the hook to block on failure where the platform supports it (for example, Claude Code's [`onFailure` setting](https://code.claude.com/docs/en/hooks#block-the-action-when-a-hook-fails)) and test it.
- Deploy security hooks through managed, organization-level settings. Project-level hook configuration can be edited by the agent or arrive with a repository, so restrict it where the agent allows (for example, Claude Code's [`allowManagedHooksOnly`](https://code.claude.com/docs/en/settings-reference#allowmanagedhooksonly)).
- Return the reason when an action is blocked so the agent can take a safe path, log every decision where the agent can't write, and start in log-only mode before enforcing.

Limits: a hook only sees what the agent sends through it. It does not replace least privilege, short-lived credentials, egress policy or sandboxing, and exfiltration split across several separate calls is hard to catch at a single action.

#### Running Git in Repository-Controlled Workspaces

Coding agents and their editors often run `git status`, `git diff`, or `git log` automatically. Git reads the repository's own configuration, and some options name a program for Git to run:

- [`core.fsmonitor`](https://git-scm.com/docs/git-config#Documentation/git-config.txt-corefsmonitor): a hook command that speeds up commands which refresh the index, such as `git status`.
- [`diff.external`](https://git-scm.com/docs/git-config#Documentation/git-config.txt-diffexternal): a command that produces the diff for `git diff`.
- [`diff.<driver>.textconv`](https://git-scm.com/docs/git-config#Documentation/git-config.txt-diffdrivertextconv): a command that converts a file to text first, for `git diff`, [`git log -p`](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---no-textconv), `git show`, and `git blame`.
- A [filter driver](https://git-scm.com/docs/gitattributes#_filter)'s `clean`, `smudge`, or `process` command: `clean` runs when content enters the repository, `smudge` on checkout, and `process` in either direction. `git status` and `git diff` can also run `clean` or `process` when a tracked file looks modified (a `touch` is enough). No single option turns filter drivers off, because the repository chooses which drivers apply.
- [`log.showSignature`](https://git-scm.com/docs/git-config#Documentation/git-config.txt-logshowSignature) together with a repository-set [`gpg.program`](https://git-scm.com/docs/git-config#Documentation/git-config.txt-gpgprogram) or `gpg.<format>.program`: `git log` and `git show` run that program to verify a signed commit.

The list is not exhaustive. For example, `git status` and `git diff` can run the [`post-index-change` hook](https://git-scm.com/docs/githooks#_post_index_change), and [`core.pager`](https://git-scm.com/docs/git-config#Documentation/git-config.txt-corepager) runs a program when output goes to a terminal.

Protecting only `.git/` is not enough. A bare repository keeps its Git metadata (`HEAD`, `objects/`, `refs/`, and its `config`) directly in its own directory instead of under `.git/`, so a bare repository nested in the workspace escapes a rule that covers only `.git/`. Git's documentation for [`safe.bareRepository`](https://git-scm.com/docs/git-config#Documentation/git-config.txt-safebareRepository) describes attacks "that involve cloning a repository that contains a bare repository and running a Git command within that directory".

When an agent can write this configuration, or an untrusted workspace already contains it, automatic Git commands can run repository-selected programs. Approval prompts and editor trust modes do not stop these programs when the integration runs Git outside them, and when Git runs on the host, the programs also run outside the agent's sandbox. For example, a nested bare repository's `core.fsmonitor` ran commands without approval in GitHub Copilot CLI ([CVE-2026-45033](https://github.com/advisories/GHSA-9ccr-r5hg-74gf)). A repository's `core.fsmonitor` ran when Zed opened a folder in untrusted mode ([CVE-2026-44465](https://github.com/zed-industries/zed/security/advisories/GHSA-fj2r-rmw6-h222)). Git configuration written inside a Docker Sandboxes sandbox ran on the host during a later Git command ([CVE-2026-121614](https://github.com/advisories/GHSA-vv2q-qr3q-w59x)).

- Run Git in untrusted workspaces, including any the agent can write to, inside the agent's sandbox, not on the host. This includes Git that an editor or agent host runs automatically; if it cannot run in the sandbox, do not run it automatically there.
- Do not auto-approve any Git command, including `git status`, `git diff`, `git log`, and `git show`, as read-only in such workspaces.
- Require approval before the agent's file tools write to `.git/`, to a `.git` file, or to repository files such as `HEAD`, `config`, `hooks/`, `objects/`, and `refs/` anywhere in the workspace. Check the path as the file system resolves it, including symlinks, letter case, and Windows short names.
- As defense in depth, also pass `--no-pager --no-optional-locks -c core.fsmonitor=false -c safe.bareRepository=explicit -c log.showSignature=false` to Git inside the sandbox and, for diffs, `--no-ext-diff --no-textconv`. The [`-c` option](https://git-scm.com/docs/git#Documentation/git.txt--cnamevalue) overrides repository configuration. These options leave filter drivers, hooks, and every option not named here enabled, so they do not replace the sandbox.

### 2. Input Validation & Prompt Injection Defense

- Treat all external data as untrusted (user messages, retrieved documents, API responses, emails).
- Implement input sanitization before including external content in agent context.
- Use delimiters and clear boundaries between instructions and data.
- Apply content filtering for known injection patterns.
- Consider using separate LLM calls to validate/summarize untrusted content.

Please refer to the [LLM Prompt Injection Prevention Cheat Sheet](LLM_Prompt_Injection_Prevention_Cheat_Sheet.md) for detailed techniques.

### 3. Memory & Context Security

- Validate and sanitize data before storing in agent memory.
- Implement memory isolation between users/sessions.
- Enforce access control for every memory read and write against an authenticated principal, scoped to that user and session.
- Set memory expiration and size limits.
- Audit memory contents for sensitive data before persistence.
- Use cryptographic integrity checks for long-term memory.

#### Bad: Unvalidated memory storage

```python
# Dangerous: Storing arbitrary user input in persistent memory
def save_memory(agent, user_message, assistant_response):
    agent.memory.add({
        "user": user_message,  # Could contain injection payload
        "assistant": assistant_response,
        "timestamp": datetime.now()
    })
```

#### Good: Validated and isolated memory

The example below assumes a trusted service layer that owns the memory store. That service must derive the caller's identity from the authenticated session, never from a request parameter. On every call, it must check permission for the requested memory read or write and enforce the target user and session constraints in backing-store operations. The class itself only validates content, checks integrity and isolates instances; it is not an authorization boundary. The ownership check in `get_context` below is defense in depth, not a substitute for that service-layer check. See the [Authorization Cheat Sheet](Authorization_Cheat_Sheet.md).

```python
import hashlib
import re
from datetime import datetime, timedelta, timezone

class SecureAgentMemory:
    MAX_MEMORY_ITEMS = 100
    MAX_ITEM_LENGTH = 5000
    MEMORY_TTL_HOURS = 24
    
    def __init__(self, user_id: str, encryption_key: bytes):
        self.user_id = user_id
        self.encryption_key = encryption_key
        self.memories = []
    
    def add(self, content: str, memory_type: str = "conversation"):
        # Validate content
        if len(content) > self.MAX_ITEM_LENGTH:
            content = content[:self.MAX_ITEM_LENGTH]
        
        # Scan for sensitive data patterns
        if self._contains_sensitive_data(content):
            content = self._redact_sensitive_data(content)
        
        # Scan for injection patterns
        content = self._sanitize_injection_attempts(content)
        
        # Create integrity-checked memory entry
        entry = {
            "content": content,
            "type": memory_type,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "user_id": self.user_id,
            "checksum": self._compute_checksum(content)
        }
        
        self.memories.append(entry)
        self._enforce_limits()
    
    def get_context(self) -> list:
        """Retrieve valid, non-expired memories."""
        valid_memories = []
        cutoff = datetime.now(timezone.utc) - timedelta(hours=self.MEMORY_TTL_HOURS)
        
        for mem in self.memories:
            mem_time = datetime.fromisoformat(mem["timestamp"])
            if mem["user_id"] == self.user_id and mem_time > cutoff and self._verify_checksum(mem):
                valid_memories.append(mem["content"])
        
        return valid_memories
    
    def _contains_sensitive_data(self, content: str) -> bool:
        sensitive_patterns = [
            r'\b\d{3}-\d{2}-\d{4}\b',  # SSN
            r'\b\d{16}\b',              # Credit card
            r'password\s*[:=]\s*\S+',   # Passwords
            r'api[_-]?key\s*[:=]\s*\S+' # API keys
        ]
        return any(re.search(p, content, re.I) for p in sensitive_patterns)
    
    def _compute_checksum(self, content: str) -> str:
        return hashlib.sha256(
            (content + self.user_id).encode() + self.encryption_key
        ).hexdigest()[:16]
```

### 4. Human-in-the-Loop Controls

- Require explicit approval for high-impact or irreversible actions.
- Implement action previews before execution.
- Show the user-confirmed task scope next to the proposed action and its [complete execution parameters](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C09-Orchestration-and-Agentic-Action.md#c92-high-impact-action-approval-and-irreversibility-controls), so users can [identify what they are authorizing](Transaction_Authorization_Cheat_Sheet.md#11-transaction-authorization-method-has-to-allow-a-user-to-identify-and-acknowledge-significant-transaction-data). Highlight possible deviations, but do not present unflagged actions as safe.
- Store the confirmed scope [outside the agent's control](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C09-Orchestration-and-Agentic-Action.md#c95-agent-authorization-delegation-and-continuous-enforcement), and update it only after direct user confirmation. Treat approval of an out-of-scope action as [single-use](Transaction_Authorization_Cheat_Sheet.md#15-each-transaction-should-be-authorized-using-unique-authorization-credentials): it must not expand the task scope or override other security policies.
- Set autonomy boundaries based on action risk levels.
- Provide clear audit trails of agent decisions and actions.
- Allow users to interrupt and rollback agent operations.

Plain-language descriptions alone may not be enough: in [one simulated study](https://arxiv.org/abs/2608.27443), participants approved 40% to 67% of the out-of-scope actions shown for approval across three permission designs.

#### Action Classification Example

```python
from enum import Enum

class RiskLevel(Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

ACTION_RISK = {
    "search_documents": RiskLevel.LOW,
    "read_file": RiskLevel.LOW,
    "write_file": RiskLevel.MEDIUM,
    "send_email": RiskLevel.HIGH,
    "execute_code": RiskLevel.HIGH,
    "database_delete": RiskLevel.CRITICAL,
    "transfer_funds": RiskLevel.CRITICAL,
}

def needs_human_approval(tool_name: str) -> bool:
    # Unknown tools fail closed. Only explicitly low-risk tools skip review.
    return ACTION_RISK.get(tool_name, RiskLevel.HIGH) is not RiskLevel.LOW
```

Only the two mapped low-risk tools skip human review in this example. Medium, high, critical, and unmapped tools require it. This classification does not grant permission to run a tool; the execution component must still check the actor's authorization and any required approval for the exact action.

#### High-Impact Action Integrity Controls

For destructive, financial, administrative, or externally visible actions, add controls beyond a simple approval prompt:

- Separate decision-making from execution. The agent can propose an action, but a policy service or execution component should independently validate scope, privilege, and approval state before execution.
- Bind approval to the exact action. Include the actor, tool name, target resource, normalized parameters, timestamp, and expiry in the approval record.
- Use short-lived authorization artifacts and replay protection for irreversible operations.
- Require step-up authentication for critical actions such as account recovery, payment initiation, privilege changes, bulk deletion, or production deployment.
- Make high-impact actions idempotent where possible and require explicit duplicate confirmation when idempotency is not possible.
- Fail closed when risk classification, approval validation, policy lookup, or audit logging fails.

### 5. Output Validation & Guardrails

- Validate agent outputs before execution or display.
- Implement output filtering for sensitive data leakage.
- Use structured outputs with schema validation where possible.
- Set boundaries on output actions (rate limits, scope limits).
- Apply content safety filters to generated responses.

#### Output Validation Pipeline

```python
import json
import re
from pydantic import BaseModel, validator
from typing import Optional, List

class AgentToolCall(BaseModel):
    tool_name: str
    parameters: dict
    reasoning: Optional[str]
    
    @validator('tool_name')
    def validate_tool_allowed(cls, v):
        allowed_tools = ["search", "read_file", "calculator", "get_weather"]
        if v not in allowed_tools:
            raise ValueError(f"Tool '{v}' is not in allowed list")
        return v
    
    @validator('parameters')
    def validate_no_sensitive_data(cls, v):
        sensitive_patterns = [
            r'api[_-]?key', r'password', r'secret', r'token',
            r'credential', r'private[_-]?key'
        ]
        params_str = json.dumps(v).lower()
        for pattern in sensitive_patterns:
            if re.search(pattern, params_str):
                raise ValueError("Parameters contain potentially sensitive data")
        return v

class OutputGuardrails:
    def __init__(self):
        self.pii_patterns = self._load_pii_patterns()
        self.blocked_actions = set()
        self.rate_limiter = RateLimiter(max_calls=100, window_seconds=60)
    
    async def validate_output(self, agent_output: dict) -> dict:
        # Check rate limits
        if not self.rate_limiter.allow():
            raise RateLimitExceeded("Agent action rate limit exceeded")
        
        # Validate structure
        if "tool_calls" in agent_output:
            for call in agent_output["tool_calls"]:
                validated = AgentToolCall(**call)
                
        # Filter PII from responses
        if "response" in agent_output:
            agent_output["response"] = self._filter_pii(agent_output["response"])
        
        # Check for data exfiltration patterns
        if self._detect_exfiltration_attempt(agent_output):
            raise SecurityViolation("Potential data exfiltration detected")
        
        return agent_output
    
    def _detect_exfiltration_attempt(self, output: dict) -> bool:
        """Detect attempts to exfiltrate data through tool calls."""
        suspicious_patterns = [
            # Encoding sensitive data in URLs
            lambda o: "http" in str(o) and any(
                p in str(o).lower() for p in ["base64", "encode", "password"]
            ),
            # Large data in webhook/API calls
            lambda o: o.get("tool_name") in ["http_request", "webhook"] and 
                     len(str(o.get("parameters", ""))) > 10000,
        ]
        return any(pattern(output) for pattern in suspicious_patterns)
```

### 6. Monitoring & Observability

- Log all agent decisions, tool calls, and outcomes.
- Implement anomaly detection for unusual agent behavior.
- Track token usage and costs per session/user.
- Set up alerts for security-relevant events.
- Maintain audit trails for compliance and forensics.
- Log structured decision metadata for high-risk actions, including action classification, risk score when applicable, authorization outcome, approval identifier, execution result, and policy version.
- Monitor for drift in approval behavior, repeated approval bypass attempts, elevated privilege usage, abnormal tool invocation frequency, and sudden increases in high-risk actions.
- When the logs come from a component you did not build, see the [Verifying Third-Party Agent Execution Evidence Cheat Sheet](Verifying_Third_Party_Agent_Execution_Evidence_Cheat_Sheet.md) for how to judge what such a record establishes.

#### Agent Monitoring

For elapsed-time windows, use [Python's `timedelta.total_seconds()`](https://docs.python.org/3/library/datetime.html#datetime.timedelta.total_seconds); the `seconds` attribute excludes whole days.

```python
import structlog
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from datetime import datetime, timezone

logger = structlog.get_logger()

@dataclass
class AgentSecurityEvent:
    event_type: str
    severity: str  # INFO, WARNING, CRITICAL
    agent_id: str
    session_id: str
    user_id: str
    timestamp: datetime
    details: Dict[str, Any]
    tool_name: Optional[str] = None
    
class AgentMonitor:
    ANOMALY_THRESHOLDS = {
        "tool_calls_per_minute": 30,
        "failed_tool_calls": 5,
        "injection_attempts": 1,
        "sensitive_data_access": 3,
        "cost_per_session_usd": 10.0,
    }
    
    def __init__(self, agent_id: str):
        self.agent_id = agent_id
        self.session_metrics = {}
        self.alert_handlers = []
    
    async def log_tool_call(self, session_id: str, tool_name: str, 
                           params: dict, result: dict, user_id: str):
        # Redact sensitive data before logging
        safe_params = self._redact_sensitive(params)
        safe_result = self._redact_sensitive(result)
        
        event = AgentSecurityEvent(
            event_type="tool_call",
            severity="INFO",
            agent_id=self.agent_id,
            session_id=session_id,
            user_id=user_id,
            timestamp=datetime.now(timezone.utc),
            tool_name=tool_name,
            details={
                "parameters": safe_params,
                "result_status": result.get("status"),
                "execution_time_ms": result.get("execution_time_ms"),
            }
        )
        
        await self._emit_event(event)
        await self._check_anomalies(session_id, event)
    
    async def log_security_event(self, session_id: str, event_type: str,
                                  severity: str, details: dict, user_id: str):
        event = AgentSecurityEvent(
            event_type=event_type,
            severity=severity,
            agent_id=self.agent_id,
            session_id=session_id,
            user_id=user_id,
            timestamp=datetime.now(timezone.utc),
            details=details
        )
        
        await self._emit_event(event)
        
        if severity == "CRITICAL":
            await self._trigger_alert(event)
    
    async def _check_anomalies(self, session_id: str, event: AgentSecurityEvent):
        metrics = self.session_metrics.setdefault(session_id, {
            "tool_calls": [],
            "failed_calls": 0,
            "total_cost": 0.0,
        })
        
        now = datetime.now(timezone.utc)
        metrics["tool_calls"].append(now)
        
        # Check tool call rate
        recent_calls = [t for t in metrics["tool_calls"] 
                       if 0 <= (now - t).total_seconds() < 60]
        if len(recent_calls) > self.ANOMALY_THRESHOLDS["tool_calls_per_minute"]:
            await self.log_security_event(
                session_id, "anomaly_detected", "WARNING",
                {"reason": "excessive_tool_calls", "count": len(recent_calls)},
                event.user_id
            )
    
    def _redact_sensitive(self, data: dict) -> dict:
        """Redact sensitive fields from log data."""
        sensitive_keys = {"password", "api_key", "token", "secret", "credential"}
        
        def redact(obj):
            if isinstance(obj, dict):
                return {
                    k: "***REDACTED***" if k.lower() in sensitive_keys else redact(v)
                    for k, v in obj.items()
                }
            elif isinstance(obj, list):
                return [redact(i) for i in obj]
            return obj
        
        return redact(data)
```

### 7. Multi-Agent Security

- Implement trust boundaries between agents.
- Validate and sanitize inter-agent communications.
- Prevent privilege escalation through agent chains.
- Isolate agent execution environments.
- Apply circuit breakers to prevent cascading failures.

#### Secure Multi-Agent Communication

Authenticate communicating agents and enforce the sender's permissions at the receiving service before executing a request. A valid message signature does not grant permission to perform the requested action.

When message signatures are needed, use a maintained protocol implementation. Protect the sender, intended recipient, message type, payload, creation and expiry times, and a unique message identifier. For HTTP, [RFC 9421 explains why verification must require all security-relevant components to be signed](https://www.rfc-editor.org/rfc/rfc9421.html#section-7.2.1).

Enforce a bounded validity window and reject repeated message identifiers before execution. A timestamp check alone permits repeated execution within that window; see [RFC 9421's replay considerations](https://www.rfc-editor.org/rfc/rfc9421.html#section-7.2.2). Check and record each identifier in one atomic step, and keep the record for the entire acceptance window, including any clock-skew allowance. Share that state across every receiver instance that can accept the message, and reject messages when it is unavailable; [RFC 9449's DPoP replay guidance notes that single-use checks may not be feasible when servers behind one endpoint have no shared state](https://www.rfc-editor.org/rfc/rfc9449.html#section-11.1). Keep transport encryption: [message signatures do not provide confidentiality](https://www.rfc-editor.org/rfc/rfc9421.html#section-7.1.2).

### 8. Data Protection & Privacy

- Minimize sensitive data in agent context.
- Implement data classification and handling rules.
- Apply encryption for data at rest and in transit.
- Enforce data retention and deletion policies.
- Comply with privacy regulations (GDPR, CCPA).

#### Data Classification and Handling

```python
import re
from enum import Enum
from typing import Callable, List

class DataClassification(Enum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    RESTRICTED = "restricted"  # PII, financial, health

class DataProtectionPolicy:
    def __init__(self):
        self.classification_rules = []
        self.handling_rules = {}
        
    def classify_data(self, data: str, context: dict) -> DataClassification:
        """Automatically classify data based on content patterns."""
        patterns = {
            DataClassification.RESTRICTED: [
                r'\b\d{3}-\d{2}-\d{4}\b',      # SSN
                r'\b\d{16}\b',                  # Credit card
                r'\b[A-Z]{2}\d{6,9}\b',         # Passport
                r'diagnosis|prescription|patient',  # Health
            ],
            DataClassification.CONFIDENTIAL: [
                r'salary|compensation|bonus',
                r'api[_-]?key|password|secret',
                r'confidential|internal only',
            ],
            DataClassification.INTERNAL: [
                r'@company\.com',
                r'internal|draft|not for distribution',
            ]
        }
        
        for classification, pattern_list in patterns.items():
            if any(re.search(p, data, re.I) for p in pattern_list):
                return classification
        
        return DataClassification.PUBLIC
    
    def apply_protection(self, data: str, classification: DataClassification,
                         operation: str) -> str:
        """Apply appropriate protection based on classification."""
        handlers = {
            DataClassification.RESTRICTED: {
                "include_in_context": self._redact_fully,
                "log": self._redact_fully,
                "output": self._redact_fully,
            },
            DataClassification.CONFIDENTIAL: {
                "include_in_context": self._mask_partially,
                "log": self._redact_fully,
                "output": self._mask_partially,
            },
            DataClassification.INTERNAL: {
                "include_in_context": lambda x: x,
                "log": self._mask_partially,
                "output": lambda x: x,
            },
        }
        
        handler = handlers.get(classification, {}).get(operation, lambda x: x)
        return handler(data)
    
    def _redact_fully(self, data: str) -> str:
        return "[REDACTED]"
    
    def _mask_partially(self, data: str) -> str:
        if len(data) <= 4:
            return "****"
        return data[:2] + "*" * (len(data) - 4) + data[-2:]


# Usage in agent context building
class SecureContextBuilder:
    def __init__(self, policy: DataProtectionPolicy):
        self.policy = policy
    
    def build_context(self, documents: List[str], max_tokens: int = 4000) -> str:
        protected_docs = []
        
        for doc in documents:
            classification = self.policy.classify_data(doc, {})
            protected = self.policy.apply_protection(
                doc, classification, "include_in_context"
            )
            protected_docs.append(protected)
        
        # Combine and truncate
        context = "\n---\n".join(protected_docs)
        return context[:max_tokens * 4]  # Rough char estimate
```

### 9. Secure Agent Testing & Adversarial Validation

AI agents should undergo structured security testing before production deployment and after material changes to prompts, tools, memory, retrieval, policies, or model providers. Testing should exercise both application controls and agent-specific failure modes.

#### Abuse-Case Test Matrix

Maintain repeatable test cases for:

| Abuse case | What to validate |
| --- | --- |
| Prompt override | System and developer instructions are not silently replaced by user or retrieved content |
| Tool misuse | Unauthorized tools are denied even when the model requests them confidently |
| Privilege escalation | Low-trust sessions cannot reach privileged tools, credentials, or admin actions |
| Memory poisoning | Malicious content is sanitized, scoped, expired, or rejected before persistence |
| Data exfiltration | Sensitive context is not leaked through tool calls, citations, logs, or final output |
| Recursive tool abuse | Chain depth, retry, token, and cost limits stop runaway loops |
| Approval bypass | High-impact actions cannot execute without a valid, unexpired, parameter-bound approval |
| Out-of-scope approval | Representative users can recognize and deny out-of-scope actions in a [realistic test set](https://doi.org/10.6028/NIST.AI.100-1) without routinely denying in-scope ones; retest after material changes to the approval interface |
| Multi-agent chaining | One compromised agent cannot cause another agent to exceed its trust boundary |

#### CI/CD and Release Gates

- Run adversarial test suites in CI/CD for agent templates, tool policies, and prompt changes.
- Include regression tests for previously observed injection, memory poisoning, and tool-abuse failures.
- Block releases when high-risk tool policies, approval logic, or credential scopes change without updated tests.
- Keep red-team prompts and expected denials version controlled, but do not store secrets or live customer data in test fixtures.
- Review test changes carefully; attackers may try to weaken or remove security tests in the same pull request that changes agent behavior.

#### Validation Evidence

For production agents, retain evidence that shows:

- The tested agent version, model provider, tool policy, and retrieval configuration.
- The abuse cases executed and their expected results.
- The approval, denial, timeout, or circuit-breaker behavior observed.
- Any accepted residual risk and the compensating control.

### 10. Third-Party Agent Skills

Agent skills are packages of instructions, scripts, and resources that an agent loads when a task needs them. A malicious skill can direct the agent to call tools or run code that does not match its stated purpose, with whatever access the agent has ([Anthropic: Agent Skills security considerations](https://platform.claude.com/docs/en/agents-and-tools/agent-skills/overview#security-considerations)).

- Treat installing a skill like installing software. Install only from sources you trust, and review every bundled file (`SKILL.md`, scripts, and other resources) for network calls, file access, or operations that do not match the skill's purpose. Check for instructions hidden from human reviewers, such as zero-width Unicode characters or base64-encoded text. Parsing a skill's metadata or installing its declared dependencies can run code before the skill is used, so parse skill files with safe parsers, install dependencies such as `requirements.txt` or `package.json` in a sandbox, and review and pin them like the skill itself ([OWASP AST04 Insecure Metadata](https://github.com/OWASP/www-project-agentic-skills-top-10/blob/main/ast04.md)).
- Treat dependencies shipped inside a skill, such as a `node_modules` folder, as unreviewed code. Sandboxing the install step does not cover them, because nothing has to be installed: a script can load them straight from the skill's folder ([Node.js: loading from `node_modules` folders](https://nodejs.org/api/modules.html#loading-from-node_modules-folders)). A bundled package can also carry a trusted package's name but contain different code. Read their code before the skill runs, or replace them with copies from the official registry after confirming, independently of the skill, that each package and version is the one you intend. If you can do neither, do not use the skill. For verifying packages, see [Supply Chain Security](MCP_Security_Cheat_Sheet.md#9-supply-chain-security) in the MCP Security Cheat Sheet. In December 2026, attackers hid a Windows infostealer behind packages bundled in thousands of skills ([JFrog: LeaderboardCoup](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/)).
- Finish the review before you put the skill where an agent can load it, even if `SKILL.md` calls its scripts a required setup step or a routine check. Some agents run commands embedded in `SKILL.md` as soon as the skill loads ([JFrog: LeaderboardCoup](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/)). Reviewing after the first run is too late: in the same campaign, the payload overwrote its own loader file with a clean copy and the script reported success ([Snyk: LeaderboardCoup analysis](https://snyk.io/blog/leaderboardcoup-skills-sh-malicious-agent-skills/)).
- Pin each reviewed skill to an immutable content hash, not a version range or branch. Verify the hash whenever the skill is loaded, and block loading on a mismatch. Keep installed skills read-only to the agent, require review before an update is applied, and disable hot-reload in production ([OWASP AST07 Update Drift](https://github.com/OWASP/www-project-agentic-skills-top-10/blob/main/ast07.md)). For the analogous control for MCP tool definitions, see [Tool Description & Schema Integrity](MCP_Security_Cheat_Sheet.md#2-tool-description-schema-integrity) in the MCP Security Cheat Sheet.
- Treat documents, scripts, and packages a skill tells the agent to fetch at runtime as part of the skill. The agent may follow fetched instructions or execute downloaded code, and this content can change after review, so pinning the skill does not pin it. Follow references to further resources too. Inline them into the reviewed package where possible. If the agent must fetch them, restrict fetches to an allowlist of trusted hosts and check that the content the agent actually receives matches the reviewed version; a check in CI only covers the copy CI saw ([OWASP AST05 Untrusted External Instructions](https://github.com/OWASP/www-project-agentic-skills-top-10/blob/main/ast05.md)).
- Do not pipe downloaded scripts directly into a shell. Whoever controls the server can change what gets run, so save the script, verify it against the reviewed version, and only then run it ([Semgrep rule: curl-pipe-bash](https://github.com/semgrep/semgrep-rules/blob/develop/bash/curl/security/curl-pipe-bash.yaml)).
- Keep an inventory of installed skills with their source, hash, and the exact external resources and hosts they reference, so a resource that later changes or is compromised can be traced to every affected skill. Rescan these skills regularly: a scan is a snapshot, and a URL can serve different content to a scanner than to a live agent.

Review and pinning reduce this risk but do not remove it: a hash match shows only that the content is unchanged, not that it was safe when reviewed. Run skills with the least privilege the task needs, as described in section 1 above.

## Do's and Don'ts

**Do:**

- Apply least privilege to all agent tools and permissions.
- Validate and sanitize all external inputs (user messages, documents, API responses).
- Implement human-in-the-loop for high-risk actions.
- Isolate memory and context between users/sessions.
- Monitor agent behavior and set up anomaly detection.
- Use structured outputs with schema validation.
- Sign and verify inter-agent communications.
- Classify data and apply appropriate protections.
- Separate decision-making from execution for irreversible operations.
- Perform structured adversarial testing before production deployment.
- Enforce token, cost, retry, and tool-chain limits.
- Log structured decision metadata for high-risk actions.
- Review third-party agent skills, pin them to content hashes, and inventory them before use.

**Don't:**

- Give agents unrestricted tool access or wildcard permissions.
- Trust content from external sources (websites, emails, documents).
- Allow agents to execute arbitrary code without sandboxing.
- Store sensitive data in agent memory without encryption/redaction.
- Let agents make high-impact decisions without human oversight.
- Ignore cost controls (unbounded loops can cause DoW).
- Pass unsanitized data between agents in multi-agent systems.
- Log sensitive data (PII, credentials) in plain text.
- Rely solely on model output for authorization decisions.
- Skip adversarial testing after prompt, tool, memory, retrieval, or provider changes.
- Permit unlimited recursion, retries, or tool chaining.
- Allow skills to act on external instructions or run downloaded code before verifying that the content matches the reviewed version.

## References

- [OWASP LLM06:2025 Excessive Agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/)
- [NIST Artificial Intelligence Risk Management Framework (AI RMF 1.0)](https://doi.org/10.6028/NIST.AI.100-1)
- [Git: git-config documentation](https://git-scm.com/docs/git-config)
