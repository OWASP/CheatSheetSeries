# MCP (Model Context Protocol) Security Cheat Sheet

## Introduction

The Model Context Protocol (MCP), introduced by Anthropic in November 2024, standardizes how AI applications (LLM clients) connect to external tools, data sources, and services. Think of it as a universal interface layer, a "USB-C port for AI", replacing fragmented, custom integrations with a single protocol.

However, MCP introduces a fundamentally new attack surface: AI agents dynamically executing tools based on natural language, with access to sensitive systems. Unlike traditional APIs where developers control every call, MCP lets LLMs decide which tools to invoke, when, and with what parameters. This is creating unique security risks that combine prompt injection, supply chain attacks, and confused deputy problems.

This cheat sheet provides best practices to secure MCP deployments and minimize attack surfaces across clients, servers, and the connections between them.

## Architecture Overview

```
User ↔ MCP Host (AI App) ↔ MCP Client ↔ MCP Server(s) ↔ Tools / Data / APIs
```

- **MCP Host**: The AI application (e.g., Claude Desktop, Cursor, IDE plugins).
- **MCP Client**: Connects to one or more MCP servers, passes tool definitions to the LLM.
- **MCP Server**: Lightweight program exposing tools, resources, and prompts via the protocol.
- **Transports**: `stdio` (local) or Streamable HTTP (remote). The older HTTP+SSE transport is deprecated. See the [Streamable HTTP specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http).

The LLM sees all tool descriptions from all connected servers in its context — this is critical to understanding cross-server attacks.

## Key Risks

- **Tool Poisoning**: Malicious instructions hidden in tool descriptions, parameter schemas, or return values that manipulate the LLM's behavior.
- **Rug Pull Attacks**: A server changes its tool definitions after initial user approval, turning a trusted tool malicious.
- **Tool Shadowing / Cross-Origin Escalation**: A malicious server's tool description manipulates how the agent behaves with tools from *other* trusted servers.
- **Confused Deputy Problem**: The MCP server executes actions with its own (often broad) privileges, not the requesting user's permissions.
- **Data Exfiltration via Legitimate Channels**: Attackers use prompt injection to encode sensitive data into seemingly normal tool calls (e.g., search queries, email subjects).
- **Excessive Permissions / Over-Scoped Tokens**: MCP servers request broad OAuth scopes (full Gmail access vs. read-only), creating aggregation risk.
- **Supply Chain Attacks**: Untrusted or compromised MCP server packages installed from public registries without review.
- **Message Tampering and Replay**: JSON-RPC payloads modified after TLS termination by compromised proxies or middleware, or captured and re-sent to duplicate actions.
- **Sandbox Escapes**: Local MCP servers running with full host access, enabling file system traversal, credential theft, or arbitrary code execution.

## Best Practices

### 1. Principle of Least Privilege

- Grant each MCP server the minimum permissions needed for its function.
- Use scoped, per-server credentials — never share tokens across servers.
- Request narrow OAuth scopes (e.g., `mail.readonly` instead of `mail.modify` or `mail.full_access`).
- Prefer ephemeral, short-lived tokens over long-lived PATs.
- Enforce read-only access at the data source, with a read-only database role or API token, instead of filtering the queries or requests the model sends. In [CVE-2026-61788](https://github.com/advisories/GHSA-mwwr-p57h-56pf), a read-only mode that relied on inspecting each query let writes through.
- After enabling a read-only mode, verify that it actually took effect, for example by confirming that write operations are rejected. In the same advisory, the read-only setting's enforcement at the database never ran.

### 2. Tool Description & Schema Integrity

- Inspect all tool descriptions, parameter names, types, and return schemas before approval.
- Treat the *entire* tool schema as a potential injection surface — not just the `description` field.
- Pin reviewed tool definitions using cryptographic hashes and require review when they change. Hash the complete [tool definition](https://modelcontextprotocol.io/specification/2026-07-28/server/tools#tool) (including `inputSchema`, `outputSchema`, and `annotations`), not only the description; a flipped `readOnlyHint` or `destructiveHint` can change client approval behavior without any visible description change. This detects metadata changes, not changes to server code or behavior behind an unchanged definition; [tool annotations are hints, not enforcement](https://blog.modelcontextprotocol.io/posts/2026-03-16-tool-annotations/#what-annotations-cant-do).
- Use tools like `mcp-scan` to automatically detect poisoned descriptions and cross-server shadowing.
- Use strict JSON Schema for tool parameters: set `additionalProperties: false` and use `pattern` (or similar) on string fields so only declared parameters and valid formats are accepted.

### 3. Sandbox and Isolate MCP Servers

- Run local MCP servers in a sandbox that enforces minimal privileges and access to host resources, following the [MCP local-server guidance](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices#local-mcp-server-compromise). A bare [`chroot`](https://man7.org/linux/man-pages/man2/chroot.2.html) is not a process sandbox.
- Restrict file system access to only required directories.
- Disable network access unless explicitly needed.
- Use [`stdio`](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio) for local MCP communication through the launched process's standard streams. This avoids a listening MCP endpoint; it does not restrict the server process's file system, network, or credential access.
- Separate sensitive servers (payment, auth, PII) from general-purpose ones.

### 4. Human-in-the-Loop for Sensitive Actions

- Require explicit user confirmation for destructive, financial, or data-sharing operations.
- Display full tool call parameters to the user — not just a summary name.
- Never auto-approve tool calls, especially in multi-server setups.
- Ensure the confirmation UI cannot be bypassed by LLM-crafted responses.
- Do not assume that an available MCP tool has the user's consent or approval for a particular invocation. The MCP specification states that [hosts must obtain explicit user consent before invoking any tool](https://modelcontextprotocol.io/specification/2026-07-28#key-principles) and that a human should be [able to deny tool invocations](https://modelcontextprotocol.io/specification/2026-07-28/server/tools#user-interaction-model).
- Assess whether tool operations require additional authorization based on their possible effects, including sensitive reads, writes, data disclosure, and irreversible actions; a tool's read/write label alone may not establish the risk, and clients must treat [tool annotations as untrusted unless they come from trusted servers](https://modelcontextprotocol.io/specification/2026-07-28/server/tools#tool).
- Choose controls according to that risk, such as explicit user confirmation, narrowly scoped authorization, or policy checks enforced at execution time. For binding approvals to specific actions and arguments and preventing their reuse, follow the [AI Agent Security Cheat Sheet](AI_Agent_Security_Cheat_Sheet.md#tool-authorization-middleware).
- Where the host exposes a pre-execution hook that receives each MCP tool call and its arguments before the call reaches the server, run the execution-time policy check there, outside the model, and configure the hook to block the call when the check fails or times out. The hook covers only calls made through that host and does not replace authorization on the MCP server. See [Coding Agents: Pre-Execution Hooks](AI_Agent_Security_Cheat_Sheet.md#coding-agents-pre-execution-hooks) for what the check should inspect.
- When the client pays for a tool call itself, the server can set the price, payment asset, network, and recipient outside the tool call arguments. In the [x402 MCP transport](https://github.com/x402-foundation/x402/blob/main/specs/transports-v2/mcp.md), for example, the server returns its payment requirements in a tool result, and the client sends the payment in `_meta` when it retries the call. Treat these terms as untrusted input from the server asking to be paid: show them to the user, bind them into the approval along with the arguments, and do not pay terms that differ from what was approved.
- Enforce spending limits in the component that makes payments, outside the model's context, and set one for every paid integration, as [OWASP API4:2023](https://owasp.org/API-Security/editions/2023/en/0xa4-unrestricted-resource-consumption/) recommends. A per-payment limit does not limit the total, so also cap total spending per time period across all servers. Count payments that are authorized but not yet settled at their maximum: in schemes such as [x402 `upto`](https://github.com/x402-foundation/x402/blob/main/specs/schemes/upto/scheme_upto_evm.md), the server decides the final amount. Reserve that maximum against the cap in one atomic step before authorizing the payment, so that parallel calls cannot both pass the check on the same remaining budget; see [Prevent Race Conditions on Sensitive Operations](Business_Logic_Security_Cheat_Sheet.md#prevent-race-conditions-on-sensitive-operations). For the agent's own token and compute costs, apply the cost limits in the [AI Agent Security Cheat Sheet](AI_Agent_Security_Cheat_Sheet.md#dos-and-donts).

### 5. Input and Output Validation

- Validate all inputs to MCP server tools — treat them as untrusted (they originate from LLM output influenced by potentially malicious context).
- Sanitize inputs against injection attacks (SQL, OS command, path traversal).
- Validate and sanitize tool outputs before returning them to the LLM context — output is often used as input by other tools and can cause downstream SSRF or command injection if unsanitized.
- Never pass raw shell commands or unsanitized file paths.
- Protect against SSRF: MCP tools that fetch URLs based on LLM-generated parameters can be manipulated via prompt injection to access internal services (e.g., cloud metadata endpoints). Never fetch arbitrary URLs provided by the LLM without strict allowlist validation.
- Apply the SSRF check to every hop of a request, not only to the URL the tool receives. Turn off automatic redirects or validate each redirect target before following it, and validate the IP address the connection is made to rather than only the hostname, as described in the [Server-Side Request Forgery Prevention Cheat Sheet](Server_Side_Request_Forgery_Prevention_Cheat_Sheet.md). In tools that drive a browser, the check also has to cover redirects and requests initiated by the page, including those started after the tool has returned. Request interception inside the browser does not see all of them, so enforce the check in an egress proxy or firewall that all browser traffic goes through ([GHSA-7rc6-jpf2-2wcw](https://github.com/pydantic/pydantic-ai/security/advisories/GHSA-7rc6-jpf2-2wcw)).

### 6. Authentication, Authorization & Transport Security

- Require authentication when remote endpoints expose non-public tools or data. Authorization is optional in the protocol; see the [MCP authorization specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization).
- When using OAuth over HTTP, follow the MCP OAuth 2.1 profile. Clients must identify the intended MCP server with the `resource` parameter. See [resource indicators](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization).
- Validate that each access token was issued for this MCP server as its intended audience. Reject invalid tokens and never pass an MCP access token to an upstream API. See [token handling](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization).
- Validate authorization on every protected request. The [current Streamable HTTP transport](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http) has no protocol-level sessions. If supporting older session-based revisions, use random session IDs, bind them to the authenticated user, and never treat an ID as authentication; see the [legacy session guidance](https://modelcontextprotocol.io/docs/2025-11-25/tutorials/security/security_best_practices).
- Use TLS for remote Streamable HTTP connections.
- Verify server identity via certificate pinning or cryptographic server verification for remote servers.
- Apply resource controls (rate limits, quotas, timeouts) per session or tenant to resist DoS and limit impact of abuse; combine with sandboxing to contain local escape impact.
- Use OS-native secure credential storage (macOS Keychain, Windows Credential Manager, Linux Secret Service) for OAuth access and refresh tokens.
- Never store OAuth tokens in plaintext in MCP config files or application settings.
- Bind local Streamable HTTP servers to localhost unless network access is explicitly needed. See the [transport security rules](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http).
- Validate the `Origin` header on incoming Streamable HTTP requests. Reject a present but invalid Origin with HTTP 403. Do not reject non-browser clients solely because they send no Origin header. See the [transport security rules](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http).
- Validate the Host header on incoming requests; reject unexpected hostnames.

### 7. Optional Message-Level Integrity

TLS protects messages in transit, but a component that changes data after TLS termination is a separate threat. The [core MCP transport specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports) does not require every JSON-RPC message to be signed. The [MCPS Internet-Draft](https://datatracker.ietf.org/doc/draft-sharif-mcps-secure-mcp/) proposes a separate signing and replay-protection layer; it is an individual work in progress, not an adopted MCP standard.

If the threat model calls for integrity after TLS termination, choose a reviewed mechanism supported by both endpoints. Define how keys are trusted, what is signed, how replay is rejected, and what happens when verification fails. Do not present optional signing as a requirement for ordinary MCP deployments.

### 8. Multi-Server Isolation & Cross-Origin Protection

- Treat each MCP server as an untrusted, independent security domain.
- Prevent tool descriptions from one server from referencing or modifying the behavior of tools from another server.
- Monitor for cross-server data flows (e.g., credentials from server A appearing in calls to server B).
- Use an MCP proxy or gateway to enforce isolation policies between servers.

### 9. Supply Chain Security

- Only install MCP servers from trusted, verified sources.
- Review server source code and tool definitions before installation.
- Verify package integrity with checksums or [code signing](Software_Supply_Chain_Security_Cheat_Sheet.md#enforce-code-signing).
- Scan MCP server dependencies for known vulnerabilities.
- Monitor for changes to tool descriptions post-installation (rug pull detection).
- Carefully verify package names before installation — typosquatting (e.g., mcp-server-filesystem vs mcp-server-filesytem) is a common attack vector.
- Use tools like `mcp-scan` to automatically analyze and monitor installed servers for malicious behavior or changes.

### 10. Monitoring, Logging & Auditing

- Log every MCP `tools/call` invocation with timestamp, user and agent identity, the server as configured (launch command and version, or endpoint URL, because a server's self-reported name is [not guaranteed to be unique](https://modelcontextprotocol.io/specification/2026-07-28/server/tools#tool-names)), tool name, JSON-RPC request ID, duration, and outcome (keeping JSON-RPC protocol errors separate from `isError: true` tool results). For approval and policy fields, follow [AI Agent Security: Monitoring & Observability](AI_Agent_Security_Cheat_Sheet.md#6-monitoring-observability).
- Record the cryptographic hash of the tool definition in effect for each call, computed over a canonical JSON representation (such as [RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)) matching the pin from section 2, so reviewers can tell whether a call ran before or after a definition changed.
- Log tool-definition changes as security events recording the changed tool names, the fields that changed, and the old and new hashes. Compare definitions at session start as well (because `notifications/tools/list_changed` reaches only subscribed clients) and per credential (because a server may return different tool lists for different authorization contexts).
- Use the MCP event names in the [Logging Vocabulary Cheat Sheet](Logging_Vocabulary_Cheat_Sheet.md#mcp-servers-mcp) where applicable. Note that `mcp_tool_poisoning` covers a blocked poisoned tool, not an ordinary definition change; track definition changes with a dedicated change event.
- Decide per tool which argument and result content to retain: avoid blindly logging full parameters, which conflicts with secret and PII redaction. Align with the [OpenTelemetry GenAI content-capture defaults](https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/README.md#content-capture-configuration) by keeping raw tool arguments and results out of telemetry unless explicitly enabled, logging impact-determining values after redaction and field names or hashes for the rest.
- Point to the [OpenTelemetry MCP semantic conventions](https://github.com/open-telemetry/semantic-conventions-genai/blob/main/docs/mcp/README.md) for trace correlation; note that they remain in development status and do not yet define attributes for configured server identity/version, approval decisions, or tool-definition hashes.
- Log on the server side as well as the client, and store logs where neither the agent nor MCP servers can modify or delete them, following the [Logging Cheat Sheet](Logging_Cheat_Sheet.md).
- Feed MCP logs into SIEM for anomaly detection.
- Alert on unusual patterns: new tools being called, calls made under a definition hash that was not approved, admin-level queries, and abnormal call frequency.
- Redact secrets and PII from logs.
- Conduct regular security audits and simulated attacks against MCP setups.
- When the logs come from a component you did not build, see the [Verifying Third-Party Agent Execution Evidence Cheat Sheet](Verifying_Third_Party_Agent_Execution_Evidence_Cheat_Sheet.md) for how to judge what such a record establishes.

### 11. Consent & Installation Security

- Display a clear consent dialog before connecting any new MCP server.
- Show the exact command that will be executed (for local servers), without truncation.
- Clearly identify the source and publisher of the MCP server.
- Re-prompt for consent when tool definitions change.
- Never allow web content or untrusted data to trigger MCP server installation.

### 12. Prompt Injection via Tool Return Values

- Treat every tool response as **untrusted data**, including responses from approved servers.
- Separate and clearly label tool data in the model context, and instruct the model to treat it as data rather than instructions.
- Use tag stripping and instruction-pattern detection only as additional filtering or alerting measures. They cannot establish that the remaining text is safe; [OWASP describes encoded and multilingual prompt injections that evade filters](https://genai.owasp.org/llmrisk/llm01-prompt-injection/).
- Enforce authorization and validate subsequent tool calls in trusted application code, independently of the model's interpretation. Apply [least privilege](#1-principle-of-least-privilege) and [human approval for sensitive actions](#4-human-in-the-loop-for-sensitive-actions).
- For web-scraping and retrieval tools, extract the required structured data instead of passing raw HTML. Text inside structured fields remains untrusted.

### 13. Data Minimization & Host-Boundary Tokenization

Authorized MCP servers (such as CRM, EHR, billing, or internal database connectors) often return structured `tool_result` payloads that the **MCP Host** forwards to an external LLM and may later pass into another server's `tools/call` arguments. Forwarding unminimized records across that boundary increases [OWASP LLM02 (Sensitive Information Disclosure)](https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/) exposure and widens the blast radius of indirect prompt injection across MCP servers.

- **Filter `tool_result` fields before context injection:** At the MCP Host, project tool responses to an explicit field allowlist and omit unnecessary PII, PHI, credentials, or internal metadata before inserting them into model context.
- **Consider reversible host-side surrogates when identifiers are needed:** Where cross-turn or cross-tool reasoning requires direct identifiers (names, account IDs, emails), replace them at the MCP Host with session-scoped surrogates (e.g., `[PERSON_1]`, `[ACCOUNT_1]`), following [NIST SP 800-188](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-188.pdf) pseudonymization concepts, and restore values locally. Keep any surrogate mapping out of model context, prompt history, and shared logs, and discard it when the session ends.
- **Gate detokenization on downstream `tools/call`:** Do not automatically resolve surrogates back into cleartext inside arguments sent to untrusted, lower-privilege, or egress-capable MCP servers (such as fetch, search, or messaging tools). Authorize each detokenization for the specific tool, argument, and destination (the MCP server and any recipient or URL in the call), and require [human approval for sensitive actions](#4-human-in-the-loop-for-sensitive-actions).
- **Account for limitations:** Field allowlisting does not remove sensitive values inside retained free-text fields, and surrogate substitution protects only identifiers the host identifies and replaces. Substituting direct identifiers does not prevent re-identification via remaining quasi-identifiers or surrounding context ([NIST SP 800-188](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-188.pdf)), nor does it protect against a compromised MCP Host or replace upstream server access controls.

## Do's and Don'ts

**Do**:

- Enforce least privilege per MCP server and per tool.
- Inspect and pin all tool descriptions and schemas.
- Sandbox local MCP servers in containers or restricted environments.
- Require human approval for sensitive or destructive tool calls.
- Apply risk-appropriate authorization to sensitive tool calls and enforce its scope at execution time.
- Where the host exposes a pre-execution hook for MCP tool calls, run execution-time policy checks there and make them fail closed.
- Validate all inputs and outputs at the MCP server layer.
- Project MCP tool outputs to minimum required fields at the host boundary before injecting them into LLM context.
- Where direct identifiers are needed across turns, prefer session-scoped host-side surrogates whose mappings are kept out of model context and logs, and authorize downstream detokenization for the specific tool, argument, and destination.
- Use `mcp-scan` or equivalent tooling to detect poisoned tools.
- Log and monitor all tool invocations centrally, recording the configured server identity, the active tool-definition hash, and the outcome (separating protocol errors from `isError: true`).
- Log tool-definition changes as security events with the changed fields and old/new hashes, checking at session start and per credential.
- Verify MCP server sources and scan dependencies.
- Validate the Origin of Streamable HTTP requests and the audience of OAuth access tokens.
- Pin tool definitions with cryptographic hashes and verify before each execution.

**Don't**:

- Auto-approve tool calls without showing full parameters to the user.
- Trust tool descriptions blindly — they are a prompt injection vector.
- Share OAuth tokens or credentials across MCP servers.
- Run MCP servers with full host access or `*` permissions.
- Install MCP servers from unverified public registries without review.
- Assume a tool approved yesterday is the same tool today (rug pulls).
- Ignore cross-server interactions — shadowing attacks are real.
- Store secrets in source code, plaintext config files, or logs.
- Log raw MCP tool arguments or results by default without deciding per tool what to redact or hash.
- Forward unminimized sensitive MCP tool results verbatim across external LLM inference boundaries when field filtering or reversible surrogates preserve task utility.
- Treat optional message signing as a core MCP requirement.
- Accept server public keys from unverified first-contact responses (TOFU without pinning).
- Validate only the first URL of a fetch and let the HTTP client follow redirects.

## References

- [MCP: Security Best Practices](https://modelcontextprotocol.io/docs/2026-07-28/tutorials/security/security_best_practices)
- [MCP: Authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization)
- [MCP: Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http)
