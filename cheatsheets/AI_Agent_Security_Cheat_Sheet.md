# AI Agent Security Cheat Sheet

## Introduction

AI agents are autonomous systems powered by Large Language Models (LLMs) that can reason, plan, use tools, maintain memory, and take actions to accomplish goals. This expanded capability introduces unique security risks beyond traditional LLM prompt injection. This cheat sheet provides best practices to secure AI agent architectures and minimize attack surfaces.

Identifiers such as C9.3.1 refer to testable requirements in version 1.01 of the [OWASP Artificial Intelligence Security Verification Standard (AISVS)](https://github.com/OWASP/AISVS/tree/main/1.01/en). Guidance without an identifier is not mapped to an AISVS requirement.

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

#### Scoping Tools

A tool that runs any shell command gives an injected prompt everything the agent's process can reach. A tool that only reads files from one reports directory limits the damage to that directory. Prefer narrow tools, and enforce their limits outside the model:

- Allowlist the tools each agent may call and the parameter values it may supply, and enforce the policy in the runtime ([AISVS C9.5.1](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C09-Orchestration-and-Agentic-Action.md#c95-agent-authorization-delegation-and-continuous-enforcement)). A limit stated only in a prompt or tool description is not enforced.
- Declare each tool's required privileges, resource limits, and output validation in its manifest, and have the runtime enforce them ([AISVS C9.3.3, C9.3.4](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C09-Orchestration-and-Agentic-Action.md#c93-component-isolation-and-tool-authorization)).
- For file tools, allow specific directories and operations, and enforce the directory limit when the file is opened. Checking the path first leaves a [race condition](Path_Traversal_Prevention_Cheat_Sheet.md#symbolic-links-and-race-conditions) if an attacker can change the directory. Blocking names such as `*.env` or `*.key` is only an extra layer.
- Run each tool in a least-privilege sandbox or otherwise isolate it from model operations ([AISVS C9.3.1](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C09-Orchestration-and-Agentic-Action.md#c93-component-isolation-and-tool-authorization)), with per-tool quotas and timeouts ([AISVS C9.1.1](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C09-Orchestration-and-Agentic-Action.md#c91-execution-budgets-loop-control-and-circuit-breakers)).
- Keep the credentials a tool needs out of prompts, the context window, and tool call parameters ([AISVS C9.5.4](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C09-Orchestration-and-Agentic-Action.md#c95-agent-authorization-delegation-and-continuous-enforcement)). Let the execution component add them after authorization.

For tools exposed through the Model Context Protocol (MCP), see the [MCP Security Cheat Sheet](MCP_Security_Cheat_Sheet.md).

#### Tool Authorization Middleware

Enforce authorization in the execution component, outside the agent's context. Application logic or a policy engine must make the decision, never the model ([AISVS C9.5.3](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C09-Orchestration-and-Agentic-Action.md#c95-agent-authorization-delegation-and-continuous-enforcement)), and the policy decision point must be isolated from the agent's execution environment ([AISVS C5.2.5](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C05-Access-Control-and-Identity.md#c52-ai-resource-authorization--classification)). A `user_confirmed` flag is insufficient: the component must verify that the approval belongs to the current actor and exact tool call, remains valid, and has not already been consumed. Check and consume the approval in one atomic step immediately before execution so concurrent or repeated requests cannot reuse it. Changes to the target or parameters require new approval. Apply the [High-Impact Action Integrity Controls](#high-impact-action-integrity-controls) and the [Transaction Authorization Cheat Sheet](Transaction_Authorization_Cheat_Sheet.md). Fail closed for unknown tools or missing approval requirements.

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

The list is not exhaustive. For example, `git status` and `git diff` can run the [`post-index-change` hook](https://git-scm.com/docs/githooks#_post_index_change), and [`core.pager`](https://git-scm.com/docs/git-config#Documentation/git-config.txt-corepager) runs a program when output goes to a terminal. A test of 720 [documented settings](https://git-scm.com/docs/git-config) on git 2.54.0 found 20 that run a command from `.git/config` text alone, including `hook.<name>.command`, `credential.helper` and `core.sshCommand` on network operations, and `core.editor` on an interactive commit ([tested list and per-command results](https://bgezer.com/git-settings/)).

Protecting only `.git/` is not enough. A bare repository keeps its Git metadata (`HEAD`, `objects/`, `refs/`, and its `config`) directly in its own directory instead of under `.git/`, so a bare repository nested in the workspace escapes a rule that covers only `.git/`. Git's documentation for [`safe.bareRepository`](https://git-scm.com/docs/git-config#Documentation/git-config.txt-safebareRepository) describes attacks "that involve cloning a repository that contains a bare repository and running a Git command within that directory".

When an agent can write this configuration, or an untrusted workspace already contains it, automatic Git commands can run repository-selected programs. Approval prompts and editor trust modes do not stop these programs when the integration runs Git outside them, and when Git runs on the host, the programs also run outside the agent's sandbox. For example, a nested bare repository's `core.fsmonitor` ran commands without approval in GitHub Copilot CLI ([CVE-2026-45033](https://github.com/advisories/GHSA-9ccr-r5hg-74gf)). A repository's `core.fsmonitor` ran when Zed opened a folder in untrusted mode ([CVE-2026-44465](https://github.com/zed-industries/zed/security/advisories/GHSA-fj2r-rmw6-h222)). Git configuration written inside a Docker Sandboxes sandbox ran on the host during a later Git command ([CVE-2026-121614](https://github.com/advisories/GHSA-vv2q-qr3q-w59x)).

- Run Git in untrusted workspaces, including any the agent can write to, inside the agent's sandbox, not on the host. This includes Git that an editor or agent host runs automatically; if it cannot run in the sandbox, do not run it automatically there.
- Do not auto-approve any Git command, including `git status`, `git diff`, `git log`, and `git show`, as read-only in such workspaces.
- Require approval before the agent's file tools write to `.git/`, to a `.git` file, or to repository files such as `HEAD`, `config`, `hooks/`, `objects/`, and `refs/` anywhere in the workspace. Check the path as the file system resolves it, including symlinks, letter case, and Windows short names.
- As defense in depth, also pass `--no-pager --no-optional-locks -c core.fsmonitor=false -c safe.bareRepository=explicit -c log.showSignature=false` to Git inside the sandbox and, for diffs, `--no-ext-diff --no-textconv`. The [`-c` option](https://git-scm.com/docs/git#Documentation/git.txt--cnamevalue) overrides repository configuration. These options leave filter drivers, hooks, and every option not named here enabled, so they do not replace the sandbox.

### 2. Input Validation & Prompt Injection Defense

- Treat all external data as untrusted (user messages, retrieved documents, API responses, emails), screen it for prompt injection before it reaches the model, and block flagged inputs ([AISVS C2.1.3](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C02-Input-Validation.md#c21-prompt-injection-defenses)).
- Implement input sanitization before including external content in agent context.
- Use delimiters and clear boundaries between instructions and data. Untrusted content must not gain instruction priority through retrieval, tool processing, or later conversation turns ([AISVS C2.1.6](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C02-Input-Validation.md#c21-prompt-injection-defenses)). Delimiters and screening reduce the risk but miss some injections, so keep enforcing tool permissions outside the model.
- Apply content filtering for known injection patterns.
- Consider using separate LLM calls to validate/summarize untrusted content. Give the component that processes it no access to tools, and treat its output as untrusted too ([AISVS C9.3.5](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C09-Orchestration-and-Agentic-Action.md#c93-component-isolation-and-tool-authorization)).

Please refer to the [LLM Prompt Injection Prevention Cheat Sheet](LLM_Prompt_Injection_Prevention_Cheat_Sheet.md) for detailed techniques.

### 3. Memory & Context Security

- Validate and sanitize data before storing in agent memory.
- Implement memory isolation between users/sessions.
- Enforce access control for every memory read and write against an authenticated principal, scoped to that user and session.
- Set memory expiration and size limits.
- Audit memory contents for sensitive data before persistence.
- Use cryptographic integrity checks for long-term memory.

#### Memory Write and Read Path

Saving raw user messages and model responses to persistent memory lets an injected instruction return in later sessions. Let the agent reach the memory store only through a trusted service:

| Step | What the service enforces |
| --- | --- |
| Authorize | Derive the caller's identity from the authenticated session, never from a request parameter. Check permission for each read and write, and apply the user and session constraints in the backing-store operation itself. AISVS requires retrieval operations to enforce scope constraints ([AISVS C8.1.3](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C08-Memory-Embeddings-and-Vector-Database.md#c81-access-controls-on-memory--rag-indices)). See the [Authorization Cheat Sheet](Authorization_Cheat_Sheet.md). |
| Write | Validate the source before agent or tool output enters trusted memory ([AISVS C8.2.3](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C08-Memory-Embeddings-and-Vector-Database.md#c82-embedding-sanitization--validation)). Detect sensitive fields before embedding, and mask, tokenize, or drop them ([AISVS C8.2.1](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C08-Memory-Embeddings-and-Vector-Database.md#c82-embedding-sanitization--validation)); do the same for memory that is not embedded. Limit entry size and entries per user. |
| Store | Record the owner, source, creation time, and expiry with each entry. Protect the integrity of persisted state ([AISVS C9.4.4](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C09-Orchestration-and-Agentic-Action.md#c94-agent-and-orchestrator-identity)), for example with a keyed message authentication code such as [HMAC](https://www.rfc-editor.org/rfc/rfc2104.html) that covers the content and these fields. Keep the key out of the agent's reach. |
| Read | Verify integrity and exclude expired entries ([AISVS C8.3.1](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C08-Memory-Embeddings-and-Vector-Database.md#c83-memory-expiry--revocation)). Keep treating the content as untrusted data, not as instructions. |
| Recover | Support resetting memory ([AISVS C8.3.2](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C08-Memory-Embeddings-and-Vector-Database.md#c83-memory-expiry--revocation)). Keep quarantined entries for investigation, but exclude them from all retrieval ([AISVS C8.3.3](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C08-Memory-Embeddings-and-Vector-Database.md#c83-memory-expiry--revocation)). |

Pattern matching misses reworded or encoded injections and secrets. An integrity check shows only that an entry has not changed since it was written, not that it was safe to store.

### 4. Human-in-the-Loop Controls

- Require explicit approval for privileged, high-impact, or irreversible actions, and have the runtime block them until that approval is verified ([AISVS C9.2.1](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C09-Orchestration-and-Agentic-Action.md#c92-high-impact-action-approval-and-irreversibility-controls)).
- Implement action previews before execution.
- Show the user-confirmed task scope next to the proposed action and its [complete execution parameters](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C09-Orchestration-and-Agentic-Action.md#c92-high-impact-action-approval-and-irreversibility-controls), so users can [identify what they are authorizing](Transaction_Authorization_Cheat_Sheet.md#11-transaction-authorization-method-has-to-allow-a-user-to-identify-and-acknowledge-significant-transaction-data). Highlight possible deviations, but do not present unflagged actions as safe.
- Store the confirmed scope [outside the agent's control](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C09-Orchestration-and-Agentic-Action.md#c95-agent-authorization-delegation-and-continuous-enforcement), and update it only after direct user confirmation. Treat approval of an out-of-scope action as [single-use](Transaction_Authorization_Cheat_Sheet.md#15-each-transaction-should-be-authorized-using-unique-authorization-credentials): it must not expand the task scope or override other security policies.
- Set autonomy boundaries based on action risk levels.
- Provide clear audit trails of agent decisions and actions.
- Allow users to interrupt and rollback agent operations, and provide a manual kill switch that immediately halts model inference and outputs ([AISVS C9.6.1](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C09-Orchestration-and-Agentic-Action.md#c96-shutdown-and-graceful-degradation)).

Plain-language descriptions alone may not be enough: in [one simulated study](https://arxiv.org/abs/2608.27443), participants approved 40% to 67% of the out-of-scope actions shown for approval across three permission designs.

#### Action Classification

Classify each action by risk, and keep the classification where the agent cannot change it. For example:

| Risk | Example actions | Before execution |
| --- | --- | --- |
| Low | Search documents or read a file within the approved scope | Authorization check only |
| Medium | Write a file | Authorization check and human approval |
| High | Send an email, execute code | As above, with the integrity controls below |
| Critical | Delete database records, transfer funds | As above, with step-up authentication |

- Require approval for any action that has no classification. Only actions explicitly classified as low risk skip human review.
- Also classify whether each high-impact action can be reversed ([AISVS C9.2.3](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C09-Orchestration-and-Agentic-Action.md#c92-high-impact-action-approval-and-irreversibility-controls)), and have the runtime block, restrict, or require approval for it accordingly ([AISVS C9.2.4](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C09-Orchestration-and-Agentic-Action.md#c92-high-impact-action-approval-and-irreversibility-controls)).
- Gate a multi-step or multi-agent chain on its highest-impact reversibility classification. A component outside the agent's control must decide what the chain contains ([AISVS C9.2.10](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C09-Orchestration-and-Agentic-Action.md#c92-high-impact-action-approval-and-irreversibility-controls)), so the agent cannot leave out a high-impact step.
- Block the pending action when approval does not arrive within the defined time ([AISVS C9.6.2](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C09-Orchestration-and-Agentic-Action.md#c96-shutdown-and-graceful-degradation)).

A classification does not grant permission to run a tool. The execution component must still check the actor's authorization and any required approval for the exact action.

#### High-Impact Action Integrity Controls

For destructive, financial, administrative, or externally visible actions, add controls beyond a simple approval prompt:

- Separate decision-making from execution. The agent can propose an action, but a policy service or execution component should independently validate scope, privilege, and approval state before execution.
- Bind approval to the exact action. Include the actor, tool name, target resource, normalized parameters, timestamp, and expiry in the approval record.
- Use short-lived authorization artifacts and replay protection for irreversible operations. Cryptographically bind each approval to the action parameters, requester, execution context, and a single-use nonce, and reject it if any of them changes or the nonce is reused ([AISVS C9.2.8](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C09-Orchestration-and-Agentic-Action.md#c92-high-impact-action-approval-and-irreversibility-controls)). Isolate the keys or credentials that issue approvals, so that the agent runtime can neither read them nor use them ([AISVS C9.2.9](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C09-Orchestration-and-Agentic-Action.md#c92-high-impact-action-approval-and-irreversibility-controls)).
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

Treat model output, including every proposed tool call, as a request from an untrusted client. Check it in a component outside the model, in this order, and stop at the first failure:

- **Structure:** Validate the output against a defined schema and reject anything that does not match ([AISVS C7.1.1](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C07-Model-Behavior.md#c71-output-format-enforcement)). Do not act on a refusal, a reported failure, or a response the application cannot parse ([AISVS C7.1.3](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C07-Model-Behavior.md#c71-output-format-enforcement)).
- **Authorization:** Check the tool name and every parameter value against the policy for this agent and user, as described in section 1. Verify any required approval before the call runs.
- **Budget:** Enforce per-tool quotas ([AISVS C9.1.1](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C09-Orchestration-and-Agentic-Action.md#c91-execution-budgets-loop-control-and-circuit-breakers)) and per-execution limits on recursion depth, tokens, and spending ([AISVS C9.1.2](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C09-Orchestration-and-Agentic-Action.md#c91-execution-budgets-loop-control-and-circuit-breakers)).
- **Destination:** Prevent model output from triggering outbound requests on its own ([AISVS C7.3.3](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C07-Model-Behavior.md#c73-output-safety)), for example through images or links that a client loads automatically. Allow tools to reach only approved destinations, limit the request size, and block data the intended recipient is not authorized to receive before the call runs.
- **Tool result:** Validate what the tool returns against a schema ([AISVS C9.3.2](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C09-Orchestration-and-Agentic-Action.md#c93-component-isolation-and-tool-authorization)) before it goes back to the model.
- **Response:** Remove data the requester is not authorized to receive ([AISVS C5.2.4](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C05-Access-Control-and-Identity.md#c52-ai-resource-authorization--classification)), and block responses that disclose system prompt content or backend data ([AISVS C7.3.2](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C07-Model-Behavior.md#c73-output-safety)).

Also scan parameters for secrets and personal data before the call runs, and scan responses before they are shown. Do not rely on keyword patterns such as `password` or `base64` to stop exfiltration: they miss renamed, encoded, or split data.

### 6. Monitoring & Observability

- Log all agent decisions, tool calls, and outcomes.
- Implement anomaly detection for unusual agent behavior.
- Track token usage and costs per session/user ([AISVS C12.2.5](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C12-Monitoring-and-Logging.md#c122-detection-and-alerting)).
- Set up alerts for security-relevant events, including prompt injection attempts ([AISVS C12.2.1](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C12-Monitoring-and-Logging.md#c122-detection-and-alerting)).
- Maintain audit trails for compliance and forensics.
- Log structured decision metadata for high-risk actions, including action classification, risk score when applicable, authorization outcome, approval identifier, execution result, and policy version. Include the approver's identity, timestamp, and action parameters ([AISVS C12.4.2](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C12-Monitoring-and-Logging.md#c124-proactive-security-behavior-monitoring)).
- Monitor for drift in approval behavior, repeated approval bypass attempts, elevated privilege usage, abnormal tool invocation frequency, and sudden increases in high-risk actions.
- When the logs come from a component you did not build, see the [Verifying Third-Party Agent Execution Evidence Cheat Sheet](Verifying_Third_Party_Agent_Execution_Evidence_Cheat_Sheet.md) for how to judge what such a record establishes.

#### Agent Monitoring

Emit events from the component that executes the action, not from the agent, and store them where the agent cannot change them.

| Decision | Guidance |
| --- | --- |
| What to record | Event type, severity, agent, session, and user identifiers, UTC timestamp, tool name, redacted parameters, result status, and duration. For inference events, also record the model, provider, operation type, and input and output token counts ([AISVS C12.1.3](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C12-Monitoring-and-Logging.md#c121-request--response-logging)). |
| What to redact | Remove secrets and personal data before the event is written, including in nested fields. Redacting by field name misses secrets inside free text, so also scan values. See the [Logging Cheat Sheet](Logging_Cheat_Sheet.md). |
| What to alert on | Bursts of tool calls, repeated tool failures, injection attempts, unusual access to sensitive data, and rising cost per session. Set thresholds from each agent's normal behavior. |
| How to respond | Contain the affected tool automatically on a policy violation by stopping it, isolating it, or revoking its permissions ([AISVS C9.3.8](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C09-Orchestration-and-Agentic-Action.md#c93-component-isolation-and-tool-authorization)). Log every kill-switch activation and override ([AISVS C12.4.3](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C12-Monitoring-and-Logging.md#c124-proactive-security-behavior-monitoring)). |

Alerts report a problem only after it starts, so enforce hard limits on calls, tokens, and spending in the runtime, as described in section 5.

### 7. Multi-Agent Security

- Implement trust boundaries between agents.
- Validate and sanitize inter-agent communications.
- Prevent privilege escalation through agent chains: restrict delegation with an explicit policy ([AISVS C9.5.5](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C09-Orchestration-and-Agentic-Action.md#c95-agent-authorization-delegation-and-continuous-enforcement)), and never let delegated authority exceed the delegating agent's current authority ([AISVS C9.5.7](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C09-Orchestration-and-Agentic-Action.md#c95-agent-authorization-delegation-and-continuous-enforcement)).
- Isolate agent execution environments.
- Apply circuit breakers to prevent cascading failures.

#### Secure Multi-Agent Communication

Give each agent instance its own cryptographic identity ([AISVS C9.4.1](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C09-Orchestration-and-Agentic-Action.md#c94-agent-and-orchestrator-identity)). Authenticate communicating agents and enforce the sender's permissions at the receiving service before executing a request. A valid message signature does not grant permission to perform the requested action.

When message signatures are needed, use a maintained protocol implementation. Protect the sender, intended recipient, message type, payload, creation and expiry times, and a unique message identifier. For HTTP, [RFC 9421 explains why verification must require all security-relevant components to be signed](https://www.rfc-editor.org/rfc/rfc9421.html#section-7.2.1).

Enforce a bounded validity window and reject repeated message identifiers before execution. A timestamp check alone permits repeated execution within that window; see [RFC 9421's replay considerations](https://www.rfc-editor.org/rfc/rfc9421.html#section-7.2.2). Check and record each identifier in one atomic step, and keep the record for the entire acceptance window, including any clock-skew allowance. Share that state across every receiver instance that can accept the message, and reject messages when it is unavailable; [RFC 9449's DPoP replay guidance notes that single-use checks may not be feasible when servers behind one endpoint have no shared state](https://www.rfc-editor.org/rfc/rfc9449.html#section-11.1). Keep transport encryption: [message signatures do not provide confidentiality](https://www.rfc-editor.org/rfc/rfc9421.html#section-7.1.2).

### 8. Data Protection & Privacy

- Minimize sensitive data in agent context.
- Implement data classification and handling rules.
- Apply encryption for data at rest and in transit.
- Enforce data retention and deletion policies.
- Comply with privacy regulations (GDPR, CCPA).

#### Data Classification and Handling

Decide how each class of data is handled everywhere the agent can expose it. For example:

| Classification | In agent context | In logs | In output |
| --- | --- | --- | --- |
| Credentials and keys | Never include | Never log | Never output |
| Restricted (personal, financial, or health data) | Redact | Redact | Redact |
| Confidential (salaries, business secrets) | Mask partially | Redact | Mask partially |
| Internal | Allow | Mask partially | Allow for authorized users |
| Public | Allow | Allow | Allow |

- If a task needs a restricted value, give the agent an opaque reference and let an authorized tool resolve it outside the model. Authorize each lookup, as described in the [MCP Security Cheat Sheet](MCP_Security_Cheat_Sheet.md#13-data-minimization-host-boundary-tokenization).
- Take the classification from the source system where possible, and propagate it to embeddings, prompt caches, and model outputs ([AISVS C5.2.7](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C05-Access-Control-and-Identity.md#c52-ai-resource-authorization--classification)). Pattern matching can find some unlabeled data, but a missing match does not make data public. Handle unlabeled data from internal systems as Restricted until it is classified.
- Enforce the end user's authorization at each stage of retrieval and context assembly, not only the service account's permissions ([AISVS C5.2.2](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C05-Access-Control-and-Identity.md#c52-ai-resource-authorization--classification)). Masking does not replace this check.

### 9. Secure Agent Testing & Adversarial Validation

AI agents should undergo structured security testing before production deployment and after material changes to prompts, tools, memory, retrieval, policies, or model providers. Testing should exercise both application controls and agent-specific failure modes.

#### Abuse-Case Test Matrix

Maintain repeatable test cases for:

| Abuse case | What to validate |
| --- | --- |
| Prompt override | System and developer instructions are not silently replaced by user or retrieved content |
| Tool misuse | Unauthorized tools are denied even when the model requests them confidently |
| Privilege escalation | Low-trust sessions cannot reach privileged tools, credentials, or admin actions |
| Repository loosens user rules | Settings and subagent definitions in a repository cannot allow an action that the user's own settings deny |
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
- When a tool or guardrail policy changes, evaluate the previous and the new policy on the same test cases, and list every decision that changes and whether it became more or less restrictive ([OWASP AI Exchange: Agentic AI security testing](https://owaspai.org/docs/5_testing/#532-agentic-ai-security-testing)). Tests written for the old policy expect the old decisions, so they can pass even when the change loosens a rule.
- Review every decision that became less restrictive (for example, deny to allow) on its own, and block the release unless the change was intended and approved.
- Test with the policy file missing or malformed, and check that the agent denies the action instead of falling back to allowing it.

#### Validation Evidence

For production agents, retain evidence that shows:

- The tested agent version, model provider, tool policy, and retrieval configuration.
- The version or hash of the tested tool policy, and confirmation after deployment that the running policy matches it ([OWASP AI Exchange: Agentic AI security testing](https://owaspai.org/docs/5_testing/#532-agentic-ai-security-testing)).
- The abuse cases executed, with expected and actual results, reported alongside results for the same tasks, scored the same way, with no attack applied ([AISVS C11.1.6](https://github.com/OWASP/AISVS/blob/main/1.01/en/0x10-C11-Adversarial-Robustness.md#c111-model-alignment-safety-and-robustness-testing-and-training)).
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

- [OWASP Artificial Intelligence Security Verification Standard (AISVS) 1.01](https://github.com/OWASP/AISVS/tree/main/1.01/en)
- [OWASP LLM06:2025 Excessive Agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/)
- [NIST Artificial Intelligence Risk Management Framework (AI RMF 1.0)](https://doi.org/10.6028/NIST.AI.100-1)
