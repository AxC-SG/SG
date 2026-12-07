# AI Grid policy and market review (2 December 2026)

**Verdict: not on par with the leading AI security vendors today.** The engine is good. The rules, the data feeding them and the platform coverage are behind.

**How this was checked.** Source code, policy packages and the platform V1 seed were read. No tests, live database or cloud account were run. Market facts come from four web research notes (`research/market-notes-2026-12-02/`), which mark what was only seen in search summaries. "Judgment" marks my opinion.

## 1. Current state

| Check | Result |
|---|---|
| Seeded rules | 180, all marked generally available |
| On by default (REQUIRED or ENABLED) | 70: 44 AWS/Azure settings rules, 12 attack-path rules, 14 older rules |
| Rules with no data collector | 77 (all Phase 2 AWS/Azure rules); all off by default, but marked available |
| On-by-default health checks, not security risks | About 13 of the 44 (for example "job failed") |
| Likely duplicates | 13 of the 14 older rules have a replacement that is also on |
| Attack-path rules AGCF-XSP-007 to 012 | On, but point to path IDs with no seeded definition or code handler |
| Attack-path rules AGCF-XSP-001 to 006 | Have handlers, but need proof that built-in scanners do not supply; a path cannot become "validated" without it |
| Copilot Studio | Lists agents and parts; the rule packs have no Copilot rules, and the query does not read login mode or sharing |
| Severity | 185 of 196 rule versions are HIGH |
| Release evidence | The approvals sampled have no answer-key or precision review; the answer-key file says DRAFT_CORPUS_ONLY |
| OWASP Agentic Top 10 | No mappings in the packages |

Rules whose name promises more than the code checks:
- **AWS-013** says "sensitive-data agent", but only checks that a guardrail has zero PII entities.
- **AZR-018** says "outside the approved allowlist", but only checks for an empty value.
- **AWS-023** says "unknown, failed or stale", but only matches NOT_SCANNED.
- **AWS-031** ignores AUTHENTICATE_ONLY, and the collector does not read the gateway's policy engine.

## 2. Comparison with the market

| Area | AI Grid today | Market | Gap |
|---|---|---|---|
| AWS/Azure settings | Yes, shallow | Native tools and Prowler do the basics | Medium |
| Copilot Studio | Inventory only | Agent 365 and specialists check risk | Large |
| Google, Agentforce, ChatGPT, Claude | None found | Common in suites and specialists | Large |
| MCP and agent permissions | Partial, one field at a time | Core selling point | Large |
| Coding agents, laptops | None found | Becoming expected | Large |
| Live detection or blocking | Deliberately off | Common in suites | Large, do not chase blocking |
| Red teaming, model scanning | None found | Common | Import results instead |
| AI-BOM plus CVE and ownership | Strong base | Less often joined together (judgment) | Possible edge |
| Evidence honesty | Strong | Not independently compared | Possible edge |

Useful benchmarks:
- [AWS's AI standard](https://docs.aws.amazon.com/securityhub/latest/userguide/standards-ai-security.md) has 31 controls: 23 SageMaker, 7 AgentCore, 1 Bedrock.
- [Prowler](https://github.com/prowler-cloud/prowler) has 23 Bedrock, 4 AgentCore, 18 SageMaker and 10 Azure AI checks, and none found for Copilot Studio.
- [Microsoft](https://learn.microsoft.com/en-us/defender-xdr/security-for-ai/transition-agent-security-to-agent-365) has required Agent 365 for agent checks since 1 July 2026. Price: $15 per user a month.
- [Bedrock Agents Classic](https://docs.aws.amazon.com/bedrock/latest/userguide/agents-classic-maintenance-mode.html) closed to new customers on 30 July 2026. New AWS work should focus on AgentCore.

## 3. What AI Grid should protect

| Priority | Surface | What to check |
|---|---|---|
| **Own** | Agent identity and permissions | Wildcards, shared roles, pass-role, stored keys, maker credentials |
| **Own** | Tools and MCP | Who can call them, login, allowed tools, approval, policy really enforced |
| **Own** | Data and RAG | Public or over-shared sources, search keys, vector stores |
| **Own** | Agent setup | Unauthenticated or over-shared agents, draft in use, guardrail really enforced |
| **Own** | AI infrastructure and supply chain | Exposed AI servers, AI-tool CVEs, images, AI-BOM |
| **Own** | AI SaaS and copilots | Start with Copilot Studio, then ChatGPT or Claude admin data |
| **Next** | Code and coding agents | AI libraries, MCP config files, secrets in repositories |
| **Next** | Signs of misuse | Logging off, guardrail changed, unusual model use, from logs |
| **Import** | Model safety | Red-team and model-scan results |
| **Leave to others** | Live blocking, laptop agent, data-loss tools | Integrate |

Why this order: the confirmed-harm cases found were mostly stolen keys, poisoned packages and exposed AI servers. Prompt injection is proven but is harder to see, so a lack of public harm does not make it safe.

Label each result **configured**, **enforced** or **tested effective**. Reading settings can prove the first and often the second, not the third.

## 4. Top 5 lists

### Good
1. Missing data becomes "unknown", not "pass".
2. Rules are versioned, digest-bound and have tenant scopes and exceptions.
3. Read-only discovery builds a real graph of agent, version, tool, role and data.
4. AI findings share the normal workflow: owners, SLA, Jira and ServiceNow, campaigns.
5. AI-BOM and CVE data already live in the same product.

### Bad
1. 77 rules have no collector, yet are marked available.
2. Six required attack-path rules have no handler; six rely on outside proof.
3. Nearly all rules check one field, so false or shallow results are likely.
4. Almost everything is HIGH, and fix text is mostly one generic sentence.
5. Approvals sampled carry no accuracy evidence.

### Improvements
1. Replace rule count with 25-30 proven rules.
2. Combine facts: exposed + powerful + sensitive data + no approval.
3. Move AWS work from Bedrock Classic to AgentCore.
4. Give each rule its own severity reason and fix steps.
5. Map to OWASP LLM 2026, OWASP Agentic 2026, MITRE ATLAS 2026.11 and AICM 1.1, storing versions.

### Must-haves to sell to medium enterprises
1. Trustworthy findings: no dead or duplicate rules, with measured accuracy.
2. Copilot Studio risk checks, plus one more AI SaaS source.
3. Enterprise basics: SSO (SAML/OIDC), SCIM, audit export, Slack/Teams and SIEM output. No SAML, SCIM or SIEM export was found in code.
4. Verified fix and owner routing. Ownership is off by default until its key service is built.
5. Evidence pack, fast read-only setup, and SOC 2 progress.

Buyer evidence: in a [Protiviti](https://www.protiviti.com/sites/default/files/2026-05/aipulse26-vol4-survey-booklet-0426-na-en-protiviti.pdf) survey (Feb 2026), 32% of $100M-$5B firms could fully see staff AI tools. Noma lists [$200,000 a year](https://aws.amazon.com/marketplace/pp/prodview-kd2qklag2zzym). A $20,000-$60,000 price is judgment, not tested. The share of buyers that require SAML, SCIM or SIEM was not found.

## 5. Immediate backlog

Sizes are rough judgment: S is under a week, M is 1-3 weeks, L is over 3 weeks. AG numbers refer to `AI_GRID_BACKLOG.md`.

### P0: do now, before any customer demo

| # | Item | Size | Done when |
|---|---|---|---|
| 1 | Withdraw the 77 no-data rules and XSP-007 to 012 | S | No available rule lacks a collector or handler; CI fails if one does |
| 2 | Turn off the 13 duplicate older rules | M | One fault gives one finding, history kept (parity is still unverified) |
| 3 | Fix misleading rules: AWS-013, AWS-023, AWS-031, AZR-018 | M | Name matches check; each has fail and pass tests |
| 4 | Re-prove the October fixes and close the dev/test approval bypass (AG-01, AG-02) | M | Regression tests pass; test notes cannot approve for production |
| 5 | Recalibrate severity, write real fix steps, move health checks out | M | HIGH means a stated impact; every active rule has provider steps |

### P1: first paid pilot

| # | Item | Size | Done when |
|---|---|---|---|
| 6 | Copilot Studio pack: no login, shared with everyone, maker credentials, risky tools, orphaned agent | L | 5 checks proven on a real tenant |
| 7 | AgentCore pack: gateway login, policy mode, code interpreter network, role scope, token passing | L | 5 checks proven on a real account |
| 8 | Accuracy program for 25-30 rules (AG-05, AG-25) | L | Each passes 5 cases and the precision gate |
| 9 | Make two attack paths work with built-in proof | L | Public agent to sensitive data; powerful tool with weak login |
| 10 | SSO, SCIM, Slack/Teams, SIEM export (AG-19 moves up) | L | Tested with one identity provider and one SIEM |
| 11 | Coverage states, verified closure, evidence pack (AG-04, AG-06, AG-10) | L | Buyer can trace issue to proof of fix |

### P2: next

12. AI-server exposure joined with CVE and AI-BOM data (LiteLLM, Langflow, MCP servers).
13. GitHub discovery of AI libraries and MCP files (AG-27 moves up).
14. ChatGPT or Claude admin connector; then Vertex or Agentforce on demand (AG-20).
15. Log-based detection, as a separate decision to lift the runtime block (AG-16).
16. Import red-team and model-scan results (AG-17).

**Stop doing:** adding rules for count, new Bedrock Classic rules, inline blocking.

## 6. Decisions needed
1. First pilot platform. My pick: **Copilot Studio plus AgentCore**. It conflicts with AG-03's single-provider start, so if only one fits, pick Copilot Studio.
2. Whether SSO and SIEM export move ahead of other P1 work.
3. Whether to accept the 14 older rules' history migration risk in item 2.

## Limits
- "No collector" was found by tracing input names through the Java collectors; run a live scan before telling a customer.
- The duplicate and health-check counts come from rule names and the parity file.
- Many vendor claims are second-hand. No vendor product was tested.
