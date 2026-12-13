# AI attack surface and control frameworks (checked 2 December 2026)

How to read this: "Scanner" means a read-only API check. "Runtime/test" means something settings alone cannot prove. Rows marked (I) are this researcher's reasoning, not a published check. Counts come from live pages and repositories fetched on 2 December 2026.

## 1. Current framework versions and contents

### Takeaway
Several names and dates changed in 2026. Map to OWASP LLM **2026** (not 2025), ATLAS **2026.11**, and AICM **1.1**. The EU high-risk delay is now law, not a proposal. NIST's AI overlays were renamed COSIS, and no overlay draft beyond an outline was found.

### Cited Findings

| Framework | Version and date | Contents / status | Source |
|---|---|---|---|
| OWASP LLM Top 10 | 2026, 4 Aug 2026 | LLM01 Prompt Injection; 02 Sensitive Information Disclosure; 03 Excessive Agency; 04 Supply Chain; 05 Data and Model Poisoning; 06 Unbounded Consumption; 07 Misinformation; 08 Hidden Context Exposure; 09 Vector and Embedding Weaknesses; 10 Improper Output Handling | [OWASP repo](https://raw.githubusercontent.com/GenAI-Security-Project/GenAI-LLM-Top10/main/README.md) |
| OWASP Agentic Top 10 | "for 2026", 9 Dec 2025 | ASI01 Agent Goal Hijack; 02 Tool Misuse; 03 Identity & Privilege Abuse; 04 Agentic Supply Chain; 05 Unexpected Code Execution; 06 Memory & Context Poisoning; 07 Insecure Inter-Agent Communication; 08 Cascading Failures; 09 Human-Agent Trust Exploitation; 10 Rogue Agents | [OWASP](https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/) |
| OWASP MCP Top 10 | 2025 list, still Phase 3 beta, not final | MCP01 Token/Secret Exposure; 02 Scope Creep; 03 Tool Poisoning; 04 Supply Chain; 05 Command Injection; 06 Prompt Injection via Context; 07 Weak Authentication/Authorization; 08 No Audit/Telemetry; 09 Shadow Servers; 10 Context Injection/Over-sharing | [OWASP](https://owasp.org/www-project-mcp-top-10/) |
| MITRE ATLAS | 2026.11, 27 Nov 2026 | 16 tactics, 137 techniques, 98 sub-techniques, 44 mitigations, 85 case studies. Monthly releases; names move (for example "Poison AI Model" became its own technique, T0147) | [Changelog](https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/CHANGELOG.md) |
| CSA AICM | 1.1, 22 Jun 2026 | 247 control objectives, 18 domains; maps to ISO 42001, NIST AI RMF / AI 600-1 and EU AI Act | [CSA](https://cloudsecurityalliance.org/artifacts/ai-controls-matrix-v1-1) |
| CSA MAESTRO | Published 6 Feb 2025 | 7 layers: Foundation Models; Data Operations; Agent Frameworks; Deployment/Infrastructure; Evaluation/Observability; Security/Compliance; Agent Ecosystem. A threat-modelling method, not a checklist | [CSA](https://cloudsecurityalliance.org/blog/2025/02/06/agentic-ai-threat-modeling-framework-maestro) |
| NIST AI RMF | 1.0, under revision; GenAI profile AI 600-1 dated 26 Jul 2024 | Critical-infrastructure profile concept note 7 Apr 2026 | [NIST](https://www.nist.gov/itl/ai-risk-management-framework) |
| NIST Cyber AI Profile | IR 8596 initial preliminary draft, 16 Dec 2025 | Comments closed 30 Jan 2026. Workshop summary IR 8607, Aug 2026 | [IR 8596](https://csrc.nist.gov/pubs/ir/8596/iprd), [release](https://csrc.nist.gov/news/2025/nist-releases-prelim-draft-cyber-ai-profile), [IR 8607](https://csrc.nist.gov/pubs/ir/8607/final) |
| NIST COSAiS, now COSIS | Renamed 20 Oct 2026 after the 29 Sep 2026 Executive Order | Five planned uses: generative assistant, predictive, single agent, multi-agent, developers. Only an annotated outline (8 Jan 2026, predictive) is listed as released | [NIST](https://csrc.nist.gov/Projects/cosais) |
| ISO/IEC 42001 | 2023 base edition; EN ISO/IEC 42001:2026 adoption | Adopted in Europe without technical change (search summary; pages not opened) | [BSI](https://knowledge.bsigroup.com/products/information-technology-artificial-intelligence-management-system-1), [policy tracker](https://digitalpolicyalert.org/event/42657-cen-cenelec-adopted-standard-on-management-system-for-artificial-intelligence-en-isoiec-420012026) |
| ISO/IEC 27090 (AI security) | Published, Oct 2026 per ISO search result | NOT directly verified: ISO page returned 403 | [ISO](https://www.iso.org/ru/standard/27090?browse=tc) |
| CIS MCP Server Benchmark | 1.0.0, 16 Sep 2026 | 55 recommendations in 10 areas | [CIS](https://www.cisecurity.org/about-us/media/press-release/cis-releases-cis-mcp-server-benchmark-v1-0-0) |

**EU AI Act.** The AI Omnibus, Regulation (EU) 2026/1744, took effect on 27 Jul 2026.
- 2 Feb 2025: prohibited practices and AI literacy. 2 Aug 2025: general-purpose model duties. 2 Aug 2026: general application and the start of AI Office enforcement on those models — [Commission](https://digital-strategy.ec.europa.eu/en/policies/regulatory-framework-ai)
- **2 Dec 2026 (today):** new ban on "nudifier"/CSAM systems — [Commission](https://digital-strategy.ec.europa.eu/en/policies/regulatory-framework-ai). Also the end of the Article 50(2) labelling grace period for systems already on the market before 2 Aug 2026 — [Cooley](https://cdp.cooley.com/digital-ai-omnibus-delays-key-deadlines-introduces-new-rules/)
- **2 Dec 2027:** Annex III high-risk rules. **2 Aug 2028:** Annex I product rules — [Commission](https://digital-strategy.ec.europa.eu/en/policies/regulatory-framework-ai)
- National sandboxes: 2 Aug 2027. Public-authority systems: 2 Aug 2030. Literacy duty softened — law-firm source only: [Cooley](https://cdp.cooley.com/digital-ai-omnibus-delays-key-deadlines-introduces-new-rules/)

### Inferences
- Store the framework version with every mapping. ATLAS changes monthly, and LLM Top 10 numbers changed: LLM03 is now Excessive Agency and LLM10 is now Improper Output Handling.
- Best primary tags (I): LLM 2026, Agentic 2026, ATLAS and AICM. Mark MCP Top 10 "beta" and NIST 8596/COSIS "draft".
- ISO 42001, AI RMF and the EU AI Act cover management processes. A scanner can supply evidence, not certify compliance.

### Gaps
- EUR-Lex and White & Case could not be read. The Omnibus text was checked only through the Commission and Cooley.
- The MCP Top 10 "v0.1" label came only from search results.
- The absence of a later NIST draft reflects the pages checked; it is not proof.

## 2. Published posture checks: IDs and counts

### Takeaway
Basic encryption and network checks are now standard and often free. Published checks for agent identity, tools, human approval, memory and agent-to-agent trust are still thin outside Microsoft.

### Cited Findings

**AWS Security Hub CSPM: AI Security Best Practices v1.0.0.** Launched June 2026 with 31 controls — [AWS launch](https://aws.amazon.com/about-aws/whats-new/2026/06/aws-security-hub-cspm-ai-security/). Counted from [the standard](https://docs.aws.amazon.com/securityhub/latest/userguide/standards-ai-security.md): 1 + 7 + 23.
- Bedrock.1: data source uses a customer KMS key. No Security Hub control in this set checks guardrails, agents or invocation logging.
- BedrockAgentCore: .1 runtime in VPC; .2 gateway needs inbound authorization; .3 memory customer key; .4 gateway customer key; .5 custom browser not public; .6 browser recording to S3; .7 custom code interpreter private — [AWS](https://docs.aws.amazon.com/securityhub/latest/userguide/bedrockagentcore-controls.html)
- SageMaker.1-.5 and .8-.25 (23). .6 and .7 are tagging controls outside the AI standard — [AWS](https://docs.aws.amazon.com/securityhub/latest/userguide/sagemaker-controls.html)

**AWS Config managed rules** (counted by name): 9 Bedrock/AgentCore and 35 SageMaker. The Bedrock/AgentCore set is `bedrock-data-source-encryption-enabled`, `bedrock-agentcore-memory-encryption-enabled`, `bedrock-agentcore-memory-event-expiry-duration`, and `bedrockagentcore-` `browsercustom-network-mode-not-public`, `browsercustom-recording-enabled`, `codeinterpreter-networkmode-check`, `gateway-authorizer-enabled`, `gateway-encryption-enabled`, `runtime-private-network-required` — [AWS Config](https://docs.aws.amazon.com/config/latest/developerguide/managed-rules-by-aws-config.html)

**Well-Architected Generative AI Lens**, 19 Nov 2025: added an agentic section — [revisions](https://docs.aws.amazon.com/wellarchitected/latest/generative-ai-lens/document-revisions.html). Security pages list 6 questions and 10 practices: GENSEC01-BP01..04, 02-BP01, 03-BP01, 04-BP01..02, 05-BP01, 06-BP01 — [first](https://docs.aws.amazon.com/wellarchitected/latest/generative-ai-lens/gensec01.html), [last](https://docs.aws.amazon.com/wellarchitected/latest/generative-ai-lens/gensec06.html)

**Prowler 5.53.0** (27 Nov 2026; counts are from master, which may run ahead) — [repo](https://github.com/prowler-cloud/prowler)

| Service | Count | IDs |
|---|---|---|
| Bedrock | 23 | `bedrock_` + agent_guardrail_enabled, agent_role_least_privilege, agent_role_not_shared_across_agents, api_key_no_administrative_privileges, api_key_no_long_term_credentials, custom_model_encrypted_with_cmk, flow_guardrail_enabled, full_access_policy_attached, guardrail_contextual_grounding_filter_enabled, guardrail_iam_condition_enforcement_enabled, guardrail_prompt_attack_filter_enabled, guardrail_sensitive_information_filter_enabled, guardrail_sensitive_information_filter_enforced, guardrails_configured, imported_model_encrypted_with_cmk, knowledge_base_encrypted_with_cmk, model_invocation_job_output_encrypted_with_cmk, model_invocation_logging_enabled, model_invocation_logging_text_data_enabled, model_invocation_logs_encryption_enabled, prompt_encrypted_with_cmk, prompt_management_exists, vpc_endpoints_configured |
| AgentCore | 4 | `bedrockagentcore_` + full_access_policy_attached, payments_process_payment_role_separation, runtime_jwt_identity_propagation_configured, runtime_vpc_configured |
| Adjacent AWS | 8 | cloudtrail_agentcore_data_events_enabled, cloudtrail_bedrock_logging_enabled, cloudwatch_log_group_agentcore_data_protection_policy_enabled, iam_policy_no_agentcore_workload_access_token_wildcard, iam_policy_passrole_to_bedrock_agentcore_restricted, iam_role_access_not_stale_to_bedrock, iam_user_access_not_stale_to_bedrock, iam_user_access_not_stale_to_sagemaker |
| SageMaker | 18 | Notebook (5), training (4), model (4: monitor, isolation, registry, VPC), endpoint (2), domain SSO, Clarify, full-access policy |
| Azure AI Services | 9 | `aiservices_` + account_diagnostic_logging_enabled, account_encrypted_with_cmk, account_local_auth_disabled, account_managed_identity_enabled, account_network_acls_default_action_deny, account_outbound_network_restricted, account_public_network_access_disabled, account_uses_private_endpoint, deployment_content_filter_prompt_shield_enabled |
| Azure AI Search | 1 | aisearch_service_not_publicly_accessible |
| Copilot Studio | 0 | None found by name search |

Prowler's AWS AI Security Framework 1.0 has 70 requirements. Many have zero checks: agent least privilege, behaviour, registry, human approval, RAG access control and threat modelling — [file](https://github.com/prowler-cloud/prowler/blob/master/prowler/compliance/aws/aws_ai_security_framework_aws.json). Prowler's catalog has no AgentCore gateway or code-interpreter check on this list; Security Hub does.

**Checkov 3.4.14** (1 Dec 2026): 28 unique IDs found by filename, checked against source — [repo](https://github.com/bridgecrewio/checkov)
- Bedrock 2: CKV_AWS_373 (agent encryption), CKV_AWS_383 (agent guardrail). AgentCore 0.
- SageMaker 13: CKV_AWS_22, 98, 122, 187, 306, 307, 367, 368, 369, 370, 371, 372; CKV2_AWS_68
- Cognitive/OpenAI 5: CKV_AZURE_134, 236, 238, 247; CKV2_AZURE_22
- AI Search 5: CKV_AZURE_124, 207, 208, 209, 210 (208/209 are availability checks)
- Azure ML 3: CKV_AZURE_142, 144, 150. Copilot Studio 0.

**Microsoft Defender for Cloud AI recommendations:** 28 Azure entries (including Databricks and ML) and 4 AWS. Agent entries: human approval for MCP actions when an agent is open to indirect prompt injection (High); stronger guardrails for the same risk (High); jailbreak control; MCP allowed-tools list; agent instructions; connected-agent instructions. Many are Preview. The AWS four: agent instructions, agent guardrails, PrivateLink, invocation logging — [Microsoft](https://learn.microsoft.com/en-us/azure/defender-for-cloud/recommendations-reference-ai)

**Agent 365 change:** since 1 Jul 2026, agent-level discovery, posture and threat detection for Copilot Studio and Foundry need an Agent 365 license. Defender CSPM still finds Foundry accounts/projects. Third-party cloud agents moved to registry sync (preview) — [Microsoft](https://learn.microsoft.com/en-us/defender-xdr/security-for-ai/transition-agent-security-to-agent-365)

**Azure Policy:** 33 built-in rows for Foundry Tools (page updated 13 Jul 2026). New agent previews cover approved/denied tools and MCP endpoints, allowed agent kinds, guardrail baselines and hosted-agent egress. Two GA policies cover approved models and model eligibility — [Foundry policies](https://learn.microsoft.com/en-us/azure/ai-services/policy-reference). AI Search page: 25 rows including shared AI Services rows; key checks are local auth off, public access off, private link and customer key — [Search policies](https://learn.microsoft.com/en-us/azure/search/policy-reference)

**MCSB v2:** AI-1 approved models; AI-2 layered filtering; AI-3 safety meta-prompts; AI-4 least privilege for agent functions; AI-5 human in the loop; AI-6 monitoring; AI-7 red teaming — [Microsoft](https://learn.microsoft.com/en-us/security/benchmark/azure/mcsb-v2-artificial-intelligence-security). Microsoft's Foundry baseline is based on MCSB v1 and warns it may be outdated — [baseline](https://learn.microsoft.com/security/benchmark/azure/baselines/azure-ai-foundry-security-baseline)

**Copilot Studio:** the built-in scan warns on three changes: no authentication, maker credentials, and sharing with everyone — [Microsoft](https://learn.microsoft.com/en-us/microsoft-copilot-studio/security-scan). Microsoft's 12 Feb 2026 top ten adds risky HTTP, email exfiltration, dormant items, hardcoded credentials, MCP tools, missing instructions and orphaned agents, each with hunting queries — [Microsoft](https://www.microsoft.com/en-us/security/blog/2026/02/12/copilot-studio-agent-security-top-10-risks-detect-prevent/)

**CIS:** companion guides for LLMs, AI agents and MCP (April 2026) — [CIS](https://www.cisecurity.org/about-us/media/press-release/cis-astrix-and-cequence-release-new-ai-security-companion-guides), plus the MCP benchmark above.

### Inferences
- A product that checks only encryption, VPC and logging is duplicating Security Hub, Prowler and Azure Policy (I).
- The best open space is cross-object checks: agent + identity + tool + data + exposure, across clouds (I).

### Gaps
- No dedicated CIS Benchmark for Bedrock, Foundry or Copilot Studio was found, but the CIS catalog was not fully checked.
- The Prowler and Checkov scans matched names, so differently named checks may be missing. Checkov IDs come from terraform/arm/cloudformation paths.
- MCSB v2 preview/GA status and date were not confirmed. Azure Policy counts were taken by counting effect rows on the page.

## 3. Agent-specific checks that matter most (checked against provider docs)

### Takeaway
Check first: who can call the agent, whose identity it acts with, what tools it can use, and whether a block is really enforced. Field presence alone is not enough: "log only" and "authenticate only" settings can look safe.

### Cited Findings

| Priority check | What the docs say | Caveat |
|---|---|---|
| AgentCore gateway `authorizerType` | Values: CUSTOM_JWT, AWS_IAM, NONE, AUTHENTICATE_ONLY — [API](https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_GetGateway.html). NONE accepts unauthenticated callers. AUTHENTICATE_ONLY forwards **any** signed caller — [guide](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-inbound-auth.html) | Policy engine, interceptor or target may authorize instead. Read those before raising a top severity |
| AgentCore policy engine mode | LOG_ONLY does not block; ENFORCE does — [API](https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_GatewayPolicyEngineConfiguration.html) | Attached does not mean enforced |
| Token passthrough | AWS recommends on-behalf-of exchange, not JWT_PASSTHROUGH, for production — [guide](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/gateway-inbound-auth.html) | Audience limits matter |
| Code interpreter network | PUBLIC, SANDBOX, VPC — [API](https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_CodeInterpreterNetworkConfiguration.html). BeyondTrust reported DNS leakage from SANDBOX on 16 Mar 2026 and, per search result, a fix on 15 Apr 2026 — [research](https://www.beyondtrust.com/blog/entry/pwning-aws-agentcore-code-interpreter) | Accounts conflict: another write-up says AWS called it intended. VPC mode still needs DNS/egress checks (I) |
| Runtime execution role | Any code in the microVM can get its role credentials. CLI-made roles allow all foundation models by default. MMDSv2 is required since 30 Jun 2026 — [AWS](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-security-best-practices.html) | MMDSv2 check now has low value (I) |
| User impersonation and shell | Restrict InvokeAgentRuntimeForUser and runtime command/shell actions; trust policy needs SourceAccount/SourceArn — [AWS](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-security-best-practices.html) | Needs IAM analysis, not one field |
| Session ownership | V1/Instances do not bind users to sessions. V2 microVMs do only when a user identity is present — [AWS](https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/runtime-security-best-practices.html) | Backend binding is untestable by config API |
| JWT user lost downstream | Prowler flags a JWT runtime that does not forward Authorization, because tools then run as the shared role — [check](https://github.com/prowler-cloud/prowler/tree/master/prowler/providers/aws/services/bedrockagentcore/bedrockagentcore_runtime_jwt_identity_propagation_configured) | Forwarding raises the passthrough issue above |
| Bedrock guardrail enforcement | IAM can deny calls lacking `bedrock:GuardrailIdentifier` — [AWS](https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-permissions-id.html). Organizations/account enforcement also exists; resolve it with DescribeEffectivePolicy — [AWS](https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-enforcements.html) | Check both routes, plus excluded models and "selective" tag mode, to avoid false results. Prowler tests only the IAM path, per its description |
| Bedrock alias to DRAFT | Alias agentVersion pattern permits DRAFT — [API](https://docs.aws.amazon.com/bedrock/latest/APIReference/API_agent_AgentAliasRoutingConfigurationListItem.html). TSTALIASID always points to the working draft; draft changes as you edit — [AWS](https://docs.aws.amazon.com/bedrock/latest/userguide/deploy-agent.html) | Exclude the built-in test alias unless callers use it. AWS does not label this a security failure in the page read |
| Bedrock action confirmation | Optional user confirmation before an action-group function — [AWS](https://docs.aws.amazon.com/bedrock/latest/userguide/agents-userconfirmation.html) | Risk depends on whether the action writes |
| Foundry agent guardrail | An agent guardrail **fully overrides** the model guardrail. With no custom one, the agent inherits it. Agent content-safety and tool-call/response points are Preview; some risks do not take effect — [Microsoft](https://learn.microsoft.com/en-us/azure/foundry/guardrails/guardrails-overview) | Read the resolved guardrail |
| Foundry MCP | Nonempty `allowed_tools` limits tools; **[] allows all**. Docs use `require_approval="always"` — [Microsoft](https://learn.microsoft.com/en-us/azure/foundry/agents/how-to/tools/model-context-protocol) | Approval UI behaviour needs testing |
| Copilot Studio auth | Dataverse `authenticationmode`: 0 Unspecified, 1 None, 2 Integrated, 3 Custom Entra ID, 4 Generic OAuth2. `accesscontrolpolicy`: 0 Any, 1 Agent readers, 2 Group, 3 Any multi-tenant. Also `authenticationtrigger` and group IDs — [Microsoft](https://learn.microsoft.com/en-us/power-apps/developer/data-platform/reference/entities/bot) | Combine with channel and published state |
| Copilot Studio tenant block | Block "Chat without Microsoft Entra ID authentication" by data policy; HTTP, channels, skills and event triggers can be blocked too. Exemptions ended — [Microsoft](https://learn.microsoft.com/en-us/microsoft-copilot-studio/admin-data-loss-prevention) | An agent can be safe by policy; show both |
| Maker credentials | Admin setting exists; both types allowed by default. Blocking maker credentials breaks background triggers — [Microsoft](https://learn.microsoft.com/en-us/microsoft-copilot-studio/configure-no-maker-authentication) | GA date conflicts in search results |

- Bedrock Agents Classic closed to new customers on 30 Jul 2026; existing customers continue — [AWS](https://docs.aws.amazon.com/bedrock/latest/userguide/agents-classic-maintenance-mode.html)
- AgentCore has read/list APIs for runtimes, gateways/targets/rules, memory, browsers, code interpreters, identities, credential providers, policies/engines, registries, harnesses and payments — [AWS authorization reference](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonbedrockagentcore.html). Some "Get" calls return tokens or content (GetResourceApiKey, GetWorkloadAccessToken, GetMemoryRecord, GetEvent). A safe scanner should exclude them (I).
- Defender's AgentsInfo schema (13 Oct 2026) exposes instructions, tools, MCP servers, auth, permissions, sharing, memory, guardrails, triggers, connected agents and endpoints — [Microsoft](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-aiagentsinfo-table)

### Inferences
- Suggested top tier (I): public/no-auth agent; wildcard or shared role; write-capable tool without approval; MCP allow-all; maker credentials on a widely shared agent; unenforced policy; code execution with both egress and a sensitive role.
- Put Bedrock Agents Classic in maintain mode, and spend new coverage on AgentCore (I).
- Severity should rise when conditions combine: untrusted input + sensitive data + outbound action (I).

### Gaps
- Entra Agent ID detail came from search summaries only. Nothing was tested in live tenants or accounts.
- Copilot Studio tool-auth settings sit in component YAML/JSON; exact fields were not verified.

## 4. Layer-by-layer attack surface map

### Takeaway
A read-only scanner proves exposure, privilege, data reach and missing controls. It cannot prove that a guardrail works, that a user was harmed, or that a model has a backdoor.

### Cited Findings

**Every Scanner and Runtime/test cell is a researcher synthesis (I).** Named settings trace to sections 2 and 3. Threat names use [LLM 2026](https://raw.githubusercontent.com/GenAI-Security-Project/GenAI-LLM-Top10/main/README.md), [ASI](https://genai.owasp.org/2025/12/09/owasp-top-10-for-agentic-applications-the-benchmark-for-agentic-security-in-the-age-of-autonomous-ai/), [MCP beta](https://owasp.org/www-project-mcp-top-10/) and [ATLAS](https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/CHANGELOG.md).

| Layer and threats | Scanner: AWS | Scanner: Azure | Scanner: Copilot Studio / M365 | Runtime/test only |
|---|---|---|---|---|
| Models: poisoning, extraction, unsafe model (LLM05; T0147) | Model source/approval; custom/imported model key; SageMaker isolation, registry | Approved-model policy; deployment filter; ML model scan finding | Model choice in AgentsInfo | Backdoors, jailbreak rate, extraction, bias |
| Data/RAG: leakage, poisoned documents, vector abuse (LLM02, 05, 09) | Knowledge base sources, bucket/vector exposure, keys, role scope | Search local auth, public access, private link; credential-based connections | Knowledge sources, sharing, SharePoint reach, labels | Poisoned content, real retrieval leaks, per-user filtering |
| Prompts: injection, hidden-context leak (LLM01, 08) | Guardrail prompt-attack filter; IAM/org enforcement; prompt secrets | Prompt shield; resolved agent guardrail; instructions present | Instructions present; secrets in topics | Whether an attack works; indirect injection; bypass |
| Tools/MCP: poisoning, command injection, shadow server (MCP01-09; ASI02) | Gateway auth, targets, policy mode, outbound credentials, Lambda role | allowed_tools, approval, MCP endpoint and connection auth | MCP, connector, HTTP actions; DLP | Tool description drift, malicious output, undeclared server |
| Agents/multi-agent/memory: hijack, cascade, memory poison (ASI01, 06-08, 10) | Alias DRAFT, role sharing, collaborators; memory key/expiry | Connected agents, resolved guardrail, memory config | ConnectedAgents, triggers, memory, channels | Goal drift, loops, poisoned memories, rogue action |
| Identity/NHI: privilege abuse, confused deputy (ASI03) | Execution role, PassRole, trust conditions, wildcard workload token, long-lived Bedrock keys | Local keys, managed/agent identity, role assignments | Maker credentials, app permissions, owners, stale connection | Token theft, live misuse, user-to-session mapping |
| Supply chain (LLM04; ASI04; MCP04) | Image registry, image digest, Lambda package/layers, model origin | Registry models, hosted-agent images, MCP origin | Connector/skill publisher, external MCP | Typosquat/zero-day behaviour; unsigned remote updates |
| Infrastructure: exposed endpoint, escape, cost abuse (LLM06; ASI05) | VPC, endpoints, interpreter/browser mode, DNS/egress, logging, quotas | Public access, private link, egress, diagnostics, compute | Environment and network settings; audit | Sandbox escape, DNS leak, side channel, denial of wallet |
| AI SaaS/copilots: oversharing, public agents | Other AWS AI services out of scope here | Entra apps/consent | Auth mode, sharing, channel, DLP, labels, SharePoint scope | Sensitive prompt use; exfiltration; shadow AI |
| Endpoints/coding agents: config-file RCE, secret theft | Cloud scan sees only resulting IAM use | Same; Entra identity/device policy | Device data needs Defender/Intune | Local MCP files, hooks, auto-approve, commands, repo injection |
| Human use: over-trust, misinformation (LLM07; ASI09) | Confirmation setting; registry approvals | Approval setting; red-team record | Approval flow, instructions, sharing | Rubber-stamping, deception, skill, actual harm |

- M365 data protection: encrypted content needs both VIEW and EXTRACT for Copilot to summarize it; Copilot/agents do not recognize labels protecting Teams meetings and chats — [Microsoft](https://learn.microsoft.com/en-us/copilot/microsoft-365/microsoft-365-copilot-architecture-data-protection-auditing)
- Coding-agent evidence: published flaws include Cursor MCP-file rewriting (CVE-2025-54135), Claude Code hooks (CVE-2025-59536) and API-key exposure (CVE-2026-21852), reported patched — secondary: [CSA Labs](https://labs.cloudsecurityalliance.org/research/csa-research-note-ai-coding-assistant-attack-surface-2026040/), [Checkmarx](https://checkmarx.com/zero-post/last-week-in-appsec-for-26-february-2026/). Read from search summaries; not checked in NVD.
- ATLAS 2026.11 added hardware, accelerator-memory and side-channel techniques (T0150-T0153), which cloud configuration checks mostly cannot see (I) — [ATLAS](https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/CHANGELOG.md)

### Inferences
- Three layers are poorly served by cloud APIs alone: endpoints/coding agents, human use, and SaaS shadow AI. Claiming cover there needs device, browser, identity-log or SaaS connectors.
- Use three result labels: "configured", "enforced" and "tested effective". Read-only posture can reach the first and often the second, not the third.
- Where a permission or API is missing, report "not assessed", never "pass".

### Gaps
- No live API run confirmed every map cell; treat unlinked cells as design candidates.
- M365 oversharing controls, Purview APIs and agent-to-agent protocol settings need a separate pass.
