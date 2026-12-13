# AI Grid Expansion into AI Security Exposure Management

## Executive summary

The local application path supplied—`/Users/gowrikarthik.gadela/Desktop/AI Projects/NoScan_BACKUP BEFORE AI GRID`—is not accessible from this environment. The attached PRD was accessible and has been reviewed in full. Consequently, this report can assess the **documented implementation, proposed architecture, product strategy, migration plan, and control model**, but it cannot independently verify the Java services, database migrations, frontend behavior, tests, tenant-isolation controls, or the claimed support for 29 AWS and Azure resource families. All source-level implementation claims below should therefore be treated as **PRD-reported capabilities pending repository verification**. fileciteturn0file0

The strategic direction is sound. AI Grid should expand from provider-specific AI posture management into **AI Security Exposure Management**, but it should not position itself as a generic “complete AI security platform” or attempt to build an inline prompt firewall, full DSPM, full CIEM, model gateway, red-team laboratory, and GRC platform simultaneously. Microsoft, Palo Alto Networks, Google Cloud, Cisco/Robust Intelligence, CrowdStrike, and others already offer combinations of AI asset discovery, runtime controls, model scanning, red teaming, and attack-path analysis. Competing feature-for-feature would be expensive and would dilute the strongest assets already described in the PRD. citeturn0search2turn1search0turn3search1turn4search0turn3search19

The strongest defensible product thesis is:

> **AI Grid is the evidence-backed exposure control plane for AI systems: it builds an AI-system digital twin, correlates identity, data, network, model, agent and tool conditions into explainable attack paths, and verifies that remediation actually breaks those paths.**

That positioning differs from an AI firewall, a cloud posture scanner, a model-risk register, and an AI governance dashboard. It also aligns naturally with the host platform capabilities described in the PRD: asset inventory, ownership, findings, SLA management, suppression, ServiceNow, security signals, and remediation workflows. fileciteturn0file0

The PRD is unusually strong in five areas:

1. It explicitly refuses to equate missing evidence with a secure state.
2. It distinguishes configuration presence from behavioral effectiveness.
3. It proposes immutable snapshots, deterministic replay, governed policy publication, and exact evidence lineage.
4. It treats an AI system as a graph of resources, identities, data, models, tools, networks, and guardrails rather than as isolated cloud resources.
5. It routes findings through the canonical exposure-management workflow rather than creating another operational silo. fileciteturn0file0

The principal weaknesses are that the document currently defines a strong **AI-SPM and exposure-correlation foundation**, but not yet a complete AI security operating model. Runtime prompt and tool telemetry, agent identity, model and package supply-chain risk, model-risk management, behavioral validation, incident response, AI threat intelligence, and control-effectiveness measurement are incomplete or postponed. Those omissions are acceptable for an initial release, but the product claims and roadmap must make the boundaries explicit.

The most important changes are:

| Priority | Required change | Why it matters |
|---|---|---|
| Critical | Add a formal runtime and AI activity event contract, even if AI Grid initially only ingests third-party runtime decisions | Without runtime evidence, AI Grid can prove configuration and exposure conditions but cannot measure whether prompt, tool, data, or agent controls work |
| Critical | Make identity and agency first-class: human identity, workload identity, agent identity, assumed role, delegated authority, tools, approval requirements, and action history | Excessive agency and overprivileged tool use are central AI-system risks, not ordinary cloud configuration details |
| Critical | Add an AI supply-chain and model-lineage domain | Model files, adapters, datasets, packages, containers, prompts, tool definitions, MCP servers, and provider model versions can all change exposure |
| Critical | Define the SOC and incident-response contract | Security teams need events, incidents, investigation context, containment guidance, and bidirectional lifecycle synchronization—not only posture findings |
| High | Narrow Release 0 into a small, demonstrable vertical slice | The current Release 0 contains too many platform-wide changes to de-risk simultaneously |
| High | Introduce control-effectiveness states that combine posture, behavioral tests, and production observations | A configured guardrail should not be presented as effective until testing or runtime evidence supports that claim |
| High | Add model-risk and intended-use records | Governance teams need model purpose, owner, approved data, deployment context, limitations, evaluation status, and change history |
| High | Turn “coverage honesty” into a customer-facing differentiator | The explicit unknown, stale, incomplete, unsupported, and presence-only semantics are more valuable than an inflated rule count |

The recommended near-term scope is **AWS Bedrock and Azure AI system exposure**, with integration into existing identity, data, network, workflow, and SOC capabilities. The recommended expansion order is: managed-cloud posture foundation; identity/data/reachability context; system-level exposure paths; runtime-signal ingestion; source and model supply chain; MCP and agent activity; behavioral validation; and only then carefully governed automated remediation.

## Review scope and product assessment

The attached PRD states that the current pilot already has entitlement gating, forced tenant row-level security, credential protection, idempotent ingestion, discovery completeness, audited assessment runs, explicit `NO_DECISION` outcomes, graph APIs, and AWS Bedrock/Azure AI discovery. It also acknowledges that mutable `attributes_json`, Java-coded policies, weak historical replay, incomplete relationship correlation, and a separate AI finding workflow prevent the current implementation from qualifying as a mature exposure-management system. This diagnosis is credible and internally consistent, but it remains an implementation assertion until the repository and test results can be inspected. fileciteturn0file0

The product should be considered at three distinct maturity levels:

| Maturity level | Required capability | Current PRD status |
|---|---|---|
| AI security posture management | Discover managed AI resources, assess configuration, preserve evidence, and report coverage | Substantially designed and reportedly partially implemented |
| AI exposure management | Add system identity, effective privilege, sensitive-data context, verified reachability, attack paths, ownership, workflow, and remediation verification | Strong design direction; major implementation work remains |
| Continuous AI security assurance | Add runtime controls and telemetry, agent/tool behavior, continuous adversarial validation, incident response, drift detection, and measured control effectiveness | Mostly future scope or absent |

The PRD’s internal product classification is therefore correct: until discovery, facts, policy, and evidence are reliable, the product is AI posture management; only after correlation, workflow, and verification are production-ready does it become AI Security Exposure Management. fileciteturn0file0

The overall assessment is:

| Dimension | Assessment | Specialist commentary |
|---|---|---|
| Strategic fit | Strong | AI exposure is a logical extension of an existing exposure-management platform because identity, data, vulnerability, asset, workflow, and remediation signals can be reused |
| Tenant and connector security | Promising but unverified | Forced RLS, entitlement gates, tenant context, credential rotation, and kill switches are appropriate foundations, but code and negative isolation tests must be reviewed |
| Evidence architecture | Strong direction | Immutable snapshots, typed facts, provenance, freshness, confidence, replay, and restricted evidence are exactly the right corrections |
| Policy architecture | Strong direction | A governed, immutable catalog with validation, approval, canary release, rollback, and bounded predicates is materially better than Java switches |
| Exposure graph | Strong concept, incomplete specification | The PRD describes system graphs and initial paths but needs formal identity, temporal, confidence, path-validity, and breakpoint-selection semantics |
| Runtime security | Weak | Runtime is postponed, leaving no native evidence of prompt injection, unsafe tool execution, policy decisions, data leakage, or agent behavior |
| Agent and MCP security | Weak | Future discovery is mentioned, but agent identity, authorization, tool schemas, approvals, and invocation histories are not yet adequately modelled |
| AI supply chain | Weak | Technology classification is detailed, but model files, datasets, packages, adapters, prompts, containers, evaluation artifacts, and signatures need a separate supply-chain model |
| Model-risk management | Weak | Intended use, model limitations, evaluation results, approval decisions, risk acceptance, and model-change governance are underdeveloped |
| SOC and incident response | Partial | Findings and ServiceNow are covered, but detections, incidents, threat hunting, containment, forensic timelines, SIEM schemas, and response playbooks are not |
| Compliance | Partial | Framework mappings are proposed, but evidence packages, control ownership, applicability statements, system classification, and regulatory workflows need expansion |
| Go-to-market | Partial | Personas and high-level value propositions are useful, but ICP, competitive wedge, packaging, proof points, ROI, and objection handling need more definition |

Several architectural decisions in the PRD should be retained.

**PostgreSQL before a dedicated graph database** is sensible. The first three exposure templates are bounded, and relational adjacency tables with recursive queries, materialized projections, and affected-subgraph recomputation should be sufficient until measured performance proves otherwise. A graph database should be considered only when actual workloads show unacceptable traversal latency, high path fan-out, or operational complexity—not because “attack paths” sound graph-native.

**Policy applicability should be capability-first rather than vendor-name-first.** The proposed technology registry is valuable for discovery governance, lifecycle, aliases, and coverage reporting, but policies should primarily match artifact type, capability, required facts, relationships, and scope completeness. Otherwise, every provider rename or new service variant produces catalog maintenance and silent coverage risk. The PRD already points in this direction and should make it a non-negotiable design rule. fileciteturn0file0

**Unknown states should remain first-class.** This should not merely be an evaluator implementation detail. It should become a visible product object with a reason, accountable owner, resolution action, age, and SLA. For example, `UNKNOWN_TECHNOLOGY`, `MISSING_PERMISSION`, `INCOMPLETE_SCOPE`, `STALE_EVIDENCE`, `UNRESOLVED_OWNER`, and `NO_POLICY_COVERAGE` should be queryable, reportable, and assignable.

Several portions of the PRD should change.

First, the proposed Release 0 is too broad. It includes identity contracts, immutable snapshots, technology classification, fact schemas, restricted evidence, policy governance, host findings, coverage reconciliation, dual-write, backfill, answer-key tests, and a new vertical slice. That is effectively a platform rewrite concealed inside a foundation release. The safer unit is:

> one provider family, one canonical AI system, one immutable snapshot, a small typed-fact set, one published policy, one explicit unknown case, one host finding, one replay, and one verified closure.

Once that path is stable, the same contract can be expanded horizontally.

Second, “stable AI-system identity” should not be assumed to be fully deterministic. AI systems may span accounts, subscriptions, repositories, SaaS services, shared knowledge bases, and multiple owners. The data model should therefore support:

- deterministic system membership;
- probabilistic or heuristic membership with confidence;
- user-confirmed membership;
- user-rejected membership;
- split and merge history;
- shared component membership;
- source and rationale for every association.

Third, the owner-resolution target should distinguish **resolved owner**, **inferred owner**, **candidate owner**, and **unowned**. Tags alone will not reliably produce 95% accountable ownership. Ownership may come from cloud tags, repository ownership files, infrastructure-as-code history, deployment pipelines, identity activity, service catalog records, CMDB, ticket history, or manual confirmation. The product should report both coverage and confidence.

Fourth, use one external product name consistently. “AI Grid / Scout AI Security” introduces unnecessary positioning ambiguity. “AI Grid” is the stronger exposure-graph concept; “Scout” sounds like a discovery module. A coherent hierarchy would be:

- **AI Grid** — product;
- **AI Scout** — discovery and inventory capability;
- **AI Exposure Graph** — correlation capability;
- **AI Assurance** — runtime and behavioral evidence capability.

## Market benchmark and framework alignment

The market is converging around four overlapping categories: managed-cloud AI posture, AI application/runtime protection, AI governance/data controls, and exposure correlation. No single vendor implements all of them equally well.

| Vendor or category | Implemented capabilities | Strategic implication for AI Grid |
|---|---|---|
| Microsoft Defender for Cloud and Security Exposure Management | AI asset and generative-AI bill-of-materials discovery, source and dependency visibility, data context, attack paths, cloud and identity relationships, critical-asset prioritization, and remediation guidance | Microsoft sets a high baseline for managed-cloud discovery and attack-path integration. AI Grid must be more evidence-transparent, provider-neutral, and workflow-focused rather than merely duplicating Defender recommendations. citeturn0search2turn0search8turn8search7turn8search13 |
| Google Cloud Model Armor and Secure AI Framework | Model-agnostic prompt and response inspection, prompt-injection and jailbreak detection, data-leak and harmful-content controls, malicious URL/file checks, MCP integration, security architecture guidance, data controls, red teaming, and AI threat simulation | Runtime filtering should be integrated as evidence rather than rebuilt immediately. AI Grid can correlate whether Model Armor is configured, what it protects, and whether runtime decisions indicate effective protection. citeturn1search0turn1search1turn1search3turn1search8 |
| Palo Alto Networks Prisma AIRS | AI application discovery, posture, runtime prompt/response protection, model and agent security, red teaming, policy management, and threat logging | Competing as another inline enforcement layer is unattractive. AI Grid should consume AIRS decisions and connect them to assets, data, identities, exposure paths, owners, and remediation outcomes. citeturn3search0turn3search1turn3search9turn3search12 |
| Cisco AI Defense and Robust Intelligence | Algorithmic red teaming, model and application validation, AI firewall capabilities, adversarial testing, threat intelligence, and policy mappings | AI Grid should orchestrate or import behavioral validations and preserve their evidence, version, test set, and scope. It should not claim control efficacy from configuration alone. citeturn4search0turn4search2turn4search4 |
| CrowdStrike Falcon AI-SPM and Charlotte AI | Shadow-AI discovery, model and artifact scanning, dependency/package risk, and SOC-oriented AI-assisted investigation and response | AI Grid needs a supply-chain plane and strong SOC context. Its differentiation should be exposure-path resolution rather than an AI SOC copilot. citeturn3search19turn3search2turn3search17 |
| Darktrace / SECURE AI | Behavioral observation of SaaS AI, agents and shadow AI, including drift, abnormal access, manipulation, and unexpected actions | Runtime behavior and drift must eventually become first-class evidence. AI Grid can differentiate by explaining how such behavior changes an exposure path and which breakpoint should be remediated. citeturn3search6 |
| XM Cyber and Confluera | Continuous exposure management, attack graphs, validated reachability, critical-asset context, choke points, cause-and-effect storyboards, and remediation confirmation | This is the closest conceptual benchmark for AI Grid’s desired operating model. The AI-specific graph should emphasize agency, models, prompts, tools, data, and guardrail efficacy. citeturn8search0turn8search3turn8search16turn4search10 |
| Immuta | Centralized data discovery, classification, context-aware data authorization, query-time enforcement, audit, and RAG-oriented data access controls | AI Grid should consume data classification and authorization decisions rather than building full data governance. It should show which AI system can retrieve which sensitive data and under what identity and policy. citeturn5search7turn5search14turn5search16 |
| OpenAI | Predeployment evaluations, targeted red teaming, system cards, least-access recommendations, confirmation for consequential actions, prompt-injection research, incident reporting and bug-bounty programs | These practices support an assurance model based on evaluation evidence, least privilege, explicit action confirmation, and continuous adversarial testing. AI Grid should record whether customer systems follow equivalent practices. citeturn10search0turn10search5turn10search9turn10search4 |
| Anthropic | Automated red teaming, monitoring, rapid response, sandboxing, read-only defaults, explicit approval for sensitive actions, filesystem/network boundaries, and MCP security guidance | Agent security requires more than content filters: permissions, sandbox boundaries, approval gates, tool restrictions, and delegated authority must appear in the graph. citeturn2search0turn2search1turn2search6turn2search8 |
| Hazy / SAS | Privacy-preserving synthetic data used for development and testing; SAS acquired Hazy’s principal software assets in 2024 | This is adjacent data-privacy technology, not a direct AI exposure-management competitor. Synthetic data integrations could reduce sensitive-data use in model testing. citeturn5search0 |
| Shield AI | Autonomous defense systems and resilient edge autonomy through Hivemind | Shield AI is not a like-for-like AI security-management vendor. Its relevance is mission assurance for autonomous systems, degraded-environment operation, and safe autonomy—not enterprise AI posture scanning. citeturn5search17turn5search18 |

The competitive conclusion is clear: AI Grid should not lead with “we discover AI assets,” because Microsoft, CrowdStrike, Palo Alto Networks and others already make that claim. It should not lead with “we block prompt injection,” because Google, Microsoft, AWS, Palo Alto Networks, Cisco and specialist vendors already provide runtime filters. AWS Bedrock Guardrails, for example, supports prompt-attack filters, sensitive-information controls, contextual-grounding checks, and policy-oriented automated reasoning; Azure Prompt Shields detects attacks in user prompts and retrieved documents, while Microsoft explicitly notes that false positives and false negatives remain possible and recommends layered validation. citeturn12search6turn12search7turn12search8turn12search10

AI Grid’s defensible role is to answer the questions those controls do not answer on their own:

- Which systems are actually covered?
- Which versions and execution paths are covered?
- What is unprotected, stale, or unknown?
- Does a guardrail protect the model call but not the agent’s tool invocation?
- Can the runtime identity reach sensitive data or secrets despite a content filter?
- Has the protection been behaviorally tested?
- Which single correction breaks the greatest number of exposure paths?
- Was remediation verified with complete, fresh evidence?

A combined framework model should be used rather than treating any single framework as the product ontology.

| Product domain | Exposure-management operating step | NIST CSF function | AI-specific frameworks | AI Grid implementation |
|---|---|---|---|---|
| Inventory, ownership and system boundaries | Scope and discover | Govern, Identify | NIST AI RMF Govern/Map; OWASP supply-chain and model/system inventory concerns | Canonical AI systems, artifacts, technologies, owners, intended use and lifecycle |
| Facts, evidence and coverage | Discover and assess | Identify, Detect | NIST AI RMF Measure; ISO/IEC 42001 evidence and management-system controls | Immutable snapshots, typed facts, provenance, freshness, explicit unknown states |
| Identity, agency, tools and data | Prioritize | Protect, Detect | OWASP Excessive Agency, Sensitive Information Disclosure and Vector/Embedding Weaknesses; MITRE ATLAS | Effective privilege, delegated authority, tool permissions, data relationships and approval gates |
| Attack paths and choke points | Prioritize and validate | Identify, Detect | MITRE ATLAS tactics and techniques; NIST adversarial-ML taxonomy | Versioned exposure templates, path evidence, confidence, blast radius and breakpoints |
| Runtime guardrails and behavioral testing | Validate | Protect, Detect | OWASP Prompt Injection, Improper Output Handling, Data/Model Poisoning; NIST adversarial ML | Imported guardrail decisions, red-team results, attack-success rates and control-effectiveness state |
| Findings, incidents and remediation | Mobilize | Respond, Recover | NIST AI RMF Manage; MITRE incident-sharing patterns | Canonical findings, SIEM incidents, owner/SLA, tickets, containment and reassessment |
| Governance and regulatory evidence | Govern continuously | Govern | NIST AI RMF, ISO/IEC 42001, CSA AI Controls Matrix, EU AI Act | System records, control applicability, approvals, exceptions, evidence exports and change history |

NIST’s AI RMF Generative AI Profile provides a voluntary cross-sector framework for generative-AI risks; NIST CSF 2.0 organizes cybersecurity outcomes across Govern, Identify, Protect, Detect, Respond and Recover; NIST’s adversarial-machine-learning taxonomy covers evasion, poisoning, privacy and misuse risks; and ISO/IEC 42001 defines an AI management-system approach. OWASP’s 2025 LLM risk categories include prompt injection, sensitive-information disclosure, supply-chain risk, data/model poisoning, improper output handling, excessive agency, system-prompt leakage, vector/embedding weaknesses, misinformation and unbounded consumption. MITRE ATLAS has expanded to cover predictive, generative and agentic AI attack techniques and mitigations. citeturn6search2turn6search0turn9search0turn9search15turn7search2turn7search7turn7search11

The compliance model should not present framework mapping as certification. A policy mapped to NIST, OWASP or ISO merely establishes a relationship; it does not prove effectiveness, regulatory applicability, or conformity. This is especially important for the EU AI Act. As of August 2, 2026, several obligations and enforcement stages are already in force, while later high-risk-system deadlines extend into 2027 and 2028. AI Grid should version its regulatory mappings by effective date, system category and jurisdiction instead of publishing one static “EU AI Act compliant” percentage. citeturn9search2turn9search8turn9search9

## Gap analysis against industry capability

The following table compares the PRD-reported baseline with capabilities now appearing across established AI security vendors, cloud providers, exposure-management platforms and AI governance products.

| Capability | PRD or app position | Industry capability level | Material gap | Recommended change | Priority |
|---|---|---|---|---|---|
| Managed AI asset discovery | AWS Bedrock and Azure AI discovery reportedly exists across multiple resource families | Major cloud and security platforms discover AI services, dependencies, code artifacts and shadow AI | Source, SaaS, direct provider, runtime and self-hosted assets remain invisible | Retain Bedrock/Azure scope for production proof; add a discovery-plane SDK and coverage contract before adding providers | Critical |
| AI system identity | Stable artifacts and proposed system grouping | Leading products increasingly create AI BOMs and application views | Cross-account, cross-provider, source-to-runtime and shared-component membership are under-specified | Add membership confidence, manual confirmation, split/merge history, shared membership and source lineage | Critical |
| Evidence and deterministic replay | Strong proposed immutable snapshot and typed-fact model | Evidence quality varies widely across competitors | Current implementation reportedly relies partly on mutable merged JSON | Complete immutable snapshot/fact vertical slice before expanding rule count | Critical |
| Coverage semantics | Explicit `NO_DECISION`, stale, disabled, unsupported and presence-only states | Many products emphasize posture scores and recommendation counts | Great foundation, but not yet operationalized as a workflow | Create coverage-gap objects with owners, reasons, age, SLA and remediation guidance | High |
| Policy control plane | Proposed versioning, two-person approval, canary and rollback | Mature platforms govern content and security policies centrally | Existing Java registry and predicate switches reportedly remain | Implement schema-validated policy AST, compiled execution plan, impact preview and signed immutable publication | Critical |
| Identity and effective privilege | Planned for exposure release | Exposure products correlate effective access, trust and attack paths | Agent/workload/delegated identities and approvals are not first-class | Create an identity-and-agency graph including human, workload, agent, role, token, tool, approval and action relationships | Critical |
| Data governance | Sensitive-data attribution is planned, mainly through host signals | Immuta, Microsoft and Google combine classification, authorization and monitoring | No detailed data-purpose, retrieval-policy, residency, retention or lineage model | Integrate DSPM and governance sources; add data use, sensitivity, permitted purpose, geography and retrieval relationships | High |
| Runtime prompt and response security | Explicitly outside initial releases | Model Armor, AIRS, Cisco AI Defense, Bedrock Guardrails and Azure Content Safety provide runtime controls | AI Grid cannot measure prompt-injection attempts, blocked output, leakage or filter efficacy | Define vendor-neutral runtime-decision events and ingest third-party controls before building enforcement | Critical |
| Agent and tool execution | Relationship types and future MCP discovery are proposed | Anthropic and emerging agent platforms emphasize sandboxing, least access and explicit approvals | No complete model for tool schemas, action risk, approval, sandbox, network/file scope or invocation history | Add agent identity, capability manifests, tool risk tiers, approval policy, invocation telemetry and action outcomes | Critical |
| Model risk management | Mostly technology classification and policy mapping | Model providers and governance platforms maintain system cards, evaluations, limitations and approval records | Intended use, prohibited use, model limitations, model-change impact and approval are missing | Add model/application assurance records and release gates tied to evaluated system versions | High |
| AI supply chain | Future source discovery is mentioned | CrowdStrike and others scan model artifacts, packages and dependencies | Models, adapters, datasets, prompts, containers, libraries and tool definitions lack provenance and integrity controls | Add AI BOM, signatures/hashes, source, license, vulnerability, unsafe serialization, provenance and deployment lineage | High |
| Adversarial robustness | Behavioral red teaming is out of initial scope | OpenAI, Anthropic, Cisco/Robust Intelligence, Google and Palo Alto use red teaming and adversarial evaluation | Configuration cannot prove behavioral resilience | Import evaluation results first; later orchestrate test providers against approved non-production targets | High |
| Model and agent monitoring | Derived facts and runtime future scope | Darktrace and runtime AI products detect drift and abnormal actions | No behavior baselines, action anomaly, model-version drift or policy-decision trend | Add drift events, behavioral baselines, runtime action aggregates and version-change correlation | Medium |
| Explainability | Findings and exposure paths must show facts and reasons | Mature exposure platforms explain path, critical asset and remediation | Explanation does not yet cover uncertainty, competing paths or why one breakpoint is optimal | Record path-generation version, excluded alternatives, confidence contributors and breakpoint-selection rationale | High |
| SOC integration | Host findings, ServiceNow and notifications are proposed | CrowdStrike, Microsoft, Palo Alto and XM Cyber integrate deeply with SIEM/SOAR | No common detection schema, incident model, threat-hunting queries or containment playbooks | Add SIEM event export, bidirectional incident synchronization, ATLAS mapping and response actions | Critical |
| Incident response | Finding lifecycle is well specified | Runtime vendors offer detection, investigation and response context | No AI incident types, timeline, evidence preservation, containment or lessons-learned workflow | Add AI incident object, event timeline, evidence hold, containment guidance and post-incident control update | High |
| Threat intelligence | Policy mappings and future red team are discussed | Cisco, Palo Alto, Microsoft and MITRE increasingly distribute AI attack intelligence | No ingestion/versioning for emerging techniques, campaigns, indicators or test payload families | Add ATLAS technique library, threat-content feed contract and tenant-safe test-corpus governance | Medium |
| Compliance and assurance | OWASP mapping, future ATLAS/NIST and transparent denominators | Governance platforms offer regulatory records and evidence packages | Control ownership, system classification, intended use, jurisdiction and evidence-pack workflows are incomplete | Add framework-version registry, applicability decision, control owner, evidence request, exception and attestation | High |
| Remediation verification | Strongly emphasized in PRD | Core differentiator in exposure-management products | Verification currently depends mainly on deterministic rescans | Require complete fresh reassessment; later combine configuration, runtime and behavioral evidence | Critical |
| Automated remediation | Correctly out of scope | Some platforms increasingly automate low-risk fixes | Premature automation could create cloud and agent safety risks | Keep recommendation-only until precision, approval, rollback and blast-radius controls are proven | Later |

A central gap is the absence of a formal **control-effectiveness model**. The PRD distinguishes control presence from efficacy, but it does not define a durable state machine. A suitable model would be:

| Effectiveness state | Meaning |
|---|---|
| `NOT_PRESENT` | The required control is not configured |
| `PRESENT_UNTESTED` | The control is configured, but no valid behavioral or runtime evidence exists |
| `TEST_FAILED` | Approved behavioral testing demonstrated bypass or unacceptable behavior |
| `TEST_PASSED` | A scoped, current test set met its acceptance threshold |
| `OBSERVED_EFFECTIVE` | Production observations show expected blocks or mitigations within the stated scope |
| `OBSERVED_BYPASS` | Production evidence indicates evasion, leakage or unsafe action |
| `STALE` | The last meaningful efficacy evidence has expired |
| `NOT_OBSERVABLE` | The integration cannot establish effectiveness |
| `NOT_APPLICABLE` | The control is not required for this system or execution path |

This state should be calculated independently for prompt filtering, sensitive-data protection, grounding, tool approval, sandboxing, model access control, retrieval authorization, output handling and rate/cost controls. AWS and Azure both provide relevant protection mechanisms, but their existence does not prove complete protection; Microsoft’s own documentation acknowledges that prompt-attack detection can miss attacks or flag legitimate inputs. citeturn12search6turn12search7turn12search10

The threat model also needs to extend beyond cloud misconfiguration. At minimum, the product and its own control plane should test the following abuse paths:

| Threat scenario | Required graph and evidence |
|---|---|
| Indirect prompt injection causes an agent to invoke a sensitive tool | Retrieved document → prompt context → agent → tool → workload identity → protected action, with approval and runtime-decision evidence |
| Overprivileged agent retrieves secrets and exfiltrates data | Entry point → agent identity → assumed role → secret/data store → output channel |
| Poisoned knowledge source changes consequential decisions | Data source → ingestion pipeline → vector index → retrieval application → model output → business action |
| Public endpoint exposes an expensive model without adequate throttling | Internet entry point → API/gateway → model endpoint → quota/billing impact |
| Unsafe model or adapter enters deployment | Repository/registry → model artifact or adapter → build → deployment → endpoint |
| Vulnerable or malicious AI package executes in training or inference | Package/dependency → image or notebook → workload → cloud identity/data |
| Cross-tenant evidence or graph traversal | API request/cache/job → tenant context → fact/evidence/relationship access |
| Malicious policy publication suppresses findings | Catalog author → policy version → approval bypass → evaluator → finding reconciliation |
| Runtime evidence is poisoned to make a control appear effective | Sensor/vendor event → ingestion → normalization → effectiveness calculation |
| Model version changes invalidate earlier assurance | Provider model/version → deployment → prior test evidence → stale or invalid assurance |

OWASP and MITRE ATLAS provide appropriate attack categories, while NIST’s adversarial-ML taxonomy supports more formal classification of evasion, poisoning, privacy and misuse risks. citeturn7search2turn7search7turn9search0

## Differentiation and candidate USPs

At least eight plausible differentiators are available. They are not equally defensible, and they should not all become headline messages.

| Candidate USP | Customer promise | Advantages | Disadvantages and risks | Feasibility |
|---|---|---|---|---|
| Evidence-honest AI security coverage | “Unknown, stale and untested never become green.” | Directly supported by the PRD; builds trust; helps regulated customers; difficult for score-oriented competitors to copy culturally | Can make dashboards look worse; requires careful education and denominator design | High |
| AI Exposure Digital Twin | “See the complete AI system and every meaningful path from entry point to sensitive impact.” | Fits the host exposure platform; provider-neutral; combines AI, identity, data and network context | High graph and identity-quality requirements; bad relationships create misleading paths | Medium to high |
| Remediation Breakpoint Optimizer | “Fix the smallest number of root causes that remove the most AI exposure.” | Strong operational ROI; reduces duplicate tickets; aligns with XM Cyber-style choke-point value while adding AI-specific semantics | Requires path precision, shared-dependency modelling and transparent ranking | Medium |
| Identity and Agency Graph | “Know what every human, service, model and agent can do, with which tools, data and approvals.” | Highly relevant to agentic AI; differentiated from ordinary AI inventory; connects directly to CIEM and excessive-agency risk | Complex delegated-authority and runtime-identity data; standards are still evolving | Medium |
| Cross-control efficacy fusion | “Combine posture, red-team results and production runtime evidence to prove whether controls work.” | Powerful differentiation from both posture scanners and point firewalls; supports assurance and audit | Requires numerous integrations, normalization and expiry rules; efficacy cannot always be proven | Medium initially, high long-term value |
| AI Security Time Machine | “Replay any decision against the exact system, policy, model and evidence version that produced it.” | Strong audit, forensics and policy-change capability; builds on immutable facts; useful for regulated customers | Storage, retention, evidence authorization and migration complexity | High |
| Open AI Security Signal Fabric | “Bring your existing cloud, guardrail, DSPM, CIEM, MLOps and SOC controls; AI Grid explains the combined exposure.” | Avoids competing with every point product; increases ecosystem value; supports heterogeneous estates | Integration-heavy; risks being perceived as only an aggregation layer | Medium to high |
| Coverage Integrity Score | “Measure what is truly assessed—not merely how many controls exist.” | Converts internal completeness semantics into a customer-facing KPI; easy to demonstrate | Less emotionally compelling than attack paths; competitors may imitate labels | High |
| Verified Exposure Closure | “An AI exposure closes only when fresh, complete evidence confirms the path is broken.” | Strong alignment with exposure management; measurable outcome; protects against false closure after failed scans | Requires rigorous lifecycle integration and complete rescans | High |
| Autonomous-Action Safety Contract | “For every agent, show allowed tools, approval gates, identity, sandbox, action limits and observed violations.” | A forward-looking agent-security differentiator | Significant runtime and protocol work; not ready for the first managed-cloud release | Medium to low near term |

The recommended headline USP is a combination of three of these:

> **AI Grid creates an evidence-backed digital twin of every AI system, identifies the smallest remediation breakpoints across identity, data, network, model, agent and tool relationships, and verifies that the exposure is genuinely closed.**

The supporting proof points should be:

- **Evidence honesty:** unknown and untested conditions are visible rather than converted into passing scores.
- **System attribution:** resources, data, identities, tools, models and guardrails are grouped into an accountable system.
- **Exposure compression:** many low-level findings are correlated into a smaller set of root-cause exposure paths.
- **Verified closure:** remediation is confirmed against fresh, complete evidence.
- **Open control ecosystem:** runtime guardrails, cloud platforms, MLOps systems, CIEM, DSPM and SIEM tools supply evidence rather than being displaced.

“AI Grid” should avoid the following positioning claims:

| Avoid | Reason | Use instead |
|---|---|---|
| “Complete AI security platform” | Implies mature runtime prevention, red teaming, data governance, model governance, supply chain and SOC capabilities | “AI Security Exposure Management for cloud and agentic systems” |
| “Stops prompt injection” | Requires inline enforcement and continuously validated detection performance | “Identifies prompt-injection exposure and measures coverage and effectiveness of connected controls” |
| “AI firewall” | Places the product directly against Google, Palo Alto Networks, Cisco and cloud-native controls | “Vendor-neutral AI exposure and assurance control plane” |
| “Hundreds of AI security checks” | Encourages shallow policy-count competition | “Evidence-backed decisions for critical AI exposure controls” |
| “Single AI risk score” | Hides unknowns, confidence, business impact and path details | “Explainable exposure priority with separate impact, reachability, confidence and freshness” |
| “Compliance out of the box” | Framework mapping is not certification or complete regulatory applicability | “Auditable evidence and control mappings for AI governance programs” |

The initial ideal customer profile is an organization that already operates an exposure-management, CNAPP or cloud-security program; uses AWS Bedrock or Azure AI in multiple accounts or subscriptions; has an existing SIEM and ITSM process; and has some combination of CIEM, DSPM, CMDB or service ownership data. This customer can obtain value from system attribution and exposure correlation without requiring AI Grid to build every underlying signal source.

The economic buyer is most likely the head of cloud security, exposure management, product security or CISO organization. AI platform engineering is a critical design partner and operational stakeholder; GRC is a secondary buyer; the SOC becomes increasingly important after runtime telemetry is introduced.

## Target architecture, data model and operating controls

The target architecture should separate five logical planes:

1. **Discovery and telemetry plane:** collectors, source scanners, MLOps integrations, runtime guardrail events, agent/tool activity and provider events.
2. **Evidence plane:** immutable snapshots, restricted evidence, hashes, retention, provenance and authorization.
3. **Knowledge and exposure plane:** typed facts, identity/agency graph, AI-system graph, applicability, policy evaluation, control effectiveness and attack-path correlation.
4. **Workflow plane:** canonical findings, incidents, ownership, SLA, exceptions, tickets, notifications and remediation verification.
5. **Governance plane:** schemas, technology registry, policy catalog, correlation templates, framework mappings, publication approval, canaries, rollback and audit.

The recommended processing flow is:

```mermaid
flowchart LR
    A[Cloud, SaaS, Source, MLOps and Runtime Collectors]
    B[Observation and Security Event Gateway]
    C[Canonical Identity and Deduplication]
    D[Immutable Snapshot Store]
    E[Restricted Evidence Vault]
    F[Typed Fact and Lineage Store]
    G[Technology and Capability Classification]
    H[Identity, Data, Reachability and Agency Derivations]
    I[Policy Applicability and Deterministic Evaluation]
    J[AI System and Exposure Graph]
    K[Correlation and Breakpoint Ranking]
    L[Control Effectiveness Engine]
    M[Canonical Findings and AI Incidents]
    N[SIEM, SOAR, ITSM and Notifications]
    O[Reassessment and Verified Closure]

    A --> B
    B --> C
    C --> D
    D --> E
    D --> F
    F --> G
    F --> H
    G --> I
    H --> I
    F --> J
    H --> J
    I --> K
    J --> K
    B --> L
    I --> L
    K --> M
    L --> M
    M --> N
    N --> O
    O --> D
```

The data model should preserve immutable evidence while allowing current-state projections for fast UI queries.

```mermaid
erDiagram
    TENANT ||--o{ AI_SYSTEM : owns
    TENANT ||--o{ CONNECTOR : configures
    CONNECTOR ||--o{ DISCOVERY_RUN : executes

    AI_SYSTEM ||--o{ SYSTEM_MEMBERSHIP : contains
    ARTIFACT ||--o{ SYSTEM_MEMBERSHIP : participates_in
    ARTIFACT ||--o{ ARTIFACT_SNAPSHOT : versioned_as
    ARTIFACT_SNAPSHOT ||--o{ FACT : produces
    ARTIFACT_SNAPSHOT ||--o{ EVIDENCE_REFERENCE : supports

    TECHNOLOGY ||--o{ TECHNOLOGY_CLASSIFICATION : classifies
    ARTIFACT_SNAPSHOT ||--o{ TECHNOLOGY_CLASSIFICATION : receives

    ARTIFACT ||--o{ RELATIONSHIP : source
    ARTIFACT ||--o{ RELATIONSHIP : target
    AI_IDENTITY ||--o{ RELATIONSHIP : participates
    AI_TOOL ||--o{ RELATIONSHIP : participates
    DATA_RESOURCE ||--o{ RELATIONSHIP : participates

    POLICY_DEFINITION ||--o{ POLICY_VERSION : versions
    POLICY_VERSION ||--o{ ASSESSMENT : evaluates
    ARTIFACT_SNAPSHOT ||--o{ ASSESSMENT : input_to

    AI_SYSTEM ||--o{ EXPOSURE : affected_by
    CORRELATION_VERSION ||--o{ EXPOSURE : generates
    EXPOSURE ||--o{ EXPOSURE_PATH_ELEMENT : comprises
    EXPOSURE ||--o{ REMEDIATION_BREAKPOINT : mitigated_by

    RUNTIME_EVENT ||--o{ CONTROL_EFFECTIVENESS_RESULT : informs
    ASSESSMENT ||--o{ CONTROL_EFFECTIVENESS_RESULT : informs
    BEHAVIORAL_TEST_RUN ||--o{ CONTROL_EFFECTIVENESS_RESULT : informs

    EXPOSURE ||--o{ FINDING : represented_by
    CONTROL_EFFECTIVENESS_RESULT ||--o{ FINDING : represented_by
    FINDING ||--o{ WORKFLOW_EVENT : changes_through
    FINDING ||--o{ INCIDENT : escalates_to
```

Important additions to the PRD data model are:

**AI identity.** The identity entity should distinguish human user, cloud principal, workload identity, agent identity, API client, service account, delegated identity and external tenant. Relationships should represent assumption, delegation, impersonation, token issuance, group membership and effective permission.

**Agency.** An agent should have a capability manifest: models, tools, files, network destinations, secrets, data sources, permitted actions, action risk tiers, human-approval requirements, execution environment and sandbox boundary.

**Model and application assurance.** Each deployable AI-system version should record intended use, prohibited use, owner, criticality, model/provider/version, prompt or orchestration version, evaluation suites, known limitations, approved data types, geographic restrictions, release approval and expiry.

**AI supply chain.** Artifacts should include model weights, adapters, embeddings, prompts, system instructions, tool schemas, MCP manifests, datasets, notebooks, containers, Python/JavaScript packages and evaluation corpora. Each should support hash, signature, source, version, license, vulnerability state, unsafe-format indicators, build provenance and deployment lineage.

**Temporal semantics.** Relationships and facts must include `valid_from`, `valid_to`, `observed_at`, `expires_at`, source and confidence. Attack paths built from facts that were never simultaneously valid should not be presented as current exposures.

**Restricted evidence.** Raw prompts, responses, retrieved documents, tool parameters, tokens and secrets should not enter ordinary facts or application logs. Evidence references should point to encrypted, role-restricted content with redaction, retention and legal-hold controls.

The policy engine should use a declarative, bounded abstract syntax tree rather than executable tenant code. A published policy version should contain applicability, required scopes, required fact versions, predicate, result reasons, severity rationale, remediation, mappings, tests and resource limits. Publication should require schema validation, answer-key tests, impact preview, independent approval, signing, canary release and rollback.

The correlation engine needs similar governance. Each correlation version should define:

- permitted node and edge types;
- entry-point conditions;
- impact conditions;
- required and optional facts;
- maximum path depth and fan-out;
- temporal-validity rules;
- confidence aggregation;
- path deduplication;
- root-cause and breakpoint selection;
- suppression and exclusion conditions;
- answer-key paths and negative examples.

The first three proposed exposure templates are appropriate, but they should be rewritten more precisely:

| Exposure template | Minimum required evidence | Closure condition |
|---|---|---|
| Externally reachable AI application with sensitive-data access and inadequate authentication | Verified or strongly evidenced reachability; authentication state; AI-system membership; effective data access; sensitivity classification | Fresh evidence confirms reachability removed, authentication strengthened, or sensitive-data path eliminated |
| Tool-enabled agent with overprivileged identity and secret or consequential-action access | Agent/tool relationship; effective identity; permissions; secret/action access; approval and sandbox state | Effective permissions reduced, tool removed, mandatory approval enforced, or action path otherwise broken |
| Untrusted content to autonomous execution without adequate guardrail or approval | External content source; retrieval or input path; agent/tool execution; prompt/tool control state; approval requirement | Input path restricted, tool execution isolated, approval enforced, or tested protection reaches required effectiveness |

A runtime signal contract should be introduced before runtime enforcement. A vendor-neutral event should include:

```json
{
  "eventType": "AI_SECURITY_CONTROL_DECISION",
  "tenantId": "tenant-id",
  "timestamp": "2026-08-02T12:00:00Z",
  "aiSystemId": "system-id",
  "artifactId": "endpoint-or-agent-id",
  "sessionIdHash": "non-reversible-session-reference",
  "modelProvider": "provider",
  "modelId": "model-or-deployment",
  "controlProvider": "bedrock-guardrails|model-armor|azure-content-safety|airs|custom",
  "controlType": "PROMPT_INJECTION|DATA_LOSS|TOOL_APPROVAL|OUTPUT_POLICY",
  "decision": "ALLOW|BLOCK|WARN|REDACT|REQUIRE_APPROVAL|ERROR",
  "confidence": 0.94,
  "policyVersion": "version",
  "inputClassifications": ["INDIRECT_PROMPT_INJECTION"],
  "toolName": "optional-tool",
  "dataClassifications": ["CONFIDENTIAL"],
  "latencyMs": 31,
  "evidenceReference": "restricted-reference",
  "traceId": "otel-trace-id"
}
```

Raw prompt and response content should be excluded by default. Only approved, redacted, encrypted evidence should be retained.

Recommended integrations are:

| Integration domain | Initial integrations | Purpose and design guidance |
|---|---|---|
| AWS | Bedrock, IAM, CloudTrail, Config, Guardrails, KMS, Secrets Manager, VPC and data-source services | Discover AI components, effective identity, configuration, guardrails, activity and sensitive dependencies. Bedrock Guardrails decisions can become efficacy evidence. citeturn12search6turn12search7 |
| Microsoft | Azure AI Foundry/ML/Search, Entra ID, Resource Graph, Defender for Cloud, Purview, Content Safety and Sentinel | Reuse AI BOM, identities, data classification, attack-path context, prompt-shield decisions and SOC workflow. citeturn0search2turn0search16turn12search8turn11search2 |
| Google and multicloud runtime | Model Armor REST interface and Security Command Center where customers use them | Ingest prompt/response, agent and MCP control decisions rather than recreating protection logic. citeturn1search0turn1search8turn1search9 |
| Data security | Host DSPM, Microsoft Purview, Immuta, Macie or equivalent | Obtain sensitivity, purpose, residency, owner and authorization facts. Immuta demonstrates query-time and RAG-oriented policy approaches. citeturn5search7turn5search14 |
| Identity | Host CIEM, AWS IAM, Entra ID and cloud activity logs | Calculate effective access, cross-account trust, delegated authority, dormant access and agent/workload identity |
| MLOps and model registries | MLflow, SageMaker/Foundry registries, container registries and pipeline systems | Import model version, lineage, stage, evaluation, deployment and owner. MLflow’s registry model includes registered models, versions, stages and lineage metadata. citeturn12search14 |
| Source and CI/CD | GitHub/GitLab, infrastructure-as-code scanners, dependency scanners and secret scanners | Discover SDK usage, model endpoints, prompts, agents, MCP manifests, packages, model files and deployment lineage |
| Runtime protection | Bedrock Guardrails, Azure Content Safety, Google Model Armor, Prisma AIRS, Cisco AI Defense or customer gateways | Normalize decisions, coverage, bypasses, latency and errors into control-effectiveness evidence |
| Telemetry | OpenTelemetry traces, metrics and logs | Correlate model calls, retrieval, tool invocation, policy decisions and downstream actions through trace context. OpenTelemetry supplies vendor-neutral traces, metrics and logs and supports collector-based enrichment. citeturn11search4turn11search5 |
| SIEM and SOAR | Microsoft Sentinel, Splunk, Elastic and other host-supported connectors | Export high-fidelity detections and exposure changes; accept incident status and containment actions. Microsoft recommends current ingestion mechanisms such as Logs Ingestion API or codeless connectors as older collector interfaces retire. citeturn11search2 |
| ITSM and collaboration | ServiceNow, Jira and existing notification services | Preserve the canonical lifecycle, assignment, SLA, exception, evidence and verified closure |

The SOC event should carry enough context to investigate without reopening AI Grid immediately:

- AI system and affected business service;
- owner and environment;
- event or exposure type;
- entry point and impact node;
- full path identifier;
- relevant model, agent, tool and identity;
- sensitive-data classification;
- policy, correlation and evidence versions;
- confidence, freshness and reachability;
- OWASP, MITRE ATLAS and optionally ATT&CK mappings;
- root cause and recommended breakpoint;
- deduplication fingerprint;
- links to restricted evidence under authorization;
- containment guidance;
- current workflow and ticket state.

Microsoft Sentinel’s connector ecosystem, XM Cyber’s security-operations integrations and OpenTelemetry’s vendor-neutral context propagation offer useful patterns for this design. citeturn11search0turn8search21turn11search4

Testing must extend beyond ordinary unit and API tests:

| Test family | Required tests |
|---|---|
| Tenant security | Cross-tenant reads, graph traversal, caches, outbox events, replay jobs, evidence references, exports and policy administration |
| Determinism | Re-run the same snapshot and policy version; verify identical applicability, decision, evidence and fingerprint |
| Completeness safety | Missing scopes, denied permissions, stale facts, partial scans and connector failures must never close findings or produce PASS |
| Migration | Dual-write parity, baseline backfill, unknown handling, rollback and old/new engine comparison |
| Policy safety | Schema validation, type errors, computational limits, malicious predicates, impact preview, canary and rollback |
| Graph correctness | False relationship, stale edge, temporal mismatch, shared component, path duplication, cycle and fan-out limits |
| Adversarial robustness | Direct and indirect prompt injection, poisoned retrieval, unsafe output handling, model extraction, tool misuse and data leakage |
| Metamorphic testing | Change an irrelevant fact and confirm the decision remains stable; change one required fact and confirm the expected transition |
| Differential testing | Compare AI Grid decisions with provider-native controls and manually reviewed answer keys |
| Runtime resilience | Duplicate, delayed, reordered, spoofed and missing runtime events; sensor outage; backpressure and dead-letter recovery |
| Finding lifecycle | Open, update, assign, suppress, exception, ticket, close, recur, reopen and incomplete-scan behavior |
| Supply-chain security | Tampered model, unsafe serialization, malicious package, unsigned artifact, altered prompt and unexpected provider model version |
| Performance | Large-tenant ingestion, policy evaluation, graph recomputation, event bursts and concurrent tenant fairness |

Red-team testing should initially be **evidence ingestion and orchestration**, not unrestricted autonomous attack generation. The platform should support an approved target, scope, test suite, model/application version, authorization, rate limits, stop conditions, evidence handling, results and expiry. OpenAI, Anthropic, Google, Palo Alto Networks and Robust Intelligence/Cisco all demonstrate the importance of repeatable red teaming and predeployment evaluation, but the tests must be constrained and tied to explicit system versions. citeturn10search0turn2search0turn1search11turn3search9turn4search2

## Prioritized roadmap, metrics and market entry

Effort levels below are comparative. They assume the existing pilot and host workflow capabilities are real and reusable; repository review may materially alter the estimates.

| Relative milestone | Deliverable | Key acceptance criteria | Effort | Priority |
|---|---|---|---|---|
| Immediate validation | Obtain repository or exported source archive; map code, schema, tests and UI to every “verified” PRD claim | Traceability matrix; tenant-security test evidence; actual supported-family list; technical-debt register | Medium | Critical |
| Foundation vertical slice | One Bedrock or Azure family from discovery through immutable snapshot, typed facts, governed policy, host finding, replay and closure | Same evidence produces same result; incomplete scan cannot pass or close; RLS tests succeed | High | Critical |
| Coverage integrity | Technology/capability registry, inventory-to-assessment reconciliation and actionable unknown states | No active supported artifact silently omitted; every non-evaluation has a reason and owner workflow | Medium | Critical |
| Canonical workflow and SOC schema | Host finding migration, stable fingerprints, SIEM event schema, ServiceNow lifecycle and recurrence | Open/update/suppress/close/reopen and bidirectional status tests pass | Medium | Critical |
| AI-system model | System membership, shared dependencies, owner confidence, split/merge and lifecycle | Seeded cross-resource systems group correctly; uncertain membership is visible | High | High |
| Identity, data and reachability | Consume CIEM, DSPM and verified reachability; derive effective access | First exposure template has evidence-backed entry point, sensitive impact and breakpoints | High | Critical |
| Exposure correlation | Three initial paths, confidence, temporal validity, path deduplication and breakpoint ranking | Reviewed precision threshold met; fix to a breakpoint closes path after complete reassessment | High | Critical |
| Runtime signal fabric | Vendor-neutral guardrail, model-call, retrieval and tool-action events; OpenTelemetry correlation | Coverage and effectiveness distinguish present, tested, observed, bypassed and stale | High | High |
| Agent and MCP plane | Agent identities, capability manifests, MCP servers/tools, approval policy and invocation relationships | Tool-enabled agent exposure paths can be reconstructed without raw prompt storage | High | High |
| AI supply chain | Source, package, model, dataset, prompt, image and deployment lineage | AI BOM connects source and artifact versions to running systems and findings | High | High |
| Behavioral assurance | Approved red-team integration, evaluation evidence, attack-success metrics and assurance expiry | Tests are reproducible, version-scoped, rate-limited and auditable | High | Medium |
| Governance packages | NIST AI RMF, ISO/IEC 42001, OWASP, ATLAS and jurisdiction-aware regulatory exports | Applicability, evidence, exceptions, control owner and version are explicit | Medium | Medium |
| Continuous assurance | Event-driven recomputation, drift, recurrence analytics and selected low-risk remediation workflows | Exposure changes update incrementally; remediation has approval and rollback | High | Later |

A practical release sequence is:

**Foundation release:** immutable evidence, typed facts, governed policy, canonical workflow and coverage integrity for a deliberately narrow Bedrock/Azure subset.

**Exposure release:** system identity, effective privilege, sensitive-data context, verified reachability, owner resolution and three correlated paths.

**Assurance release:** runtime signal ingestion, control-effectiveness states, model/application assurance records and SOC incidents.

**Agent and supply-chain release:** source discovery, model/package lineage, MCP, agent identities, tools, approvals and action telemetry.

**Continuous validation release:** behavioral tests, drift, exposure recurrence, breakpoint optimization and carefully approved remediation.

The PRD’s current key results are well chosen—especially discovery recall, policy precision, explicit critical-control states, exact evidence lineage, tenant isolation, duplicate-finding limits and verified closure—but they should be extended. fileciteturn0file0

| KPI category | Metric | Recommended interpretation or initial target |
|---|---|---|
| Inventory | Supported discovery recall | Retain the PRD target of at least 95% in seeded answer-key environments |
| Coverage | Decision-complete critical-control coverage | Percentage of applicable critical controls with fresh PASS or FAIL, excluding unknown states from the denominator only when explicitly disclosed |
| Coverage integrity | Silent omission rate | Zero supported artifacts omitted without an explicit reconciliation state |
| Evidence | Replay determinism | 100% identical decisions for identical snapshot and policy versions |
| Evidence | Stale critical-evidence rate | Track by system and owner; target sustained downward trend |
| Policy quality | Reviewed precision by high/critical policy family | Retain at least 95% before broad publication |
| Ownership | Confirmed owner coverage | Separate confirmed, inferred, candidate and unowned; do not combine them into one percentage |
| Exposure | Validated exposure precision | Human-reviewed precision for each correlation template before general release |
| Exposure | Exposure compression ratio | Underlying findings divided by actionable correlated exposures |
| Remediation | Breakpoint leverage | Number of exposure paths eliminated per remediated root cause |
| Remediation | Verified closure rate | Percentage of closed exposures supported by fresh, complete reassessment |
| Remediation | Median time to accountable owner | Time from exposure creation to accepted ownership |
| Remediation | Median time to verified remediation | Time from confirmed exposure to evidence-backed closure |
| Recurrence | Reopen and recurrence rate | Indicates unstable fixes, drift or incomplete remediation |
| Runtime | Control observation coverage | Percentage of in-scope production interactions with valid guardrail/action telemetry |
| Runtime | Attack success rate | Successful adversarial test cases divided by attempted approved cases, segmented by system/control/version |
| Runtime | Block precision and false-positive rate | Essential before presenting runtime controls as effective |
| Agent safety | Consequential actions requiring approval | Coverage and bypass rate for actions classified as high risk |
| Agent safety | Overprivileged agent identities | Count and percentage with privileges exceeding observed or approved need |
| SOC | Alert-to-exposure correlation rate | Percentage of AI detections associated with an AI system and exposure context |
| Operations | Pipeline freshness | Time from provider or runtime change to fact, assessment and exposure update |
| Operations | Dead-letter and replay success | Events requiring manual recovery and percentage successfully replayed |
| Operations | Graph recomputation latency | Track affected-subgraph p50/p95 and use measured performance to decide whether PostgreSQL remains sufficient |
| Business | Time to first accountable exposure | Time from connector activation to first owner-routed, evidence-backed exposure |
| Business | AI systems under decision-complete management | Better value measure than raw asset count |
| Business | Exposure reduction per customer | High-priority exposure paths closed and not recurring |
| Business | Base-platform attach rate | Existing exposure customers adopting AI Grid |
| Business | Design-partner conversion | Design partners converting to paid or expanded deployment |
| Business | Expansion by discovery plane | Adoption from managed cloud into source, runtime, MCP or governance modules |

The north-star metric should be refined from the PRD’s current wording into:

> **Percentage of production AI systems with a confirmed owner and fresh, evidence-backed decisions for every applicable critical exposure path and control.**

This preserves the PRD’s emphasis on ownership and evidence while moving the outcome from isolated controls toward system exposure.

The go-to-market offer should be packaged around progressive value:

| Package | Customer outcome | Included scope |
|---|---|---|
| AI Grid Foundation | Know what managed AI exists and where evidence is missing | Bedrock/Azure inventory, system grouping, owner, coverage integrity, posture and governance evidence |
| AI Grid Exposure | Prioritize the systems with realistic paths to sensitive impact | Identity, data, reachability, attack paths, breakpoints and canonical remediation |
| AI Grid Assurance | Determine whether connected safeguards work in testing and production | Runtime signal ingestion, control effectiveness, drift, behavioral-test evidence and SOC incidents |
| AI Grid Agent Security | Govern delegated identity, tools, MCP and consequential actions | Agent identities, tools, approvals, sandbox/network boundaries and action telemetry |
| AI Grid Governance | Produce versioned, auditable AI-system and control evidence | NIST/ISO/OWASP/ATLAS mappings, intended use, exceptions, attestations and exports |

The recommended market-entry message is:

> **Cloud security tells you that an AI resource is misconfigured. Runtime controls tell you that one prompt was blocked. AI Grid shows the complete AI system, identifies the exposure path that matters, routes the smallest corrective action to the right owner, and proves the path is closed.**

The sales demonstration should avoid a broad inventory tour. A stronger proof sequence is:

1. Discover one Bedrock or Azure AI application and group its endpoint, model, agent, knowledge source, identity and data.
2. Show which evidence is observed, derived, missing or stale.
3. Demonstrate an exposure path from an entry point through weak authentication or an overprivileged agent to sensitive data or a consequential tool.
4. Show why several underlying findings collapse into one actionable root cause.
5. Route the breakpoint to the canonical owner and ticket workflow.
6. Simulate the remediation.
7. Reassess with complete evidence and show verified closure.
8. Replay the original decision from its exact policy and fact versions.

The highest-priority source set for continued design work is:

| Source family | Why it should remain in the product research baseline |
|---|---|
| NIST AI RMF, NIST CSF and NIST adversarial-ML taxonomy | Core governance, cybersecurity-lifecycle and adversarial-risk structures. citeturn6search2turn6search0turn9search0 |
| OWASP LLM Top 10 and MITRE ATLAS | Practical AI application risks, attack techniques, mitigations and incident taxonomy. citeturn7search2turn7search7turn7search11turn7search13 |
| Microsoft Defender for Cloud and Security Exposure Management | Managed-AI BOM, attack-path and exposure-platform benchmark. citeturn0search2turn8search7turn8search13 |
| XM Cyber and Confluera | Choke points, attack-graph prioritization, cause-and-effect investigation and remediation validation. citeturn8search3turn8search16turn4search10 |
| Google Model Armor and Secure AI Framework | Runtime protection, MCP coverage and secure-AI architecture patterns. citeturn1search0turn1search3turn1search8 |
| AWS Bedrock Guardrails and Azure AI Content Safety | Provider-native control facts, runtime decisions, known limitations and efficacy evidence. citeturn12search6turn12search7turn12search8turn12search10 |
| Palo Alto Networks Prisma AIRS and Cisco AI Defense | Full-lifecycle runtime security, model/agent protection and behavioral validation benchmark. citeturn3search1turn3search9turn4search0turn4search4 |
| OpenAI and Anthropic security documentation | System evaluations, red teaming, least privilege, sandboxing, approvals and prompt-injection practices. citeturn10search0turn10search5turn2search0turn2search1 |
| Immuta and data-governance sources | Data authorization, classification and RAG access-control integration patterns. citeturn5search7turn5search14 |
| OpenTelemetry and current SIEM ingestion guidance | Vendor-neutral runtime correlation and scalable SOC integration. citeturn11search4turn11search5turn11search2 |

The final product decision is therefore to continue with the PRD’s exposure-management direction, but to sharpen the boundary:

**AI Grid should own AI-system identity, evidence integrity, coverage semantics, cross-domain exposure correlation, control-effectiveness fusion, remediation breakpoints and verified closure. It should integrate—not initially replace—cloud guardrails, runtime firewalls, CIEM, DSPM, MLOps, red-team tools, SIEM and ITSM systems.**

That boundary offers the clearest route to differentiation, the best reuse of an existing exposure-management platform, and the lowest risk of entering a feature-count competition against larger cloud and security vendors.