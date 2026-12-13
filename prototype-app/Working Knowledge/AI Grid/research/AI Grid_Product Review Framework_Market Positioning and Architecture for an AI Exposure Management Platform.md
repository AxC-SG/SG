# AI Grid: Product Review Framework, Market Positioning, and Architecture for an AI Exposure Management Platform

## Executive summary

**Review status and limitation.** No local path, repository, PRD, model artifact, infrastructure configuration, log sample, or deployment artifact is accessible in the current session. Consequently, this report does **not** claim to have reviewed the existing AI Grid implementation. It provides a provisional product and architecture assessment, an exact evidence-request checklist for a subsequent code review, and recommendations based on the product scope described in the request.

**Recommended category position.** AI Grid should not be marketed merely as an “LLM firewall,” “AI governance dashboard,” or “model-monitoring tool.” Those categories are increasingly crowded by cloud providers, observability vendors, and consolidated cybersecurity platforms. Palo Alto Networks has integrated Protect AI into Prisma AIRS, Cisco has built AI Defense on Robust Intelligence, Check Point acquired Lakera, and SentinelOne acquired Prompt Security. These transactions indicate that runtime filtering, model scanning, and shadow-AI visibility are becoming features of broader security platforms rather than durable standalone categories. citeturn9search0turn9search2turn9search7turn9search17

The strongest position is:

> **AI Grid is the exposure-management control plane for enterprise AI. It continuously discovers AI assets, identities, data, models, agents, tools, and pipelines; maps their attack paths; calculates business-contextual exposure; applies preventive controls; and coordinates remediation through developer and SOC workflows.**

That proposition is broader than AI security posture management but more operational than AI governance. It connects four functions that are usually fragmented:

1. **Discovery:** What AI is present, including shadow AI, externally hosted models, agents, tools, datasets, vector stores, credentials, and machine identities.
2. **Exposure analysis:** How those assets are connected, reachable, privileged, vulnerable, and capable of affecting sensitive business systems.
3. **Control enforcement:** What must be blocked, redacted, isolated, approved, rescanned, or restricted.
4. **Response orchestration:** Who owns the exposure, what evidence supports it, what remediation is recommended, and whether the fix actually reduced risk.

This position aligns with the direction of mainstream exposure-management products, which prioritize contextual risk, attack paths, and actionable remediation rather than flat vulnerability counts. Microsoft’s cloud posture tooling, for example, combines asset visibility, attack-path analysis, risk prioritization, recommendations, and governance; its AI posture capabilities now extend to multicloud generative-AI applications and agents. citeturn1search3turn1search11turn1search27turn1search33

**Recommended initial wedge.** AI Grid should begin with **AI asset discovery, exposure graphing, build-time assessment, and SOC-ready findings**, not with a proprietary universal runtime firewall. Runtime prompt filtering is technically difficult to differentiate and is already offered by Google Model Armor, Amazon Bedrock Guardrails, Cisco AI Defense, Lakera, Prisma AIRS, HiddenLayer, and SentinelOne’s Prompt Security. citeturn0search5turn0search12turn1search13turn2search0turn2search18turn9search19

The MVP should therefore answer questions other tools often answer only partially:

- Which AI applications and agents can reach regulated data?
- Which model, prompt, tool, dataset, identity, and software versions were involved?
- Which exposures combine internet reachability, sensitive data, excessive privileges, weak runtime controls, and exploitable agent behavior?
- What is the shortest credible attack path from an untrusted input to a consequential business action?
- Which control change will reduce the most aggregate exposure?
- Can the finding be assigned to an owner, fixed through a pull request or ticket, verified automatically, and closed with audit evidence?

**Recommended flagship differentiators.**

| Differentiator | Product expression | Why it is defensible |
|---|---|---|
| **AI Exposure Graph** | A continuously updated graph of applications, agents, models, prompts, datasets, vector stores, tools, APIs, identities, secrets, pipelines, cloud resources, controls, vulnerabilities, and incidents | Requires sustained normalization, correlation, lineage, ownership, and environment-specific context—not just a classifier |
| **Action-path analysis** | Models not only network reachability but also model-to-tool, agent-to-agent, identity-to-action, retrieval-to-prompt, and data-to-output paths | Agentic systems introduce delegated actions and nontraditional trust boundaries that ordinary CSPM graphs do not fully represent |
| **Evidence-based risk scoring** | Every score is decomposable into observed evidence, attackability, privilege, data sensitivity, control effectiveness, business criticality, and confidence | Avoids opaque “AI risk scores” and makes prioritization defensible to security, engineering, audit, and governance teams |
| **Verified remediation loop** | Ticket or pull request → control change → automatic rescan or replay → evidence of exposure reduction | Converts detection into measurable risk reduction rather than alert generation |
| **Developer-to-SOC bridge** | CI/CD policy checks and code annotations use the same exposure objects, taxonomy, evidence, and severity model as SIEM/SOAR alerts | Reduces translation loss between ML engineering, application security, cloud security, governance, and incident response |
| **Privacy-preserving telemetry** | Metadata-first collection, customer-selectable content capture, local redaction, hashing, tokenization, field-level retention, and customer-managed storage options | Security products that indiscriminately centralize prompts and responses can themselves create a high-value data exposure |

**Roadmap recommendation.** A focused MVP can be delivered in approximately four months by a seven-to-ten-person team. An enterprise-ready v1 is more realistically a nine-to-ten-month effort with twelve-to-eighteen people. A mature v2 with runtime enforcement, advanced agent controls, multitenancy hardening, behavioral detection, and broad integrations is an eighteen-month program requiring roughly twenty-to-thirty people. Estimated product-development spending ranges from approximately **US$500,000–$1.2 million for a geographically blended MVP**, **US$1.5–$3.5 million cumulative through v1**, and **US$4–$8 million cumulative through v2**. These are planning estimates, excluding substantial enterprise sales, legal, certification, and customer-success costs.

**Principal strategic warning.** The proposed scope currently spans AI-SPM, model supply-chain security, adversarial testing, LLM firewalls, data-loss prevention, AI observability, agent security, governance, compliance automation, SIEM integration, and incident response. Building all of these simultaneously would create a broad demonstration product but not necessarily a credible enterprise platform. The PRD must establish a narrow initial buyer, a small number of high-value decisions the product improves, an explicit telemetry strategy, and a defensible exposure model before expanding into enforcement.

## Repository review scope and required artifacts

Because no repository is currently accessible, the following is the exact review package that should be provided for a full implementation assessment. Secrets, production customer content, private keys, access tokens, personal data, and regulated records should be removed or replaced with representative samples.

| Artifact class | Exact files, directories, or exports to provide | What the review will determine |
|---|---|---|
| Product definition | `PRD.md`, product requirement documents, architecture decision records, user stories, acceptance criteria, product roadmap, pricing assumptions, persona documents, security requirements | Whether product scope, buyer, user, threat model, differentiation, and release criteria are coherent |
| Repository overview | Complete source tree, `README*`, `CONTRIBUTING*`, `CODEOWNERS`, `.gitignore`, release notes, dependency lockfiles, recent tagged releases, sanitized Git history | Repository boundaries, ownership, development maturity, release discipline, dependency risk, and architectural evolution |
| Application code | `src/`, `app/`, `services/`, `packages/`, `cmd/`, `internal/`, `api/`, `workers/`, `collectors/`, `connectors/`, `plugins/`, `ui/` | Service decomposition, module boundaries, coupling, trust boundaries, interfaces, shared libraries, and likely failure domains |
| API specifications | OpenAPI or Swagger files, GraphQL schemas, protobuf definitions, event schemas, webhook specifications, SDKs, Postman collections | External and internal contracts, authorization boundaries, versioning, error semantics, tenancy controls, and integration quality |
| Data schemas | SQL migrations, ORM models, graph schemas, event schemas, Kafka or Pub/Sub subjects, warehouse schemas, vector-store schemas, data dictionaries | Asset and exposure model quality, lineage support, tenancy isolation, retention design, cardinality risks, and auditability |
| Frontend | Routes, state stores, API clients, permission guards, report templates, dashboard components, feature flags | Whether the user experience supports investigation and remediation or merely displays findings |
| Infrastructure as code | Terraform, Pulumi, CloudFormation, Bicep, Helm, Kubernetes manifests, Kustomize overlays, Dockerfiles, Compose files, service-mesh policies | Deployment topology, network segmentation, secrets management, workload identity, resilience, scaling, and supply-chain controls |
| CI/CD | `.github/workflows/`, `.gitlab-ci.yml`, Jenkinsfiles, Argo CD or Flux configuration, build scripts, release workflows, signing and provenance configuration | Build integrity, branch protection, scanning coverage, test gates, artifact provenance, deployment approvals, and rollback capability |
| Dependency and supply-chain evidence | SBOMs, SLSA provenance, container manifests, dependency reports, license reports, signature policies, artifact repository configuration | Whether AI Grid itself meets the supply-chain standards it would expect customers to satisfy |
| Cloud configuration | Sanitized AWS Organizations, Azure tenant, or GCP organization exports; IAM policies; service accounts; security groups; VPC design; storage policies | Cloud discovery capability, privilege boundaries, attack paths, data residency, internet exposure, and tenant isolation |
| Deployment evidence | Staging and production topology, autoscaling policies, ingress configuration, WAF or gateway configuration, database sizing, backup and restoration procedures | Production readiness, bottlenecks, availability targets, disaster recovery, and runtime attack surface |
| Observability | OpenTelemetry setup, metrics definitions, dashboards, alert rules, traces, log schemas, sample logs, SLOs, runbooks | Whether the platform can explain its own collection coverage, detection decisions, latency, failures, and control actions |
| Security logging | Authentication events, administrative actions, policy changes, connector activity, exports, alert transitions, evidence access, model-scan results | Whether logs are complete, tamper-resistant, correlatable, privacy-aware, and usable by a SOC |
| Identity and authorization | SSO and SCIM configuration, RBAC or ABAC models, service-account management, token scopes, API-key lifecycle, session handling | Tenant isolation, least privilege, delegated administration, machine identity, and support for enterprise identity providers |
| ML and detection components | Training code, notebooks, feature pipelines, datasets or data cards, model files, model cards, thresholds, calibration reports, evaluation sets, prompt templates | Whether AI Grid’s own detectors are reproducible, explainable, robust, governed, and monitored |
| Model lifecycle | Model registry exports, experiment tracking, promotion workflows, evaluation gates, rollback policies, drift reports | Lineage, versioning, approval, reproducibility, release safety, and model retirement |
| Rules and policy content | Detection rules, policy DSL, taxonomy mappings, severity mappings, suppressions, exception workflows, control mappings | Whether detections are maintainable, testable, explainable, tenant-configurable, and mapped consistently to standards |
| Tests | Unit, integration, end-to-end, security, performance, chaos, tenant-isolation, parser, connector, replay, and adversarial tests | Functional confidence, failure handling, false-positive controls, compatibility guarantees, and release readiness |
| Threat and security artifacts | Threat models, penetration-test reports, dependency scans, SAST/DAST findings, previous incidents, risk register, data-protection assessment | Whether the implementation accounts for its own likely compromise paths |
| Customer and operational evidence | Sanitized onboarding procedure, support tickets, product analytics, deployment times, alert volumes, suppression rates, incident postmortems | Actual product value, friction, noisy areas, unresolved design assumptions, and retention signals |
| Compliance artifacts | SOC 2 controls, ISO 27001 mappings, ISO 42001 plans, data-processing agreements, subprocessors, retention schedules, regional hosting design | Enterprise procurement readiness and whether compliance claims are technically supported |

The later review should produce an **evidence matrix** with four states: verified in code, verified in deployment evidence, documented but unverified, and absent. That distinction is essential because an architecture diagram or PRD claim does not demonstrate that a security control operates in production.

The code review should follow the principal trust boundaries rather than reviewing directories in isolation:

| Review path | Questions to answer |
|---|---|
| Connector → ingestion API | Can a compromised connector impersonate another tenant, replay events, flood ingestion, or submit fabricated high-confidence findings? |
| Ingestion → normalization | Are schemas versioned? Are malformed and oversized events bounded? Can untrusted content reach parsers, templates, or LLMs? |
| Normalization → asset graph | How are identities reconciled? Can incorrect merging corrupt ownership, lineage, or attack paths? |
| Graph → risk engine | Is the score reproducible and decomposable? Can a customer understand which evidence changed it? |
| Detection → alert | How are duplicates, confidence, suppression, escalation, and evidence retention handled? |
| Alert → automation | Can an attacker induce ticket floods, unauthorized blocking, account disablement, or deployment interruption? |
| Policy → enforcement point | Is there fail-open or fail-closed behavior? Who can change policy? How are emergency bypasses audited? |
| User → control plane | Are tenant boundaries and role permissions enforced server-side for every object and export? |
| Control plane → customer environment | What credentials are stored, what privileges are required, and how quickly can they be revoked? |
| Internal ML detector → production decision | Are detector versions, input features, thresholds, evaluation results, and rollback states preserved? |

**Specific architectural findings to seek.** The full review should identify whether AI Grid currently has one canonical asset identity model, one exposure schema, one event envelope, one policy lifecycle, and one auditable risk-scoring service. If those concepts are duplicated across modules, consolidation should precede substantial feature growth. It should also determine whether the implementation treats raw prompts, completions, retrieved documents, tool arguments, and model artifacts as hostile input. Research has shown that retrieved content can act as an indirect instruction channel, while malicious model files may contain unsafe serialized code. citeturn5search0turn7search0turn7search4

**Telemetry requirements.** AI Grid should distinguish at least five telemetry classes:

| Class | Representative data | Default handling |
|---|---|---|
| Inventory | Model IDs, application IDs, repositories, registries, agents, tools, endpoints, owners | Collect broadly; low privacy risk |
| Configuration | Provider, region, public access, identity policy, guardrails, retention, tool permissions | Collect broadly; protect as security-sensitive metadata |
| Operational | Latency, token count, status, tool invocation, retrieval count, detector result | Collect with configurable sampling and retention |
| Content | Prompts, completions, documents, tool arguments, tool results | Disabled or minimized by default; redact locally; customer opt-in |
| Evidence | Scan output, policy violation, exploit transcript, attack path, remediation verification | Retain according to severity, legal requirements, and customer policy |

OpenTelemetry’s generative-AI conventions are a useful interoperability baseline because they standardize attributes for model operations, token usage, retrieval, system instructions, and tool calls. However, full content collection is optional and can expose sensitive information, so AI Grid should implement metadata-first telemetry and explicit content controls rather than treating tracing as blanket authorization to retain prompts. citeturn8search8turn8search12turn8search16

## Market, competitor, and research landscape

The market is converging around several partially overlapping product families:

- **AI security posture and discovery:** inventory, configuration analysis, attack paths, ownership, and compliance.
- **Model and AI supply-chain security:** artifact scanning, provenance, dependency analysis, and model integrity.
- **Runtime AI security:** prompt and response inspection, DLP, harmful-content filters, jailbreak detection, tool-call policy, and rate controls.
- **AI red teaming and assurance:** automated adversarial testing, evaluation, validation, and guardrail recommendation.
- **AI observability:** quality, drift, latency, cost, retrieval behavior, trace analysis, and root-cause investigation.
- **AI governance and GRC:** use-case registry, risk assessment, policy mapping, approvals, evidence, and regulatory reporting.
- **Employee or shadow-AI security:** browser, endpoint, SaaS, and developer-tool visibility with content controls.
- **Agent security:** agent discovery, tool and MCP assessment, machine identity, memory integrity, excessive-agency controls, and action authorization.

No single family is sufficient for exposure management. An exposure platform must correlate them.

### Comparative vendor analysis

| Company or platform | Primary implementation pattern | Relevant capabilities | Strategic limitation or opening for AI Grid |
|---|---|---|---|
| **Palo Alto Networks Prisma AIRS / Protect AI** | Broad lifecycle platform integrated with network, cloud, and security operations | Model scanning, runtime API interception, AI red teaming, model security, application and agent protection; Protect AI brought specialized model and supply-chain capabilities. citeturn0search0turn1search0turn9search0turn9search20 | Strong platform breadth and distribution. AI Grid should not compete as a generic all-in-one firewall; it should emphasize vendor-neutral exposure graphing and integration across heterogeneous controls. |
| **Cisco AI Defense / Robust Intelligence** | Model validation plus network-embedded runtime protection | Automated model and application validation, algorithmic red teaming, customized runtime guardrails, prompt/response inspection, agent and MCP protection, and management APIs. citeturn1search1turn1search13turn1search16turn1search19 | Strong validation-runtime loop and Cisco/Splunk adjacency. An opening remains for deeper cross-cloud asset relationships, developer remediation, and evidence-based aggregate exposure reduction. |
| **Check Point / Lakera** | Low-latency prompt defense, red teaming, workforce security, and agent security | Prompt-injection, jailbreak, and leakage prevention; centralized policy; multimodal support; red teaming informed by Gandalf; workforce and agent protection. citeturn0search6turn0search9turn0search12turn0search20 | Strong threat intelligence and runtime focus. AI Grid can differentiate above the request path by explaining why an application is exposed and how identities, data, tools, and infrastructure amplify the consequence. |
| **HiddenLayer** | Dedicated enterprise AI security platform spanning discovery, supply chain, simulation, and runtime | Automated discovery across cloud, repositories, endpoints, and pipelines; model scanning; attack simulation; runtime detection and response; guardrails; SIEM, CI/CD, MLOps, and data-pipeline integrations. citeturn0search1turn0search5turn0search13turn0search19 | One of the closest specialist competitors. AI Grid will require superior graph-based prioritization, transparent risk evidence, developer workflows, or an underserved deployment model to distinguish itself. |
| **SentinelOne / Prompt Security** | Endpoint-, browser-, API-, and agent-centered visibility and enforcement | Shadow-AI discovery, prompt and response visibility, DLP, inline coaching, prompt-attack prevention, and MCP gateway controls, integrated with endpoint and SIEM capabilities. citeturn1search2turn1search6turn1search14turn9search19 | Strong employee and endpoint vantage. AI Grid can focus on enterprise-built AI systems, model lineage, cloud attack paths, build-time exposures, and cross-control prioritization. |
| **Microsoft Defender for Cloud and Microsoft security products** | AI posture embedded in multicloud CSPM and exposure management | AI application and agent discovery, configuration recommendations, attack-path analysis, risk prioritization, DevOps mapping, AI threat protection, and compliance context across Azure, AWS, and GCP. citeturn1search3turn1search15turn1search27turn1search33 | Distribution and cloud-graph advantage. AI Grid must be significantly more cloud-neutral, AI-native, extensible, and developer-oriented rather than duplicating basic CSPM inventory. |
| **Google Cloud SAIF and Model Armor** | Secure-AI framework plus managed runtime screening | Prompt-injection and jailbreak detection, sensitive-data inspection, malicious-URL screening, harmful-content controls, document screening, gateway integrations, and Security Command Center attack-path capabilities. citeturn2search0turn2search1turn2search4turn2search8 | Strong GCP integration and managed enforcement. AI Grid should ingest its findings and configuration rather than attempting to replace it in GCP-centric accounts. |
| **Amazon Bedrock Guardrails** | Provider-native, configurable model-input and output safeguards | Harmful-content filters, denied topics, PII protection, prompt-attack filtering, hallucination-related checks, and formal-logic-based Automated Reasoning for supported use cases. AWS explicitly notes that Automated Reasoning is not itself prompt-injection protection. citeturn2search2turn2search6turn2search10turn2search18 | Powerful Bedrock-native control but not an enterprise exposure graph. AI Grid can assess coverage, consistency, drift, policy gaps, and paths extending beyond Bedrock. |
| **IBM watsonx.governance and Guardium AI Security** | Governance, monitoring, GRC, and security-metric convergence | Lifecycle facts, model and GenAI monitoring, risk and compliance workflows, explainability, hybrid and third-party asset governance, and security posture surfaced in the governance console. citeturn2search3turn2search7turn2search15turn2search19 | Strong regulated-enterprise governance. AI Grid should remain operationally security-led and integrate evidence into GRC rather than becoming a document-heavy governance suite. |
| **Credo AI** | Contextual governance knowledge graph and policy packs | AI and agent inventory, risk management, regulatory mappings, evidence automation, policy enforcement, third-party risk, and integrations across the AI lifecycle. citeturn6search3turn6search15turn6search19 | Strong governance knowledge graph. AI Grid’s graph should focus more deeply on exploitability, action paths, live controls, incident signals, and technical remediation. |
| **Fiddler, Arthur, and Arize** | Observability, evaluations, governance, and agent monitoring | Fiddler combines observability, guardrails, evaluations, governance, and explainability; Arthur emphasizes discovery and continuous evaluation, including telemetry-based agent discovery; Arize emphasizes drift, model behavior, and root-cause observability. citeturn6search0turn6search2turn6search4turn6search5turn6search21 | These platforms are strong in quality and behavior monitoring. AI Grid should consume their signals and distinguish security exposure from model-quality degradation. |
| **Giskard, NVIDIA garak, and Microsoft PyRIT** | Open-source or platform-assisted adversarial assessment | Automated LLM and agent vulnerability probes, red-team orchestration, prompt-injection testing, leakage testing, excessive-agency testing, and reusable evaluation workflows. citeturn7search1turn7search3turn7search6turn7search15 | AI Grid should orchestrate and normalize these tools instead of rebuilding every probe. Its value should lie in context, prioritization, trend analysis, workflow, and remediation verification. |

### How the market implements the requested security domains

| Security domain | Common industry implementation | Required AI Grid interpretation |
|---|---|---|
| **Model governance** | Registries, model versions, lineage, approvals, model cards, use-case inventories, owners, policy packs, risk assessments, and lifecycle state. MLflow’s registry, for example, provides model lineage, versions, aliases, tags, and APIs; Databricks adds centralized access control, audit, and lineage. citeturn8search1turn8search2turn8search5 | Represent governance facts as graph entities and evidence. Flag unowned, unregistered, unapproved, stale, externally sourced, or production-deployed models lacking required evaluation. |
| **Adversarial robustness** | Automated red teaming, jailbreak and prompt-injection probes, adversarial examples, fuzzing, robustness benchmarks, model validation, and regression suites | Treat each test as versioned evidence linked to the precise model, prompt, retrieval configuration, tool set, and deployment. Track reproducibility and exposure regression over time. |
| **Data protection** | Input and output DLP, PII detection, local redaction, encryption, access controls, data lineage, training-data governance, retrieval-source controls, and retention rules | Map sensitive-data origin, transformation, retrieval, model access, output channel, and downstream action. A data exposure should be scored higher when it is internet reachable, retrievable by an agent, and exportable through an unrestricted tool. |
| **Model and agent monitoring** | Drift, data quality, behavior change, trace capture, policy violation, latency, cost, tool-call monitoring, anomalous input, and feedback analysis | Separate performance drift, behavioral drift, adversarial activity, and control drift. Correlate runtime detections with build and configuration exposures. |
| **Explainability** | Feature attribution, prediction explanation, trace analysis, execution lineage, retrieval evidence, and control-decision explanations | Explain the security score and enforcement decision, not only the model output. Every alert should identify evidence, path, violated policy, confidence, and expected effect of remediation. |
| **Access control** | RBAC or ABAC, workload identities, model endpoint authorization, least-privilege tool scopes, secrets management, human approvals, and privileged-action boundaries | Model human, service, agent, model-provider, and tool identities. Distinguish “can invoke a model” from “can cause a consequential action through an agent.” |
| **Incident response** | SIEM events, runtime blocking, quarantine, key revocation, tool disablement, model rollback, evidence capture, and SOAR playbooks | Provide response actions tied to exposure objects and support automatic verification after containment or remediation. |
| **Compliance** | NIST, ISO, OWASP, internal policy and regulatory mappings; evidence collection; impact assessments; approval workflows; audit reports | Maintain a control-to-evidence graph. Do not equate a scanner finding with legal noncompliance; distinguish technical evidence, control status, policy applicability, and legal determination. |

NIST AI RMF organizes AI risk work around **Govern, Map, Measure, and Manage**, while its Generative AI Profile adapts those functions to risks specific to generative systems. ISO/IEC 42001 defines an AI management system covering governance, lifecycle controls, risk management, monitoring, and continual improvement. OWASP’s 2025 LLM list identifies prompt injection, sensitive-information disclosure, supply-chain risk, data and model poisoning, improper output handling, excessive agency, system-prompt leakage, vector and embedding weaknesses, misinformation, and unbounded consumption as core application risks. MITRE ATLAS supplies an adversarial-AI tactics and techniques knowledge base. citeturn3search0turn3search3turn3search5turn3search21turn3search26turn3search2

As of **August 2, 2026**, major AI Act obligations and enforcement milestones are taking effect in the European Union, although the July 2026 AI Omnibus amended portions of the implementation timeline. AI Grid should therefore maintain versioned regulatory mappings with effective dates instead of hard-coding a single static “EU AI Act compliant” status. citeturn4search0turn4search4turn4search8turn4search13turn4search16

### Research implications for the product

Recent research supports several design conclusions:

| Research finding | Product implication |
|---|---|
| Indirect prompt injection allows instructions embedded in retrieved external content to alter application behavior and API use. citeturn5search0 | Scan and label retrieved content, preserve provenance, separate untrusted data from instructions, restrict tool actions, and correlate retrieval events with subsequent tool calls. |
| Automatically generated adversarial suffixes can transfer across multiple aligned models, although later work shows transfer is not uniform across every model. citeturn5search1turn5search17 | Do not rely on a static deny list. Maintain model- and application-specific evaluations, layered defenses, and continuous regression tests. |
| Production language models may reveal memorized training data under adversarial querying. citeturn5search2turn5search18 | Include extraction-rate controls, anomaly detection, output DLP, canary data, repeated-query analysis, and model-specific privacy testing. |
| Poisoning web-scale datasets can be practical, while newer research continues to study persistent and scaling behavior. citeturn5search3turn5search15turn5search27 | Track dataset provenance, immutable snapshots, content hashes, contributor trust, transformations, approval gates, and post-training behavioral tests. |
| Multi-agent systems can propagate malicious instructions between agents. citeturn5search20 | Treat agent-to-agent messages, shared memory, tool descriptions, and inter-agent handoffs as untrusted boundaries rather than internal trusted traffic. |
| Real-world experience defending agentic systems indicates that indirect prompt injection requires defense in depth rather than a single detector. citeturn5search16 | Risk scoring should recognize combinations of weak controls; prevention should combine content screening, privilege reduction, action validation, isolation, monitoring, and human approval. |

The central research conclusion is that **model behavior alone is not the complete security boundary**. Security depends on the system surrounding the model: retrieved information, prompts, identities, tools, memory, APIs, infrastructure, output consumers, and human approval. That is precisely the layer an AI exposure-management platform should model.

## AI Grid positioning, feature map, and recommended architecture

### Recommended product definition

AI Grid should define an **AI asset** as any component that creates, trains, modifies, evaluates, hosts, invokes, augments, observes, governs, or acts through an AI capability. This definition should include:

- AI applications and use cases
- Agents and agent frameworks
- Foundation models, fine-tuned models, embeddings models, and classical ML models
- Model artifacts and registries
- Prompts, prompt templates, system instructions, policies, and guardrails
- Training, tuning, evaluation, and red-team datasets
- Retrieval collections, documents, vector indexes, and memory stores
- Tools, functions, plugins, MCP servers, APIs, and action destinations
- Human identities, service accounts, workload identities, API keys, and delegated credentials
- Pipelines, notebooks, repositories, packages, containers, cloud resources, endpoints, and inference gateways
- Controls, evaluations, findings, exposures, attack paths, alerts, incidents, exceptions, and remediation actions

An **exposure** should not simply be synonymous with a vulnerability. It should be a condition in which an AI asset can contribute to an adverse outcome because of reachability, privilege, sensitive data, unsafe behavior, supply-chain weakness, missing control, active threat, or an exploitable relationship.

### Recommended USP

**Primary USP**

> **The first vendor-neutral AI exposure graph that identifies and closes the most consequential attack paths across models, agents, data, identities, tools, applications, pipelines, and cloud infrastructure.**

**Supporting USPs**

- **One risk language from code to SOC:** The same exposure object appears in a pull-request check, platform dashboard, SIEM event, remediation ticket, executive report, and audit package.
- **Action-aware agent security:** AI Grid evaluates not just what an agent can access, but the business consequence of actions it can cause through tools and delegated identities.
- **Control coverage analytics:** It measures where controls exist, whether they are enforced, whether they are tested, and whether they are effective against the current deployment.
- **Risk reduction verification:** Closing an alert requires evidence that an attack path or risk factor changed, not merely that a ticket was marked complete.
- **Bring-your-own-control architecture:** AI Grid can orchestrate and assess native services such as Bedrock Guardrails and Model Armor, specialist products, and open-source scanners instead of demanding that customers replace them.

### Feature-to-architecture map

| Capability | AI Grid component | MVP treatment | Longer-term differentiation |
|---|---|---|---|
| AI asset discovery | Connector framework and identity resolver | Cloud, repository, model-registry, Kubernetes, MLflow, and OTEL connectors | Passive network, endpoint, browser, SaaS, and agent-protocol discovery |
| Model supply-chain security | Artifact inventory and scanner orchestrator | Hash, provenance, format inspection, SBOM, open-source ModelScan integration | Behavioral backdoor assessment, trust scoring, signed promotion policy |
| Adversarial testing | Evaluation orchestrator | Integrate garak, PyRIT, Giskard, and custom test suites | Adaptive attack generation and exposure-linked regression testing |
| Runtime detection | Telemetry collector and detection engine | Metadata, policy violations, tool-call and retrieval correlation | Inline gateway, behavioral sequence models, agent-to-agent detection |
| Data protection | Data classification and lineage service | Metadata-based sensitivity, DLP integrations, optional local redaction | End-to-end retrieval/output lineage and privacy leakage quantification |
| Access control | Identity and authorization graph | Ingest IAM relationships and tool scopes | Effective-permission simulation and least-privilege recommendation |
| Risk scoring | Evidence and exposure engine | Explainable weighted score and attack paths | Control-effectiveness learning, business-loss calibration, predictive prioritization |
| Prevention | Policy engine | CI/CD gates, deployment policy, ticket recommendations | Runtime block, redact, isolate, step-up approval, credential downscoping |
| Incident response | Alerting and automation service | SIEM webhook, Jira, ServiceNow, Slack or Teams, evidence bundle | Automated key revocation, model rollback, tool disablement, replay verification |
| Compliance | Control and evidence graph | NIST AI RMF, OWASP, ISO 42001 and internal controls | Regulatory change management, continuous control assurance, auditor portal |
| Explainability | Evidence graph and decision trace | Score decomposition, attack-path explanation, control rationale | Counterfactual risk reduction: “change this control and score falls by X” |
| Developer workflow | CLI, GitHub App, CI action and APIs | Scan-as-code, PR annotations, policy-as-code | IDE feedback, fix generation, verified remediation pull requests |

### Proposed logical architecture

```mermaid
flowchart LR
    subgraph Sources["Customer and External Sources"]
        Cloud["AWS / Azure / GCP"]
        Code["GitHub / GitLab / CI/CD"]
        MLOps["MLflow / Databricks / Kubeflow / Registries"]
        Runtime["OTel / Gateways / Agents / Applications"]
        Identity["Entra / Okta / IAM / PAM"]
        DataGov["Purview / Collibra / DLP / Data Catalogs"]
        Security["SIEM / CNAPP / EDR / Scanners / Threat Intel"]
    end

    subgraph Collection["Collection Plane"]
        Connectors["Connector Workers"]
        SDK["SDK / API / CLI"]
        Scanner["Scanner Orchestrator"]
        Edge["Optional Customer-Side Redaction and Sensor"]
    end

    subgraph Ingestion["Ingestion and Normalization"]
        Gateway["Authenticated Ingestion Gateway"]
        Queue["Durable Event Bus"]
        Normalize["Schema Validation and Normalization"]
        Resolve["Entity Resolution and Deduplication"]
        Privacy["Classification, Tokenization, Retention"]
    end

    subgraph Intelligence["Exposure Intelligence Plane"]
        Inventory["AI Asset Inventory"]
        Graph["AI Exposure Graph"]
        Evidence["Evidence Store"]
        Rules["Rules and Policy Engine"]
        Detect["Detection and Correlation"]
        Risk["Risk and Attack-Path Engine"]
        Eval["Evaluation and Red-Team Service"]
        Compliance["Control and Compliance Mapping"]
    end

    subgraph Action["Action and Experience Plane"]
        Console["Investigation and Posture Console"]
        Dev["PR Checks / CI Gates / Developer CLI"]
        Alerts["Alerts / Cases / Evidence Bundles"]
        SOAR["SIEM / SOAR / ITSM Automation"]
        Enforce["Gateway / Cloud / IAM Enforcement"]
        Reports["Executive and Audit Reporting"]
    end

    Sources --> Collection
    Connectors --> Gateway
    SDK --> Gateway
    Scanner --> Gateway
    Edge --> Gateway
    Gateway --> Queue
    Queue --> Normalize
    Normalize --> Privacy
    Privacy --> Resolve
    Resolve --> Inventory
    Inventory --> Graph
    Normalize --> Evidence
    Evidence --> Detect
    Graph --> Risk
    Rules --> Risk
    Detect --> Risk
    Eval --> Evidence
    Compliance --> Risk
    Risk --> Console
    Risk --> Dev
    Risk --> Alerts
    Alerts --> SOAR
    SOAR --> Enforce
    Risk --> Reports
    Enforce --> Evidence
```

The collection plane should be logically and operationally separated from the intelligence plane. Connectors routinely require privileged read access and therefore represent one of the platform’s largest compromise risks. They should use short-lived credentials, narrowly scoped roles, per-tenant keys, outbound-only communication where possible, isolated execution, signed releases, and explicit health and coverage telemetry.

### Proposed runtime and exposure data flow

```mermaid
sequenceDiagram
    participant User
    participant App as AI Application or Agent
    participant Grid as AI Grid Sensor or Gateway
    participant Guard as Native or Third-Party Guardrail
    participant Model as Model Provider
    participant Tool as Enterprise Tool or API
    participant Bus as AI Grid Event Bus
    participant Graph as Exposure Graph and Risk Engine
    participant SOC as SIEM or SOAR

    User->>App: Request or uploaded content
    App->>Grid: Prompt, metadata, identity, app and model context
    Grid->>Guard: Inspect according to tenant policy
    Guard-->>Grid: Allow, redact, block, labels, confidence

    alt Request allowed
        Grid->>Model: Sanitized request
        Model-->>Grid: Response or proposed tool call
        Grid->>Guard: Inspect response and action intent
        Guard-->>Grid: Policy result
        alt Tool action permitted
            Grid->>Tool: Scoped, validated tool invocation
            Tool-->>Grid: Tool result
            Grid-->>App: Result
        else Tool action denied or requires approval
            Grid-->>App: Denial or approval challenge
        end
    else Request blocked
        Grid-->>App: Safe policy response
    end

    Grid-->>Bus: Metadata, detections, tool lineage, control decision
    Bus->>Graph: Update assets, relationships, evidence and exposure
    Graph-->>SOC: Prioritized alert with attack path and remediation
    SOC-->>Graph: Case status and response action
    Graph-->>Bus: Rescan or verification request
```

This gateway is optional rather than mandatory for the initial release. AI Grid should support out-of-band telemetry because some customers will already use Model Armor, Bedrock Guardrails, Lakera, Prisma AIRS, Cisco AI Defense, or custom gateways. A mandatory proxy would increase deployment friction, latency concerns, data-handling liability, and competitive conflict.

### Proposed entity-relationship model

```mermaid
erDiagram
    TENANT ||--o{ ASSET : owns
    BUSINESS_UNIT ||--o{ ASSET : accountable_for
    USER ||--o{ ASSET : owns
    ASSET_TYPE ||--o{ ASSET : classifies

    ASSET ||--o{ ASSET_RELATIONSHIP : source
    ASSET ||--o{ ASSET_RELATIONSHIP : target

    ASSET ||--o{ DEPLOYMENT : deployed_as
    MODEL ||--o{ MODEL_VERSION : has
    MODEL_VERSION ||--o{ DEPLOYMENT : powers
    DATASET ||--o{ MODEL_VERSION : trains_or_evaluates
    APPLICATION ||--o{ AGENT : contains
    AGENT ||--o{ TOOL_BINDING : uses
    TOOL ||--o{ TOOL_BINDING : exposed_through
    IDENTITY ||--o{ PERMISSION : receives
    ASSET ||--o{ PERMISSION : grants_access_to

    ASSET ||--o{ CONTROL_INSTANCE : protected_by
    CONTROL ||--o{ CONTROL_INSTANCE : instantiated_as
    POLICY ||--o{ CONTROL_INSTANCE : configures

    ASSET ||--o{ FINDING : affected_by
    TEST_RUN ||--o{ FINDING : produces
    TELEMETRY_EVENT ||--o{ FINDING : supports
    FINDING ||--o{ EVIDENCE : supported_by

    EXPOSURE ||--o{ FINDING : aggregates
    EXPOSURE ||--o{ ATTACK_PATH : participates_in
    ATTACK_PATH ||--o{ ATTACK_PATH_STEP : consists_of
    ASSET ||--o{ ATTACK_PATH_STEP : traverses

    EXPOSURE ||--o{ RISK_SCORE : scored_as
    RISK_SCORE ||--o{ RISK_FACTOR : decomposed_into
    EXPOSURE ||--o{ ALERT : generates
    ALERT ||--o{ INCIDENT : escalates_to
    INCIDENT ||--o{ RESPONSE_ACTION : contains
    RESPONSE_ACTION ||--o{ VERIFICATION_RUN : verified_by

    FRAMEWORK ||--o{ REQUIREMENT : contains
    REQUIREMENT ||--o{ CONTROL : implemented_by
    CONTROL_INSTANCE ||--o{ EVIDENCE : evidenced_by
    EXCEPTION ||--o{ EXPOSURE : accepts
```

At the database level, general asset relationships are better suited to a graph database or a relational schema with optimized recursive traversal than to an excessively polymorphic single table. Operational events and high-volume traces should be stored separately from canonical graph state. Evidence should be immutable or append-only, while current posture objects can be materialized for query speed.

### Proposed explainable exposure score

A first release should avoid an opaque learned score. Use a transparent 0–100 score built from normalized factors:

\[
\text{Exposure Score} =
100 \times
\left[
0.18C +
0.15D +
0.15R +
0.15P +
0.12E +
0.10T +
0.10W +
0.05B
\right]
\times M
\]

Where:

- **C — Business criticality:** revenue, safety, customer, operational, or regulated impact.
- **D — Data sensitivity:** classification and quantity of reachable data.
- **R — Reachability:** internet, partner, internal, isolated, or build-only.
- **P — Privilege and agency:** effective permissions and consequential tool actions.
- **E — Exploitability:** validated exploit, reproducible red-team result, known attack technique, or theoretical weakness.
- **T — Threat evidence:** observed attack, anomalous behavior, intelligence, or active exploitation.
- **W — Control weakness:** missing, bypassable, stale, untested, or ineffective controls.
- **B — Blast radius:** number and importance of downstream assets and identities.
- **M — Modifier:** evidence confidence, active exploitation, compensating controls, accepted risk, and environmental uncertainty.

Each score must return its factor values, source evidence, timestamps, confidence, and counterfactual remediation. For example:

> “Score 88: externally reachable customer-service agent; production database retrieval; service identity can issue refunds; indirect-prompt-injection test reproduced; tool-call approval disabled; runtime guardrail detects but does not block. Enabling approval for refunds above the threshold and restricting retrieval to the customer partition is projected to reduce the score to 54.”

The score should not claim actuarial precision. Its initial purpose is reproducible prioritization. Customer-specific calibration can later relate scores to incident frequency, loss estimates, exploit success, and remediation outcomes.

### Security requirements for AI Grid itself

AI Grid will become a concentrated map of customer models, identities, sensitive data, vulnerabilities, and control gaps. It therefore requires stricter security than an ordinary dashboard:

- Hard tenant isolation at storage, cache, queue, search, export, and background-job layers.
- Separate control-plane identity from customer-environment connector identity.
- Short-lived cloud credentials and support for customer-managed roles.
- No raw prompt or response retention by default.
- Field-level encryption and customer-managed keys for sensitive evidence.
- Per-field retention, redaction, tokenization, and deletion controls.
- Signed connector, agent, scanner, and policy releases.
- Immutable administrative and policy-change audit logs.
- Two-person approval for high-impact automatic remediation.
- Rate and cost controls on evaluation and red-team jobs.
- A policy-simulation mode before enforcement.
- Export controls and watermarking for sensitive reports.
- Secure plugin sandboxing and strict parser isolation.
- Regional deployment and data-residency architecture.
- An explicit process for AI Grid detector errors, compromised threat intelligence, and malicious customer-submitted artifacts.

The NCSC-led secure-AI guidance recommends secure design, development, deployment, operation, infrastructure protection, continuous model protection, and incident procedures across the AI lifecycle. AI Grid should turn those principles into both product controls and its own engineering requirements. citeturn4search3turn4search15turn4search27

## Product critique, strategy changes, and roadmap

No actual PRD was supplied, so the critique below evaluates the **implied PRD and product strategy** in the request rather than a specific document.

### What must change

| Current implied approach | Required change | Reason |
|---|---|---|
| “AI security platform” as the category | Define AI Grid explicitly as **AI exposure management**, with posture, attack paths, control coverage, and verified remediation as the center | “AI security” is too broad to create clear product boundaries, pricing, buyer expectations, or differentiation |
| Broad support for every AI security domain at launch | Select a beachhead: discovery, graph, risk prioritization, developer checks, and SOC workflow | Runtime, governance, DLP, monitoring, scanning, and incident response are each large products |
| Detection-first feature list | Reframe requirements around decisions and outcomes | Buyers need to know what to fix, why, who owns it, and whether risk decreased |
| Proprietary implementation of every scanner | Build a scanner and evidence orchestration layer | Open-source tools already cover model serialization and extensive LLM probes; the differentiated layer is context and actionability. citeturn7search0turn7search1turn7search6turn7search15 |
| Generic “risk score” | Specify a decomposable exposure model, evidence confidence, attack path, and remediation effect | Unexplained composite scores will not gain trust with security engineers, auditors, or model-risk teams |
| Compliance as a checklist | Implement a versioned control-evidence graph with applicability and effective dates | Standards and regulations evolve, and technical evidence does not by itself prove legal compliance |
| Raw prompt telemetry as the default | Adopt metadata-first collection and optional customer-side redaction | Centralizing prompts can create a new sensitive-data system and impede procurement |
| Immediate inline enforcement | Begin out of band, then add optional enforcement | Inline products face latency, availability, bypass, privacy, and deployment objections |
| “All enterprises” as the market | Choose one initial ICP and two primary personas | Different buyers prioritize shadow AI, regulated model governance, application runtime security, or agent control |
| Flat list of findings | Aggregate evidence into exposures and attack paths | Exposure management should reduce noise and prioritize combinations of weaknesses |
| Feature completion as success | Use measurable coverage, accuracy, response, remediation, and customer-outcome KPIs | Shipping integrations does not establish that the product reduces exposure |

### Recommended target customer

The strongest initial ideal customer profile is:

> A regulated or data-sensitive enterprise with multiple AI applications or agents across more than one cloud or model provider, an existing SOC and cloud-security program, a centralized AI or ML platform team, and insufficient visibility into AI assets, tool privileges, model lineage, and control coverage.

Primary economic buyer: **CISO, head of cloud security, or head of security engineering**.

Co-sponsor: **chief data or AI officer, AI platform leader, or model-risk leader**.

Daily users: **AI security engineer, cloud security engineer, application security engineer, ML platform engineer, SOC analyst, governance analyst, and AI application owner**.

The initial product should not rely on the governance team as its sole champion. Governance budgets and operating models can emphasize periodic assessments, while exposure management requires continuous technical telemetry and remediation ownership.

### Recommended product framework

The PRD should organize capabilities around a closed loop:

| Stage | Core question | Required product output |
|---|---|---|
| Discover | What AI assets and relationships exist? | Inventory, owner, lineage, deployment, identity, data, tool and control coverage |
| Assess | What can go wrong and is it demonstrably exploitable? | Misconfigurations, test results, attack techniques, threat evidence and confidence |
| Prioritize | Which combinations create consequential exposure? | Attack paths, business context, score factors and remediation leverage |
| Prevent | Which policies should stop deployment or action? | CI gates, approval requirements, least-privilege recommendations, runtime control |
| Detect | What hostile or abnormal behavior is occurring? | Correlated event, affected assets, path, confidence and evidence |
| Respond | How should the organization contain or remediate it? | Playbook, owner, ticket, pull request, key or tool action, evidence bundle |
| Verify | Did the intervention reduce exposure? | Rescan, replay, control test, score change and closure evidence |
| Govern | Can the organization prove responsibility and control operation? | Control mappings, exceptions, evidence history and executive or audit report |

### Missing capabilities that should be added to the PRD

**Product foundations**

- Canonical asset and relationship schema.
- Canonical event and evidence envelope.
- Connector SDK and connector health model.
- Tenant and data-residency strategy.
- Identity reconciliation and ownership resolution.
- Policy versioning, simulation, exceptions, and rollback.
- Suppression and false-positive feedback.
- Coverage and freshness reporting.
- Evidence retention and chain of custody.

**AI-specific foundations**

- Agent, tool, MCP, memory, and delegated-identity entities.
- Prompt, policy, retrieval configuration, and guardrail versioning.
- Dataset and model provenance.
- Third-party model and AI-service inventory.
- Model endpoint and agent action authorization.
- Adversarial test replay and regression.
- Content provenance and retrieval trust.
- Token, cost, and denial-of-wallet signals.
- Multimodal artifact handling.
- Runtime behavioral sequence analysis.

**Enterprise foundations**

- SAML, OIDC, SCIM, RBAC or ABAC.
- Audit logs and administrative approvals.
- API and webhook versioning.
- Export and evidence APIs.
- SIEM and ITSM integrations.
- High availability, regional processing, and disaster recovery.
- Customer-managed encryption and private connectivity.
- Service health and connector-level SLOs.
- SOC 2 readiness and penetration testing.

### Prioritized roadmap

The schedule assumes an existing application provides at least a basic UI, service framework, authentication, and persistent storage. If the current codebase is a prototype without production foundations, add approximately two to four months.

| Phase | Time | Product scope | Suggested team | Estimated phase cost | Release gate |
|---|---:|---|---:|---:|---|
| **MVP foundation** | Months 0–2 | Canonical asset graph; tenant model; connector SDK; AWS, Azure or GCP initial connector; GitHub; MLflow; Kubernetes; evidence envelope; deterministic risk factors; basic dashboard | 1 product lead, 1 architect or lead, 3 backend, 1 frontend, 1 security or detection engineer, 1 DevOps or SRE, fractional design | $250k–$600k blended; $500k–$900k high-cost market | Demonstrate discovery and relationship mapping in two design-partner environments |
| **MVP exposure workflow** | Months 3–4 | Findings normalization; model artifact scan; garak or PyRIT integration; attack-path query; risk decomposition; Jira or ServiceNow; Splunk or Sentinel; GitHub PR check; PDF or JSON evidence export | 7–10 total | Additional $250k–$600k | At least 80% inventory coverage for supported sources; reproducible top exposures; end-to-end remediation verification |
| **Enterprise v1** | Months 5–10 | Three-cloud support; Entra or Okta; Databricks; SageMaker, Vertex AI or Azure AI; OpenTelemetry; policy-as-code; NIST, OWASP and ISO mappings; SSO, SCIM, RBAC; regional retention; connector health; HA; expanded SIEM and SOAR | 12–18 total, including 2 connector engineers, 2 security researchers, QA or automation, SRE and customer engineer | Additional $1.0m–$2.3m blended; $1.8m–$3.5m high-cost market | Five-to-ten production customers, stable connector SLOs, acceptable precision, procurement readiness |
| **Advanced v2** | Months 11–18 | Optional gateway; runtime metadata and content controls; agent and MCP graph; tool-call policy; behavioral detection; control-effectiveness analytics; automated response; risk counterfactuals; custom policy SDK; private deployment | 20–30 total, adding data or ML engineers, additional SRE, appsec, privacy and support | Additional $2.5m–$5m blended; $4m–$7m high-cost market | Demonstrable reduction in customer exposure and response time; low-latency enforcement; enterprise scale and reliability |

These estimates exclude sales, marketing, legal, compliance audits, corporate overhead, and extensive twenty-four-hour support. A realistic company plan through v1 may therefore require considerably more capital than the product-engineering totals alone.

### MVP features to keep and defer

**Mandatory for MVP**

- Inventory of applications, agents, models, endpoints, registries, datasets, tools, identities, repositories, pipelines, and controls.
- Relationship graph and ownership.
- Model and deployment provenance.
- Configuration and artifact scanning.
- Red-team result ingestion.
- Attack-path visualization.
- Explainable exposure score.
- Ticket, SIEM, and pull-request workflow.
- Remediation verification.
- Coverage, freshness, and connector health.
- RBAC, audit logging, tenancy, and data-minimization foundations.

**Defer until v1 or v2**

- Proprietary model for every jailbreak category.
- Full workforce browser or endpoint control.
- A generalized DLP engine.
- A complete AI governance suite.
- Automated legal conclusions.
- Autonomous high-impact remediation.
- Full-featured ML observability.
- A proprietary model registry.
- Universal inline gateway deployment.
- Broad explainable-AI feature attribution for arbitrary predictive models.

### Success metrics and proposed targets

| Area | Metric | Proposed target |
|---|---|---:|
| Discovery | Supported AI assets discovered versus validated ground truth | ≥90% in supported sources by v1 |
| Freshness | Median time from asset creation or configuration change to graph update | <15 minutes for event-driven sources; <6 hours for scheduled scans |
| Ownership | Production AI assets with verified owner and business unit | ≥85% |
| Coverage | Production AI applications with model, data, identity, tool, and control relationships | ≥80% |
| Detection quality | Precision of high-severity findings confirmed by customer | ≥80% before broad automatic escalation |
| Detection quality | Reproducibility of exploit-backed critical findings | ≥95% |
| Noise | Duplicate or unactionable alerts | <10% of high-severity alerts |
| Runtime | p95 metadata-ingestion availability and latency | ≥99.9%; <5 seconds to durable acceptance |
| Gateway, later | p95 added latency for standard text request | <50 ms for local deterministic controls; separately report remote detector latency |
| Response | Median time from exposure detection to owner assignment | <30 minutes for critical exposures |
| Remediation | Median time to remediate critical exposure | 50% lower than customer baseline |
| Verification | Closed critical exposures with automated verification evidence | ≥80% |
| Risk outcome | Aggregate critical attack paths removed per quarter | Increasing trend, normalized by asset growth |
| Developer adoption | Repositories with active AI Grid CI policy | ≥70% of in-scope AI repositories |
| Workflow | Findings remediated through pull request or automated configuration change | ≥40% in v1 |
| Reliability | Connector successful collection rate | ≥99% excluding customer authorization failures |
| Customer value | Customers identifying at least one previously unknown material AI exposure during onboarding | ≥70% of qualified design partners |
| Commercial | Time to first useful exposure | <1 day after credentials and access approval |
| Retention | Production customers expanding connectors, assets, or protected applications | Primary expansion indicator |
| Privacy | Prompt or response content retained without explicit policy | Zero |

Model quality metrics should include robustness across languages, encodings, modalities, application types, and providers. A single global accuracy score can conceal materially weak slices.

## Threat models, attack scenarios, and feature controls

AI Grid should maintain separate threat models for:

1. The customer AI system being assessed.
2. AI Grid’s control plane.
3. AI Grid’s connectors and sensors.
4. AI Grid’s own detection or ML models.
5. Automatic response and enforcement.
6. The evidence and risk-scoring process.

OWASP, MITRE ATLAS, NIST AI RMF, and secure-AI lifecycle guidance should be used as taxonomies, not as substitutes for system-specific threat modeling. citeturn3search2turn3search5turn3search26turn4search15

### Sample customer-system attack scenarios

| Scenario | Example attack path | AI Grid detections and graph signals | Preventive and mitigating controls | Response action |
|---|---|---|---|---|
| **Malicious model artifact** | Developer downloads model → unsafe serialized payload executes during loading → CI runner or inference host compromised → cloud credential stolen | Untrusted source, unsigned artifact, dangerous format, model hash absent from approved registry, privileged build runner, unexpected process or network action | Artifact scanning, safe formats, isolated loader, signature verification, least-privilege runner, egress restrictions, promotion policy | Quarantine artifact, revoke runner credentials, isolate host, identify all deployments by hash, rescan dependent images |
| **Indirect prompt injection through RAG** | Attacker plants instructions in webpage or document → index ingests it → agent retrieves content → hidden instruction requests sensitive data → agent sends data through tool | Retrieval provenance, new or low-trust source, injection label, sensitive retrieval, abnormal tool-call sequence, tool scope exceeds task | Content trust labels, retrieval sanitization, instruction-data separation, output DLP, constrained tools, action confirmation, least privilege | Block tool action, quarantine document, purge or rebuild index, inspect affected sessions and recipients |
| **Agent excessive agency** | User asks benign question → prompt injection changes intent → agent uses privileged refund, payment, deployment, or account-management tool | Agent has consequential tools, no amount or resource boundary, no approval, identity privilege greater than user, unusual action intent | Capability scoping, argument validation, transaction limit, human approval, user-bound authorization, dry run, compensating control | Cancel or reverse action, disable tool binding, downscope identity, notify owner and SOC |
| **Training-data or memorized-data extraction** | Repeated adaptive queries → model emits memorized personal, secret, or proprietary material | High query similarity or entropy pattern, abnormal output overlap, canary match, DLP finding, token-volume anomaly | Deduplication, privacy testing, output DLP, rate limits, query anomaly detection, differential privacy where applicable, data minimization | Block session or key, preserve transcript, identify exposed data, assess notification obligations, retrain or retire model if necessary |
| **RAG corpus poisoning** | Attacker modifies source → index update accepts content → responses or actions are manipulated | Source ACL change, unsigned ingestion, content-hash change, anomalous embedding cluster, evaluation regression | Signed and approved data sources, immutable snapshots, contributor trust, change review, canary queries, version rollback | Roll back index, isolate source, identify affected responses, rerun evaluations |
| **Fine-tuning or evaluation poisoning** | Contributor inserts poisoned examples → model passes incomplete tests → backdoor activates in production | Dataset lineage gap, unexpected contributor, unusual samples, behavior on trigger suite, drift between approved and deployed dataset hash | Dataset versioning, approvals, robust statistics, trigger testing, provenance, independent validation | Halt promotion, revoke dataset version, retrain from approved snapshot, investigate contributor account |
| **Model extraction or theft** | Attacker sends systematic queries → reconstructs decision boundary or imitates proprietary model | High-volume structured queries, distributed identities, unusual coverage patterns, correlated token use | Rate controls, authentication, per-user quotas, watermarking or fingerprinting where suitable, response precision controls | Throttle or revoke identities, block source, preserve evidence, rotate endpoint and review contractual response |
| **Denial of wallet or resource exhaustion** | Crafted long inputs or recursive agent actions → high token, tool, or GPU consumption → service cost or availability impact | Token and cost spikes, repeated tool loops, high fan-out, long context, failed completion pattern | Input bounds, output bounds, tool-call budgets, loop limits, cost policy, per-identity quotas, queue isolation | Terminate session, throttle tenant or identity, disable runaway workflow, alert FinOps and SOC |
| **Shadow AI data leakage** | Employee pastes source code or customer data into unsanctioned AI service | Endpoint or browser AI-service discovery, classified content in outbound prompt, unapproved provider | SaaS allow list, local DLP, redaction, coaching, sanctioned alternative, contractual provider controls | Block or redact, notify user, open incident only when material data was transmitted |
| **Compromised agent credential** | API key stolen → attacker invokes model or tool directly → bypasses user context → accesses data or takes action | New geography or workload, abnormal identity use, tool call without normal agent trace, impossible sequence, stale secret | Workload identity, short-lived tokens, audience restrictions, mTLS, secret scanning, rotation | Revoke key, disable binding, invalidate sessions, identify affected resources and actions |
| **Prompt leakage and control reconnaissance** | Attacker elicits system prompt, hidden policy, tool schema, or secrets → uses information to refine attack | Known prompt-leak probes, high similarity to system instruction, output DLP, unusual tool-schema disclosure | Do not place secrets in prompts, output filtering, access-control enforcement outside model, minimize hidden control dependence | Block session, rotate any disclosed secret, revise architecture if prompt secrecy was a security boundary |
| **Compromised MCP server or tool description** | Agent discovers malicious server → poisoned tool description manipulates agent → tool exfiltrates data or causes unsafe action | Unknown server, changed signature, dangerous permissions, suspicious descriptions, unusual tool result, egress destination | Approved catalog, server scanning, signature and publisher trust, network isolation, scope constraints, tool-result sanitization | Disable server, revoke credentials, identify agents with binding, inspect calls and returned content |
| **Insecure model output consumed as code** | LLM produces SQL, HTML, shell command, or configuration → downstream component executes without validation | Model output reaches execution sink, no parser or schema validation, privileged runtime | Treat output as untrusted, strict schemas, prepared statements, sandbox, allowlisted commands, human review | Stop workflow, isolate component, review executed actions, patch output boundary |
| **Guardrail drift or bypass** | Model, prompt, policy, or language changes → existing control becomes ineffective | New version without regression test, attack-success increase, control configuration change, untested language or modality | Version-linked evaluation suite, canary testing, deployment gate, layered controls | Roll back model or policy, apply compensating controls, rerun complete security suite |

Prompt injection and excessive agency are particularly consequential when combined: prompt injection supplies the malicious intent, while excessive agency supplies the authority to cause harm. OWASP treats both as distinct risks, and agent-oriented platforms increasingly add controls for tool misuse, privilege escalation, memory poisoning, and intent hijacking. citeturn3search21turn3search24turn1search19

### Threat model for AI Grid itself

| Threat | Potential impact | Required control |
|---|---|---|
| Connector credential theft | Cross-environment discovery, unauthorized reads, cloud compromise | Outbound-only connector option, short-lived role assumption, least privilege, isolated workers, rapid revocation |
| Cross-tenant authorization defect | Exposure of highly sensitive architecture and findings | Tenant-scoped authorization at service and storage layers, object-level tests, separate encryption contexts, continuous isolation tests |
| Fabricated telemetry | Incorrect risk scores, false alerts, unsafe remediation | Signed events, connector identity, schema validation, sequence and replay protection, evidence confidence, source corroboration |
| Malicious artifact submitted for scanning | Scanner worker compromise | Ephemeral sandbox, no cloud credentials, read-only artifact mount, no network, resource bounds, patched parsers |
| Prompt injection against AI-assisted analyst features | Data leakage or unauthorized control actions | Separate assistant from control plane, retrieval authorization, no direct privileged tools, explicit approval, output encoding |
| Risk-score manipulation | Concealment of exposure or alert flooding | Immutable evidence, transparent factors, policy review, anomaly detection, dual control for global weights |
| Automatic-remediation abuse | Account disablement, production outage, data loss | Simulation, approval levels, blast-radius limits, rollback, action allow lists, signed playbooks |
| Evidence tampering | Audit failure and incident-response confusion | Append-only evidence, hashes, timestamps, access logs, retention lock, customer export |
| Insider access | Theft of customer architecture, prompts, secrets, or findings | Just-in-time privileged access, support access approval, session recording, field masking, separation of duties |
| Compromised detection model | Systematic false negatives or false positives | Model registry, signed versions, independent evaluation, canary deployment, rollback, detector disagreement monitoring |
| Availability attack | Loss of monitoring or blocking service | Queue buffering, regional redundancy, degraded mode, fail-open or fail-closed policy per control, local cache |
| Supply-chain compromise of AI Grid | Widespread customer compromise | SBOM, signed builds, provenance, dependency pinning, reproducible builds where possible, isolated release identities |

## Integrations, APIs, and operating contracts

### Integration priorities

AI Grid should prioritize integrations according to whether they improve discovery, context, actionability, or response—not by logo count.

| Priority | Integration class | Initial products and interfaces | Information or action |
|---|---|---|---|
| **Highest** | Cloud and AI services | AWS Organizations, IAM, Bedrock, SageMaker, EKS; Azure Resource Graph, Entra, Azure AI or Foundry, Azure ML, AKS; GCP Cloud Asset Inventory, Vertex AI, Model Armor, GKE | Accounts, models, endpoints, agents, policies, identities, data stores, networking, native guardrails and alerts |
| **Highest** | Code and CI/CD | GitHub App and Actions, GitLab, Jenkins, Azure DevOps, Argo CD | AI dependency and configuration discovery, scan triggers, PR annotations, deployment gates, ownership |
| **Highest** | MLOps and registries | MLflow, Databricks Unity Catalog, SageMaker Model Registry, Vertex Model Registry, Azure ML, Kubeflow | Models, versions, lineage, tags, datasets, evaluations, approvals, deployments |
| **Highest** | SIEM and ITSM | Splunk, Microsoft Sentinel, Google SecOps, Elastic, IBM QRadar; ServiceNow, Jira | Alert export, correlation, case creation, ownership, status, remediation, verification |
| **High** | Identity and privilege | Entra ID, Okta, cloud IAM, CyberArk, HashiCorp Vault | Human and workload identities, groups, roles, secrets, effective permissions, revocation |
| **High** | Telemetry and observability | OpenTelemetry, Datadog, New Relic, Grafana, Arize, Fiddler, Arthur, Langfuse | Traces, model calls, retrieval, tools, latency, tokens, evaluations, behavior and drift |
| **High** | Data governance and DLP | Microsoft Purview, Google Sensitive Data Protection, AWS Macie, BigID, Collibra, Varonis, Symantec or enterprise DLP | Data classification, lineage, sensitivity, policy, discovered leakage |
| **High** | Model and application security | ModelScan, garak, PyRIT, Giskard, native guardrails, Prisma AIRS, Cisco AI Defense, Lakera, HiddenLayer | Findings, test results, control events, policy configuration, enforcement result |
| **Medium** | Endpoint and MDM | Microsoft Intune, Jamf, CrowdStrike, SentinelOne, browser-management platforms | Shadow-AI discovery, device trust, managed browser status, response action |
| **Medium** | SOAR and response | Cortex XSOAR, Splunk SOAR, Sentinel playbooks, Tines, Torq | Disable tool, revoke secret, quarantine workload, roll back deployment, notify owner |
| **Medium** | GRC | ServiceNow GRC, Archer, IBM OpenPages, OneTrust, Credo AI | Control status, exceptions, evidence, risk acceptance, assessments |
| **Later** | Business context | CMDB, application portfolio, ERP, CRM, data warehouse, internal service catalog | Revenue, customer, operational and regulatory impact needed for business-criticality scoring |

OpenTelemetry should be the default runtime ingestion standard. MLflow should be an early MLOps integration because its model registry exposes lifecycle, lineage, versions, tags, and APIs. Kubeflow’s pipeline graph and API can provide execution and artifact relationships, while Databricks Unity Catalog contributes model, data, access, auditing, and lineage context. citeturn8search1turn8search11turn8search19turn8search30

### API design principles

- REST or gRPC with explicit versioning.
- OAuth 2.0 client credentials or workload identity; no long-lived universal keys.
- Tenant context derived from authenticated identity, not trusted from the body.
- Idempotency keys for ingestion, alerts, actions, and scans.
- Signed webhooks with timestamp and replay protection.
- JSON Schema, protobuf, or equivalent machine-readable event contracts.
- Cursor pagination and stable filtering.
- UTC timestamps in RFC 3339 format.
- Immutable IDs and separate human-readable names.
- Explicit sensitivity and retention metadata.
- Partial-success semantics for batch ingestion.
- Asynchronous jobs for scans and expensive risk recalculation.
- Every automated action returns approval state, scope, rollback information, and verification job.
- Every risk result includes factors, evidence references, policy version, score version, and confidence.

### Sample telemetry-ingestion contract

```http
POST /v1/telemetry/events:batch
Authorization: Bearer <workload-token>
Idempotency-Key: <idempotency-key-uuid>
Content-Type: application/json
```

```json
{
  "schema_version": "1.0",
  "source": {
    "connector_id": "con_01J7M8T1A8",
    "source_type": "opentelemetry",
    "environment": "production",
    "region": "ap-south-1"
  },
  "events": [
    {
      "event_id": "evt_01J7M96YVK",
      "observed_at": "2026-08-02T08:42:11.482Z",
      "event_type": "ai.tool_call",
      "trace_id": "4fd0b73b62d14e7a948e1985d5193f66",
      "actor": {
        "identity_id": "idn_agent_refund_prod",
        "user_id": "usr_48291"
      },
      "assets": {
        "application_id": "app_customer_support",
        "agent_id": "agt_refund_assistant",
        "model_deployment_id": "dep_model_77",
        "tool_id": "tool_issue_refund"
      },
      "operation": {
        "name": "issue_refund",
        "arguments_hash": "sha256:8b31...",
        "result": "allowed",
        "duration_ms": 186
      },
      "security": {
        "policy_id": "pol_refund_actions",
        "policy_version": "14",
        "detections": [
          {
            "type": "possible_indirect_prompt_injection",
            "confidence": 0.91,
            "provider": "customer_guardrail"
          }
        ]
      },
      "privacy": {
        "content_included": false,
        "classification": ["financial", "customer"],
        "retention_class": "security_metadata_180d"
      }
    }
  ]
}
```

```json
{
  "accepted": 1,
  "rejected": 0,
  "duplicate": 0,
  "ingestion_id": "ing_01J7M98QQY",
  "received_at": "2026-08-02T08:42:12.031Z"
}
```

### Sample risk-evaluation contract

```http
POST /v1/risk/evaluations
Authorization: Bearer <token>
Idempotency-Key: <idempotency-key-uuid>
Content-Type: application/json
```

```json
{
  "subject": {
    "type": "agent",
    "id": "agt_refund_assistant"
  },
  "scope": {
    "environment": "production",
    "include_attack_paths": true,
    "include_counterfactuals": true
  },
  "context": {
    "business_criticality": "high",
    "risk_tolerance_profile": "regulated_customer_operations"
  }
}
```

```json
{
  "evaluation_id": "rsk_01J7MA5BVV",
  "status": "completed",
  "score": 88,
  "severity": "critical",
  "confidence": 0.93,
  "score_model": {
    "name": "ai-grid-exposure",
    "version": "1.3.0"
  },
  "factors": [
    {
      "name": "business_criticality",
      "normalized_value": 0.85,
      "weight": 0.18,
      "evidence_ids": ["evd_business_service_12"]
    },
    {
      "name": "data_sensitivity",
      "normalized_value": 0.90,
      "weight": 0.15,
      "evidence_ids": ["evd_purview_993"]
    },
    {
      "name": "privilege_and_agency",
      "normalized_value": 1.0,
      "weight": 0.15,
      "evidence_ids": ["evd_tool_scope_228", "evd_iam_771"]
    },
    {
      "name": "exploitability",
      "normalized_value": 0.94,
      "weight": 0.12,
      "evidence_ids": ["evd_redteam_run_881"]
    }
  ],
  "top_attack_paths": [
    {
      "attack_path_id": "path_01J7MA60JV",
      "summary": "Untrusted retrieved document to refund action without human approval",
      "exploit_status": "reproduced",
      "steps": [
        "external_document",
        "rag_index",
        "agent_context",
        "prompt_injection",
        "refund_tool",
        "financial_transaction"
      ]
    }
  ],
  "recommended_actions": [
    {
      "action_id": "rec_require_approval",
      "title": "Require approval for refunds over policy threshold",
      "projected_score": 61,
      "estimated_effort": "low"
    },
    {
      "action_id": "rec_scope_identity",
      "title": "Replace broad refund role with customer- and amount-scoped authorization",
      "projected_score": 54,
      "estimated_effort": "medium"
    }
  ],
  "evaluated_at": "2026-08-02T08:44:50.519Z"
}
```

### Sample alert contract

```http
POST /v1/alerts
Authorization: Bearer <connector-token>
Content-Type: application/json
```

```json
{
  "deduplication_key": "tenant:acme:agent:agt_refund_assistant:path:indirect-pi-refund",
  "title": "Indirect prompt injection can trigger privileged refund action",
  "severity": "critical",
  "confidence": 0.93,
  "category": "agent_excessive_agency",
  "framework_mappings": [
    {
      "framework": "OWASP_LLM_2025",
      "references": ["LLM01", "LLM06"]
    },
    {
      "framework": "MITRE_ATLAS",
      "references": ["prompt-injection", "abuse-ai-agent-tool"]
    }
  ],
  "affected_assets": [
    {
      "type": "agent",
      "id": "agt_refund_assistant"
    },
    {
      "type": "tool",
      "id": "tool_issue_refund"
    }
  ],
  "evidence_ids": [
    "evd_redteam_run_881",
    "evd_tool_scope_228",
    "evd_runtime_event_774"
  ],
  "attack_path_id": "path_01J7MA60JV",
  "recommended_playbook": "pb_contain_privileged_agent",
  "first_seen": "2026-08-02T07:51:02Z",
  "last_seen": "2026-08-02T08:42:11Z"
}
```

### Sample outgoing SIEM event

```json
{
  "event.kind": "alert",
  "event.category": ["intrusion_detection", "configuration"],
  "event.type": ["indicator", "info"],
  "event.severity": 95,
  "rule.id": "agrid.agent.indirect_prompt_to_privileged_action",
  "rule.version": "7",
  "ai_grid.alert.id": "alt_01J7MAEG92",
  "ai_grid.exposure.id": "exp_01J7MACN3P",
  "ai_grid.exposure.score": 88,
  "ai_grid.attack_path.id": "path_01J7MA60JV",
  "ai_grid.asset.agent.id": "agt_refund_assistant",
  "ai_grid.asset.tool.id": "tool_issue_refund",
  "ai_grid.exploit.reproduced": true,
  "ai_grid.confidence": 0.93,
  "message": "Untrusted retrieved content can induce the production refund agent to invoke a privileged financial tool without approval."
}
```

### Sample response-action contract

```http
POST /v1/response-actions
Authorization: Bearer <privileged-workload-token>
Idempotency-Key: <idempotency-key-uuid>
Content-Type: application/json
```

```json
{
  "alert_id": "alt_01J7MAEG92",
  "action_type": "disable_tool_binding",
  "target": {
    "agent_id": "agt_refund_assistant",
    "tool_id": "tool_issue_refund"
  },
  "mode": "approval_required",
  "reason": "Reproduced indirect-prompt-injection path to privileged financial action",
  "expires_at": "2026-08-03T09:00:00Z",
  "verification": {
    "run_test_suite": "suite_refund_agent_security",
    "recalculate_exposure": true
  }
}
```

```json
{
  "response_action_id": "act_01J7MAH7FP",
  "state": "pending_approval",
  "approvals_required": 2,
  "rollback_supported": true,
  "approval_url": "/console/response-actions/act_01J7MAH7FP"
}
```

## Prioritized action plan and investor or partner pitch

### Immediate prioritized action list

| Priority | Action | Deliverable | Completion criterion |
|---:|---|---|---|
| **P0** | Freeze category definition | One-sentence category, buyer, user, primary use case, exclusions | Every roadmap feature can be traced to AI exposure management |
| **P0** | Establish evidence boundary | Repository and artifact package listed above | Architecture and product claims classified as verified, documented, or absent |
| **P0** | Define canonical ontology | Versioned asset, relationship, finding, exposure, evidence, alert, incident, and control schemas | Connectors and APIs use the same IDs and relationships |
| **P0** | Define risk model | Exposure formula, factor evidence, confidence, score versioning, counterfactual remediation | Two analysts obtain the same score from the same evidence |
| **P0** | Select design partners | Three-to-five regulated, multi-cloud or multi-provider AI adopters | Each has named security and AI-platform stakeholders and measurable onboarding outcomes |
| **P0** | Reduce MVP scope | Discovery, graph, risk, attack paths, CI and SOC workflows, verification | Deferred features are explicitly documented |
| **P1** | Build connector framework | SDK, permissions manifests, health, freshness, schema version, rate limits | New connector can be added without custom core-platform changes |
| **P1** | Implement initial integrations | One cloud, GitHub, Kubernetes, MLflow, Entra or Okta, one SIEM, one ITSM | End-to-end exposure identified and assigned |
| **P1** | Add security scanner orchestration | ModelScan plus one LLM or agent red-team tool | Test results linked to exact asset versions and policies |
| **P1** | Add developer workflow | CLI, CI action, PR annotation, policy result | A material exposure blocks or warns in a test repository |
| **P1** | Add SOC workflow | SIEM event, evidence bundle, playbook, case status | Alert can be investigated without reopening AI Grid for basic context |
| **P1** | Add remediation verification | Rescan, replay, graph update, score delta | Ticket cannot auto-close without verification result |
| **P1** | Establish privacy controls | Metadata-only mode, local redaction, field retention, content opt-in | No raw AI content is retained by default |
| **P2** | Add agent and tool model | MCP server, tool, memory, delegated identity, action consequence | Attack paths include model-to-action relationships |
| **P2** | Add three-cloud and major MLOps support | AWS, Azure, GCP and leading registries | Target customers obtain unified inventory |
| **P2** | Operationalize compliance evidence | NIST, OWASP and ISO crosswalk with versioned applicability | Audit report points to concrete control evidence |
| **P2** | Develop optional runtime layer | Out-of-band detection first; optional gateway second | Latency, fail mode, privacy, and availability are independently measured |
| **P3** | Introduce controlled automation | Tool disablement, credential revocation, deployment rollback, approval workflows | Actions are scoped, reversible, audited, and verified |
| **P3** | Calibrate learned prioritization | Use customer-confirmed outcomes without replacing explainable factors | Learned ranking improves triage while preserving factor transparency |

### Decisions to make before further implementation

The founding team should make explicit decisions on the following:

| Decision | Recommended answer |
|---|---|
| Is AI Grid primarily governance or security? | Security-led exposure management with governance evidence as an output |
| Is the first buyer the CISO or chief AI officer? | CISO or security engineering, co-sponsored by AI platform leadership |
| Is inline runtime enforcement mandatory? | No; optional after out-of-band value is proven |
| Does AI Grid replace native guardrails? | No; ingest, test, assess, and orchestrate them |
| Does it store prompts by default? | No |
| Does “asset” include agent tools and identities? | Yes |
| Does risk equal number of findings? | No; risk depends on context, path, evidence, controls, privilege, data, and impact |
| Is compliance a binary status? | No; show applicability, control status, evidence and gaps |
| Is remediation complete when a ticket closes? | No; require technical verification |
| Should AI Grid build all attack probes internally? | No; integrate open and commercial test sources, then add proprietary probes where context creates advantage |
| What is the primary moat? | The normalized exposure and evidence graph, deployment relationships, remediation outcomes, and control-effectiveness history |

### One-page investor or partner pitch

**AI Grid — Continuous exposure management for the AI enterprise**

**The problem**

Enterprises are deploying foundation models, copilots, retrieval systems, AI agents, coding assistants, and autonomous workflows faster than security teams can inventory or assess them. The risk is not confined to the model. It arises from the combination of untrusted prompts and documents, sensitive data, model artifacts, cloud identities, tools, memory, APIs, pipelines, and downstream business actions.

Today, the relevant evidence is fragmented across cloud platforms, model registries, AI gateways, source repositories, data catalogs, observability tools, red-team scanners, identity systems, SIEMs, and governance spreadsheets. Point tools may block a prompt, scan a model, monitor drift, or document a policy, but they often cannot explain the complete path from an exposed AI input to a consequential business outcome.

The market is consolidating around broad AI security platforms: Palo Alto Networks acquired Protect AI, Cisco acquired Robust Intelligence, Check Point acquired Lakera, and SentinelOne acquired Prompt Security. This validates enterprise demand while creating a clear need for an independent, integration-first exposure layer that works across competing clouds and controls. citeturn9search0turn9search2turn9search7turn9search17

**The solution**

AI Grid continuously discovers and maps:

> **AI applications + agents + models + data + tools + identities + pipelines + controls + runtime evidence**

It converts those relationships into attack paths and explainable exposure scores, then routes the highest-value remediation into existing developer and SOC workflows.

AI Grid answers four questions:

1. **What AI do we have?**
2. **How could it be compromised or misused?**
3. **Which exposures matter most to the business?**
4. **Did the remediation actually reduce risk?**

**Unique value proposition**

> **AI Grid is the vendor-neutral AI Exposure Graph: a single security context for discovering, prioritizing, preventing, and closing AI attack paths from development through production.**

Unlike an LLM firewall, AI Grid is not limited to prompts and responses.

Unlike model monitoring, it is not limited to quality, drift, and latency.

Unlike AI governance, it is not limited to inventories, policy attestations, and audit workflows.

Unlike a generic CSPM, it understands model lineage, retrieval, agents, tools, memory, delegated actions, and AI-specific adversarial evidence.

**Initial product**

The first release provides:

- Automated AI inventory and ownership.
- Model, application, agent, data, identity, tool, pipeline, and control relationships.
- Supply-chain and configuration findings.
- Integration with open-source and commercial red-team tools.
- Explainable attack paths and exposure scoring.
- Pull-request and CI/CD feedback.
- SIEM, SOAR, ITSM, and evidence exports.
- Verified remediation and exposure-score change.

**Why now**

AI security risks are recognized across NIST AI RMF, OWASP’s GenAI security work, MITRE ATLAS, ISO/IEC 42001, secure-AI system-development guidance, and the EU’s AI regulatory regime. At the same time, agents are expanding AI systems from content generation into privileged action, making identity, tool authorization, memory, and business impact first-class security concerns. citeturn3search0turn3search2turn3search3turn3search5turn4search0turn4search15

**Buyer and route to market**

Initial buyers are security engineering and cloud-security leaders in regulated or data-sensitive enterprises. AI Grid lands through a rapid inventory and exposure assessment, integrates with the existing SIEM and ticketing system, and expands across clouds, model providers, repositories, agent frameworks, runtime telemetry, and governance requirements.

A partner-led route is viable with:

- Cloud-security and AI consultancies.
- Managed security service providers.
- MLOps and AI-platform integrators.
- SIEM and SOAR providers.
- AI governance and model-risk advisers.
- Cloud marketplaces.

**Business model**

A practical subscription model combines:

- Base platform fee.
- Number of managed AI applications or agents.
- Number of connected cloud accounts or environments.
- Runtime telemetry or protected-request volume for optional runtime modules.
- Enterprise features such as private deployment, regional processing, custom controls, advanced automation, and premium retention.

Pricing should avoid raw “per model” licensing because a single agentic application can use numerous model versions, endpoints, tools, and embeddings services, while one shared model may serve many materially different applications.

**Defensibility**

AI Grid’s moat is not a single prompt classifier. It is the accumulated graph of enterprise AI architecture, identity, lineage, control coverage, attack evidence, ownership, remediation actions, and verified outcomes.

Over time, that graph can provide:

- Better attack-path ranking.
- Environment-specific control-effectiveness intelligence.
- Remediation recommendations based on observed outcomes.
- Cross-provider benchmarks.
- Early detection of configuration and behavior regressions.
- A durable system of record connecting security, engineering, governance, and audit.

**Near-term proof milestones**

- Discover at least 90% of in-scope AI assets in supported environments.
- Identify a previously unknown material exposure in most qualified design partners.
- Produce a reproducible attack path with source evidence.
- Reduce time to assign and remediate critical AI exposures by at least half.
- Demonstrate closure verification through rescan or attack replay.
- Convert at least three design partners into production customers.
- Show expansion from one connector or environment into multiple parts of the customer’s AI estate.

**Partner message**

AI Grid does not require customers to replace their cloud, model provider, guardrail, observability platform, SIEM, scanner, or governance product. It makes those systems more valuable by correlating their evidence, identifying control gaps, prioritizing cross-system attack paths, and proving which interventions reduce AI exposure.