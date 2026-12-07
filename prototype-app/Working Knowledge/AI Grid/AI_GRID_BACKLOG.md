# AI Grid backlog

Curated 30 November 2026 from the AI Grid research and planning documents in this folder (source map at the end), checked against the code on `main` at `af4b296e`. Planning document, not a release or enablement decision. Counts quoted from October documents (policy totals, migration heads) are historical: recheck before committing scope.

## Product thesis

Every source converges on the same position, so this backlog uses it as the filter for what goes in:

> **AI Grid is the evidence-backed exposure control plane for enterprise AI.** It discovers the AI systems a customer runs, compares them with what was approved, explains which gaps are real exposure, routes the fix to the accountable owner, and proves with fresh evidence that the gap closed.

Proof points to protect in every item:

1. **Evidence honesty** — unknown, stale, unsupported and untested never turn green.
2. **System attribution** — resources, identities, data, tools and models group into an owned AI system.
3. **Verified closure** — a ticket closing is not remediation; fresh reassessment is.
4. **Open ecosystem** — import evidence from guardrails, scanners, CIEM/DSPM and SIEM rather than rebuilding them.

Do not position or build as: AI firewall, inline prompt-injection blocker, "complete AI security platform", policy-count race, single opaque risk score, or "compliance out of the box".

## Already built — qualify, do not reschedule

| Area | What exists (code) | What it still lacks |
|---|---|---|
| Discovery | AWS Bedrock/AgentCore, Azure AI Foundry, Copilot Studio collectors; snapshots and facts (`AiSecurity*`, `*AiGridFactProducer`) | Independent reference population, coverage health, deletion/stale semantics per provider |
| Policy engine | Governed catalog, distribution, rollout, deprecation, R1/R2 certification (`AiGridPolicy*`, `AiGridValidationGovernanceService`) | A customer-qualified 5–8 control pack; precision evidence |
| Exposure | AI_POSTURE / AI_EXPOSURE canonical findings, exposure correlation, freshness demotion (`AiGridExposure*`) | Explainability in UI, breakpoint ranking |
| Ownership | Canonical ownership for AI artifacts and systems (tenant V89, V94); owner-team ticket routing (`TicketRoutingService`) | Release qualification (ownership is off by default, KMS wrapper open) |
| Workflow | Canonical findings, SLA, suppression, campaigns, ServiceNow/Jira tickets | Verified-closure rule specific to AI findings |
| AI-BOM | Declared resources, projection, reviewed deployment mappings, inherited vulnerabilities | Customer acceptance; AWS-058/AZR-060 still paused |
| Export | `GET /api/ai-security/artifacts-export` (CSV) | Not a control evidence pack |
| Runtime | Ingestion/evaluation code and 9 runtime packages | **Deliberately excluded**: `AiRuntimeScope` blocks it, enabling it fails startup |

## Backlog

Priority: **P0** — needed for a credible pilot; **P1** — pilot value after P0; **P2** — conditional, only with a named buyer and an evidence source.

### P0 — make the first outcome trustworthy

| ID | Item | Remaining work | Acceptance | Sources |
|---|---|---|---|---|
| AG-01 | **Fix AI findings correctness defects** | Recheck the October 12 reviews against current code: evaluator picks unpublished VALIDATED versions over the pinned distribution (16 policies); reassessment visits only the newest run; restored evidence doesn't resume paused SLA; exposure reassessment overrides suppression; merged exposures duplicate list rows. Also recheck the August R2 review blockers: correlation recomputes the full graph, demotion doesn't reconcile the existing finding's workflow, host-context trust/confidence, R2 certification cohort completeness. Fix any that remain, each with a regression test. | Each defect has a PostgreSQL regression test that fails before and passes after | reviews/AI_FINDINGS_*.md |
| AG-02 | **Close production-gate bypasses** | Prove the `devTestApproval` branch in `AiGridValidationGovernanceService` (line ~524) cannot approve policies for a customer production scope; confirm demo auto-publish stays `false` in deployed profiles (`RuntimeConfigurationValidator` already lists it) and demo seeding cannot reach a customer tenant. | Negative tests: dev/test approval and demo data cannot qualify a customer control | 1_ai-grid-prioritized-roadmap (Concrete production checks) |
| AG-03 | **Dependable discovery + coverage health (one provider)** | Pick AWS or Azure. Versioned reference-population manifest; independent enumeration (AWS CLI/SDK List/Get exports, or Azure Resource Graph); coverage = matched / independently enumerated; show unsupported, inaccessible, stale and failed scopes separately; "coverage unverified" when no reference exists. | ≥95% matched discovery against the reference over a 14-day window; permission failures never shrink the denominator | 1.1_Req1_PRD_Discovery-health, roadmap rank 1, Final Strategy Y1-03, known-limitations §1, §9 |
| AG-04 | **Coverage integrity states** | Every supported in-scope artifact ends in PASS, FAIL, NOT_APPLICABLE, UNKNOWN (with reason), STALE or NOT_ASSESSED — never silently omitted. Surface NO_DECISION for high-severity policies instead of hiding it. Label OWASP LLM01/04/05/09 controls as presence-only (config cannot prove efficacy). Add technology-registry maintenance checks so a misclassified or renamed technology cannot silently stop policies firing (AR-17). | Zero silent omissions in the reconciliation report; UI distinguishes each state | Deep-research report (Coverage integrity), known-limitations §3, §4, §8, §9, accuracy-improvement-requirements AR-17/AR-18 and §5 |
| AG-05 | **Qualified control pack (5–8 controls)** | Select from the existing GA catalog for the chosen provider; candidates: guardrail baseline gap, consequential tool privilege, MCP/sensitive-data exposure. Qualify positive, benign, missing, stale and permission-denied cases; answer keys and independent review. | Every control passes the 5 cases and the configured 95% Wilson-lower-bound precision gate | Roadmap rank 3, Gap-closure PRD CTL-01, harm-policy-metadata-matrix; candidate cells in Archive/AI Grid_Docs/…/designs/2026-08-01-coverage-matrix.md |
| AG-06 | **Verified closure for AI findings** | Reuse canonical owner, ticket routing, SLA. Add: external ticket state ≠ resolution; resolution requires a fresh complete reassessment (record scan, policy version, changed evidence); failed/stale reassessment = verification blocked; reintroduced fault reopens with history; retries don't duplicate. | Demo: issue → owner → change → fresh reassessment → verified; ticket closure alone leaves "verification pending" | Roadmap rank 4, PRD FIX-01, deep-research (Verified Exposure Closure) |
| AG-07 | **Explainable exposure** | On finding/exposure detail: affected version, relationship path, evidence source/time, configured vs reachable vs validated, missing steps, the specific change that breaks the path. Priority shows factors and unknowns, not one score. | A reviewer traces 3 scenarios to facts; expiring a required fact removes "validated" | PRD EXP-01, Product Review Framework (explainable exposure score) |
| AG-08 | **Repeatable demo** | One provider, compact estate, 3 scenarios built on AG-05 controls; record-level labels (observed / declared / seeded / preview); tenant-scoped reset script. | Two recorded rehearsals pass; reset cannot seed a customer tenant | PRD DEM-01 |

### P1 — pilot value

| ID | Item | Remaining work | Acceptance | Sources |
|---|---|---|---|---|
| AG-09 | **Customer approval register + approved-vs-observed** | New capability. CSV/narrow API: app ID, owner, purpose, environment, provider/region/data scope, approver, state, expiry. Match on immutable IDs; ambiguous matches go to review. Four states: matched, undeclared, unobserved, conflicting; expiry/revocation separate. AI-BOM assists matching but is not approval authority. | Fixtures cover all 4 states, duplicate names, partial discovery, scope violation, expiry, revocation; re-import keeps history | Roadmap rank 2, PRD APR-01, Final Strategy Y1-04 |
| AG-10 | **Reviewer-ready evidence pack** | Extend the CSV export into a stable pack (human + JSON): scope, observations and source times, control versions/results, owner, treatment, exceptions, verification, limitations. Immutable manifest; no prompts, credentials or raw content. | Reviewer reproduces selected conclusions; totals reconcile with UI; later scans don't rewrite old packs | Roadmap rank 5, PRD EVD-01, Final Strategy Y1-07 |
| AG-11 | **Approval and definition drift** | After AG-09: reopen review on served-version, tool/identity/data scope, digest, owner, or approval expiry changes; store before/after evidence. | One deduplicated review per relevant change; stale data shows uncertainty, not drift | PRD DRF-01, Y1-10, known-limitations §6 |
| AG-12 | **AI-BOM qualification** | Acceptance-test lifecycle/replacement, typing, projection, reviewed links, ambiguous setup queue, inherited vulnerabilities. Keep AWS-058/AZR-060 paused until separately qualified. | BOM revision update keeps history and reconciles links; ambiguity stays unresolved | PRD BOM-01, ai-bom-correlation-implementation-plan |
| AG-13 | **Remediation breakpoints** | Collapse findings sharing a root cause into one exposure; rank fixes by number of paths broken. Define attribution/dedup for shared dependencies first (one public bucket behind 5 knowledge bases = 1 finding or 5; whose owner and SLA — AR-16). Exposure compression ratio and breakpoint leverage as metrics. | Fixing one breakpoint closes all dependent paths after complete reassessment | Deep-research (Remediation Breakpoint Optimizer), accuracy-improvement-requirements AR-16, known-limitations §7 |
| AG-14 | **Onboarding package** | Least-privilege permission templates per provider, setup diagnostics, supported-type matrix, customer boundary checklist. | Second installation needs config only, no code fork | PRD ONB-01, Y1-02, Y1-11 |
| AG-15 | **Customer value scorecard** | Coverage denominator, freshness, unknowns, reviewed precision, verified treatment, time to owner, time to verified fix. North star: % of production AI systems with a confirmed owner and fresh evidence-backed decisions on every applicable critical control. | Scorecard totals reconcile with the evidence pack | Roadmap #8, deep-research KPI table |
| AG-25 | **Deepen shallow verdicts in the selected controls** | Rules that fire on one field give false positives/negatives: IAM `*` ignores permission boundaries/SCPs/resource scoping (AR-13); S3 "public" reads bucket policy only, not ACLs or account Block Public Access (AR-14); Azure `publicNetworkAccess` ≠ actually reachable (AR-15). Deepen only the ones in the AG-05 pack. | Labelled fixtures show the FP/FN case corrected | accuracy-improvement-requirements Group C |
| AG-26 | **Catalog gaps with no policy package yet** | From the August coverage matrix, the cells still without a package (keyword check of `policy-packages/agcf`, recheck before scheduling): system-prompt exposure via Bedrock prompt assets (BR-25/26, the only LLM07 coverage), AI Search skillset custom-skill egress (AZ-29), uncontrolled foundation-model access enablement (BR-24). Add only if a pilot control needs them. | Package passes the same qualification as AG-05 | designs/2026-08-01-coverage-matrix.md §5 |

### P2 — conditional (named buyer + evidence source + support capacity)

| ID | Item | Entry condition | Sources |
|---|---|---|---|
| AG-16 | One trusted runtime action-evidence contract | Buyer funds one producer contract; lift of `AiRuntimeScope` exclusion is a separate decision; Program 2 two-provider gate unchanged | Y1-14/Y2-01, runtime-telemetry-exclusion |
| AG-17 | Import specialist model-scan / red-team results (ModelScan, garak, PyRIT) bound to model digest, tool version and expiry | Buyer needs model safety evidence | Y1-13, Product Review Framework |
| AG-18 | Agent identity / MCP / tool-permission graph and autonomy-readiness profiles | Authoritative agent and tool evidence available | Y2-02, deep-research (Identity and Agency Graph) |
| AG-19 | SIEM event export (Splunk or Sentinel) | SOC buyer; versioned event schema | Product Review Framework (SOC workflow) |
| AG-20 | Second discovery source (e.g. Vertex AI or direct OpenAI SaaS) | Demonstrated blind spot plus reference population | Y2-06, PRD §7.3 |
| AG-21 | Release/CI evidence integration (bind evidence to digest) | Paid demand from a release owner | Y2-04 |
| AG-22 | Consume one DSPM/CIEM classification feed for data and identity context | Customer already runs the tool | deep-research (Open signal fabric) |
| AG-23 | One downstream policy-engine feed or bounded operator-approved response | After AG-16; requires dry run, rollback, audit | Y2-03, Y2-05 |
| AG-24 | Governance exports (NIST AI RMF, ISO 42001, OWASP LLM, MITRE ATLAS) for contracted controls only | GRC co-buyer | Final Strategy, deep-research |
| AG-27 | Source-code AI discovery (`GITHUB_CODE`): AI SDK imports, `.mcp.json`/MCP configs, notebooks, IaC, CI declarations — metadata only, no file bodies. Reuses the GitHub SBOM token/allowlist/queue. Not built. | Shadow AI in code is a buyer's blind spot | Discovery impelmentation/Step 4, Decision Audit §6 (first new discovery plane) |
| AG-28 | Workload discovery: ECS/EKS/AKS inventory plus a read-only in-cluster agent for self-hosted AI. Not built. | Customer runs self-hosted models | Step 4, Decision Audit §6 |
| AG-29 | Identity connector (Entra ID + AWS IAM) with explainable effective permissions for non-human principals. Not built; also unlocks AR-10/AR-13 accuracy and the AG-18 agency graph. | Excessive-agency controls need effective permissions | Step 4, accuracy-improvement AR-10 |
| AG-30 | CycloneDX ML-BOM export | Validated customer demand | Decision Audit O-09 |

### Not doing

Inline gateway/firewall, native DLP, universal discovery across SaaS/endpoints, full IAM simulation, autonomous remediation, learned intent drift, model hosting/training, full private hosting/air gap without funded demand.

## Delivery order

At 2–4 people this is one stream: **AG-01 → AG-02 → AG-03 → AG-04 → AG-05 → AG-06 → AG-07/AG-08 (demo)** → AG-09 → AG-10 → AG-11 … Customer onboarding and production operations gates (Final Strategy Y1-02, Y1-08) come before any customer data collection.

Track implementation, product qualification and customer acceptance separately per item, so built foundations are not rescheduled as new features.

## Open decisions (owner)

1. First provider: AWS (Bedrock/AgentCore) or Azure AI Foundry.
2. First buyer and workflow (head of cloud security vs AI platform lead).
3. Whether private collection is a purchase prerequisite (changes Year-1 scope).
4. Whether to release-qualify ownership (KMS wrapper) before AG-06, since verified closure depends on owner routing.
5. Evidence retention periods and restricted-evidence sharing rules, with Security/Legal, before design-partner use (Decision Audit O-07; blocks AG-10).
6. When an SLA-bound exposure loses its validating evidence: `NEEDS_EVIDENCE`, paused SLA, or stays owner-actionable (open since August; overlaps AG-01).
7. Scale threshold for moving off PostgreSQL graph traversal: set latency/affected-subgraph SLOs first (Decision Audit O-08).

## Source map

Paths are relative to this folder (`Working Knowledge/AI Grid/`).

| Source | Status | Used for |
|---|---|---|
| research/AI Grid Expansion into AI Security Exposure Management_deep-research-report.md | Current research (Nov) | Thesis, USPs, KPIs, AG-04, AG-13, AG-22 |
| research/AI Grid_Product Review Framework…md | Current research (Nov) | Positioning, missing capabilities, AG-17, AG-19 |
| strategy/AI-Grid-Final-Strategy-2026-2029.md | Current strategy (supersedes Archive/AI-Grid-Strategy-2026-2029.md) | Y1/Y2/Y3 backlog IDs, gates |
| strategy/1_ai-grid-prioritized-roadmap-2026-2029.md | Current prioritization | Ranks 1–19, production checks |
| requirements/PRD-AI-Grid-Gap-Closure.md | Current PRD | DEM/DIS/CTL/EXP/FIX/APR/EVD/BOM/DRF/ONB requirements |
| requirements/1.1_Req1_PRD_Discovery-health.md | Current PRD | AG-03 detail |
| requirements/ai-grid-harm-policy-metadata-matrix.md | Current reference | Control candidates per provider (AG-05) |
| reviews/AI_FINDINGS_*.md | Defects to verify | AG-01 |
| reviews/known-limitations.md | Still-true limits | AG-03, AG-04, AG-11 |
| Archive/AI_GRID_IMPLEMENTED_CAPABILITIES.md | Historical baseline (Sept) | Built inventory |
| Archive/AI Grid_Docs/Archive/ai-grid/AI-GRID-DECISION-AUDIT.md | Decision baseline (Aug); deferred list and open decisions still useful | AG-27–30, open decisions 5–7 |
| Archive/AI Grid_Docs/Archive/ai-grid/designs/2026-07-31-accuracy-improvement-requirements.md | Accuracy register; Groups C/D not fully done | AG-04, AG-13, AG-25 |
| Archive/AI Grid_Docs/Archive/ai-grid/designs/2026-08-01-coverage-matrix.md | Policy completeness grid | AG-05, AG-26 |
| Archive/AI Grid_Docs/Discovery impelmentation/Step 4 AI Grid.md | Unbuilt discovery planes | AG-27–29 |
| Archive/AI Grid_Docs/** (everything else) | Superseded or implemented (July–Aug): Steps 1–3 (SageMaker, AI Search, Foundry agents, relationship graph now in code), policy framework plan, vertical slice, earlier PRDs, Wiz gap, discussions log | Background only |
| Archive/ (other files) | Superseded or implemented | Background only |
