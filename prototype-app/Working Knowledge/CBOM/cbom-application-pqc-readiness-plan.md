# CBOM Grid: Application PQC Readiness Plan

Status: proposed, December 17, 2026. Not started. Not release-qualified.

> The build list is `cbom-pqc-implementation-plan.md`, which replaces the phasing here. This file keeps the rationale, tenant rules and performance analysis.

## 1. Goal and boundaries

BOM Grid builds an application's aggregated risk from BOM files imported from other tools: SBOM, CBOM and AI-BOM. BOM Grid does no discovery of its own. This plan extends CBOM so that each application shows:

- whether it is ready for post-quantum cryptography (PQC);
- how confident that answer is;
- what blocks migration and by when it must be done.

The plan does this without changing the import-only model.

In scope:
- reading imported CycloneDX 1.6/1.7 CBOMs faithfully;
- an application readiness model;
- cross-BOM signals;
- deadlines and policy profiles;
- views, exports and reports;
- ingestion that scales;
- strict tenant isolation throughout.

Out of scope:
- any network, endpoint, cloud KMS, certificate-store, source or binary discovery;
- runtime collectors;
- changes to authentication or tenant resolution (`TenantService`, `TenantContext`, `TenantResolutionFilter`, `SecurityConfig` are on the never-touch list).

## 2. Current state (verified in code, December 2026)

| Area | Today | Evidence |
|---|---|---|
| Application | An application is an `assets` row. CBOM components carry `asset_id`, and an `APPLICATION_USES` relationship links the asset to each crypto asset | `CbomIngestionService.java:156-159` |
| Application risk | `GET /api/bom/application-risk` counts CVEs and EOL components only. Crypto does not contribute | `BomInventoryReadService.getApplicationRisk`, `ApplicationRiskResponse` |
| Certificate parsing | Reads `notAfter`, `issuer`, `subject`, `signatureAlgorithm`. The CycloneDX 1.6 names `notValidAfter`, `issuerName`, `subjectName`, `signatureAlgorithmRef` are not read, so spec-conformant certificates lose their expiry | `CbomComponentParser.java:104-108, 182-186` |
| Algorithm rules | Weak, small-RSA-key and quantum-vulnerable rules match the value of `primitive`. In CycloneDX, `primitive` is a category (`hash`, `signature`, `kem`), so standard files are missed | `CbomRiskEngine.java:22, 64-81` |
| PQC classifier | `CbomQuantumClassifier` recognises ML-KEM, ML-DSA, SLH-DSA, FN-DSA, XMSS, FrodoKEM, NTRU, HQC, McEliece and hybrids. It feeds only the readiness cards and creates no findings | `CbomGovernanceService.java:138-163` |
| Fields not stored | OID, mode, `cryptoFunctions`, classical and NIST quantum security levels, cipher suites, certificate format and extensions, crypto library | `cbom_components`, tenant V1 |
| Schema validation | None. `specVersion` is recorded only | `BomIngestionOrchestrator.java:859-862` |
| Ingestion path | Upload (`POST /api/bom/upload`) and CI push (`POST /api/bom/ingest`) run synchronously in the HTTP request. URL fetch and GitHub go through `ingestion_jobs` | `BomController.java:99-125`, `BomApiIngestService.java:138` |
| Write pattern | Per component: select by fingerprint, save, evaluate, save again. Per finding: select and save, then list findings per component. This is N+1 in one transaction | `CbomIngestionService.java:113-130, 268-309` |
| Limits | 50 MB per document. Tenant quotas (`max_daily_sbom_uploads`, `max_active_sbom_jobs`, `max_sbom_jobs_per_rate_limit_window`) are enforced on the ingestion-job path (`IngestionJobService.java:626`). The upload and push paths should be checked: they do not appear to apply them | `BomInputLimits`, `TenantQuotaService` |
| Findings mirror | `CBOM_DELTA` entries go to `finding_delta_queue`, drained every 2 s in batches of 100 | root `CLAUDE.md` Scheduled Jobs |
| Export | No CycloneDX CBOM export. Reports are JSON/HTML only | `CbomReportService.java:356-358` |
| Compliance | No mapping to NIST IR 8547, CNSA 2.0, OMB M-23-02, FIPS 203/204/205 | repo search |

## 3. Tenant boundary rules (apply to every phase)

These rules are acceptance criteria. A phase is not done if any of them is broken.

1. **Tenant data stays in the tenant schema.**
   - Every new table that holds customer-derived data goes in the tenant migration line (`db/migration/tenant/V97+`) with a `tenant_id` column, `FORCE ROW LEVEL SECURITY` and a `tenant_isolation` policy, like the Fix Intelligence tables.
   - Each new tenant migration updates `MigrationCatalogTest` and `TenantSchemaCompatibility`.
2. **Platform data is reference data only.**
   - The crypto library PQC capability catalog and the policy-profile catalog (NIST IR 8547, CNSA 2.0 dates) are global reference data in the platform line (`postgres_reset/V35+`).
   - They are governed by the platform owner and read-only to tenants, like `/api/ai-frameworks`.
   - They never hold tenant identifiers or tenant-derived values.
   - Tenant choices and overrides (selected profile, custom deadlines, library overrides) live in tenant tables.
3. **No cross-tenant reads, aggregates or learning.**
   - The readiness model, scoring, supplier tracking and reports are computed within one tenant only.
   - Platform metrics may carry a tenant ID tag and counts, never document content, component names or algorithm details.
4. **Context before transaction.**
   - Every new worker iterates `tenantService.listActiveTenants()` and processes each tenant through `TenantWorkRunner` / `tenantSchemaExecutionService.run(tenant, …)`, with the transaction opened inside, following `backend/CLAUDE.md` "Tenant context must be set BEFORE the transaction begins".
   - No `@Transactional` method may switch tenant context.
5. **Ingest credentials are tenant-bound.**
   - CI push stays on tenant ingest keys and single-job gate tokens.
   - A job, upload or token from one tenant can never read or change another tenant's sources, assets or status.
6. **Locks and caches are keyed by tenant.**
   - Advisory locks use (tenant, source), and caches and rollup rows are keyed by `tenant_id`.
   - No global in-memory map keyed only by asset or BOM ID.
7. **Fairness between tenants.**
   - A large tenant cannot starve others.
   - Workers claim bounded work per tenant per tick, round-robin, and per-tenant concurrency limits apply (section 4.5).
8. **Exports and reports are tenant-scoped and audited.**
   - CBOM export, readiness reports and supplier requests are tenant-scoped, role-checked with `@PreAuthorize`, audited, and capped by `max_export_rows`.
   - Report artifacts stay in `cbom_report_artifacts` with existing retention.
9. **Every phase needs isolation tests.**
   - Each new endpoint and worker gets a Postgres IT that creates two tenants.
   - The IT proves that tenant B cannot see or change tenant A's rows through the API, the worker and direct repository access under the runtime role.

## 4. Ingestion at scale

### 4.1 Problems to fix
- Synchronous request processing ties up HTTP threads and DB connections for large CBOMs, and a client timeout can leave the caller unsure of the outcome.
- N+1 writes: a 10,000-component CBOM with 2 findings each issues on the order of 60,000+ statements in one transaction.
- One long transaction holds locks and memory for the whole document.
- The upload and push paths may bypass tenant job quotas.
- Re-uploads of identical content still reprocess every component.

### 4.2 Accept, then process
- Upload and CI push store the document as a durable BOM upload, as the V20 durable uploads already do, and return `202 Accepted` with a job ID.
- A worker then processes it as an `ingestion_jobs` job of type `CBOM_INGEST`.
- The CI gate already polls `GET /api/bom/ingest/{bomId}/status` with the gate token, so the push contract does not change for CI callers.
- The UI upload shows job progress instead of waiting.
- Cheap checks stay in the request and fail fast: size limit, content type, secret detector, schema validation, and a component-count cap.
- Apply `TenantQuotaService.assertCanCreateSbomIngestionJob` (or a CBOM equivalent) on upload and push, so all paths share the same per-tenant daily and concurrent limits.

### 4.3 Set-based processing in the worker
1. **Streaming parse.** Parse with Jackson's streaming API into compact component records, so memory grows with component count, not document size. Keep the 50 MB limit and add a configurable maximum component count per document.
2. **Unchanged content.** If the document checksum equals the source's current version, record a no-op ingestion and stop.
3. **Preload.** Load existing components for the source once, keyed by fingerprint.
4. **Evaluate in memory.** Run classification, rules and scoring in memory for all components.
5. **Diff.** Compute new, changed, unchanged and removed components. Only new and changed components are written. Unchanged ones get `last_seen_at` in one bulk update.
6. **Batched writes.**
   - Upsert components and findings with JDBC batches: `INSERT … ON CONFLICT (tenant_id, source_bom_id, component_fingerprint)` for components, and the finding fingerprint key for findings.
   - Resolve findings that disappeared with one set-based `UPDATE`.
   - Enable Hibernate `jdbc.batch_size` where JPA remains.
7. **Chunked commits.**
   - Commit in chunks (start at 1,000 components and tune by benchmark).
   - Readers keep seeing the previous version until the final step switches the source's current version in one short transaction, so no reader sees a half-written document.
   - A failed job retries from the stored document and is idempotent because every write is an upsert by fingerprint.
8. **After the switch:**
   - relationships are written in one batch;
   - posture roll-up runs;
   - the application readiness rollup (section 5) is updated for the affected asset only;
   - `CBOM_DELTA` IDs are enqueued in one batch;
   - one assessment job is queued, deduplicated per BOM.

### 4.4 Downstream throughput
- **Findings mirror:** at 100 entries per 2 s, the drain handles about 50 findings per second. A 20,000-finding CBOM would take minutes to appear in the findings list. Benchmark the drain, then raise the batch size, process tenants in parallel with a per-tenant cap, or both.
- **Re-evaluation:** rule-package rollout (≤200 reassessment jobs per minute) and the daily certificate-expiry job reuse the same set-based evaluate-and-diff path, so re-evaluation does not reintroduce N+1 writes.

### 4.5 Worker fairness and concurrency
- Use a global worker pool with per-tenant limits. `max_active_sbom_jobs` applies per tenant.
- Each poll claims at most N jobs per tenant, round-robin across tenants, with `FOR UPDATE SKIP LOCKED`.
- Large documents (by component count) go to a separate lane, so small CI pushes are not queued behind a 50 MB upload.
- Stale `PROCESSING` jobs are recovered as `finding_delta_queue` entries already are.

### 4.6 Read side
- Application grid queries read a precomputed per-application rollup table (section 5.2), not live joins over components.
- Lists use keyset pagination and indexes on `(tenant_id, readiness_state)`, `(tenant_id, next_deadline)` and `(tenant_id, owner_team_id)`.

### 4.7 Benchmarks and targets
- Build fixtures at 1,000, 10,000 and 50,000 components, plus a 50 MB document. Add a benchmark IT (skipped unless `-Dcbom.perf=true`, like `DirectoryScaleBenchmarkPostgresIntegrationTest`) and a script under `backend/scripts/perf/cbom/`.
- Record a baseline on the current code in Phase 0 before changing anything.
- Proposed targets, to be confirmed after the baseline:
  - a 10,000-component CBOM processed end to end in under 60 s on the lab database;
  - unchanged re-upload in under 5 s;
  - peak worker heap per job under 512 MB;
  - CI gate status available within 2 minutes of push for documents up to 10,000 components;
  - no tenant's p95 job wait time above 2 minutes while another tenant runs a 50,000-component import.
- Metrics, tagged with tenant ID and outcome only: job duration, components per second, queue wait, chunk count, mirror lag.

## 5. Application PQC readiness model

### 5.1 States
| State | Rule |
|---|---|
| `NO_CRYPTO_EVIDENCE` | No active CBOM for the application. Never shown as safe |
| `QUANTUM_VULNERABLE` | At least one RSA, ECC, DH or DSA use with no PQC or hybrid alternative in the same function |
| `IN_TRANSITION` | Hybrid or PQC present alongside remaining classical public-key use |
| `PQC_READY` | Public-key use is PQC or hybrid only; symmetric and hash sizes meet the selected profile |

Each application also gets the following:
- **Breakdown by function:** key exchange and encryption (harvest-now-decrypt-later urgency), signatures, and hash/symmetric (size only).
- **Confidence (0-100):** combines CBOM completeness from the assessment run, freshness (age of the newest CBOM against a tenant setting), and coverage (share of the application's SBOM crypto libraries that the CBOM explains).
- **Blockers:**
  - a library version that lacks PQC;
  - an algorithm with no recommended replacement;
  - a supplier CBOM that is outstanding.

### 5.2 Storage
- **New tenant table `cbom_application_readiness`:**
  - one row per (tenant, asset);
  - columns for state, counts by function and state, confidence and its inputs, next deadline, blocker counts, `computed_at`, and the source BOM versions used.
  - It is written only by `CbomApplicationReadinessService`, the single writer.
- **When rows change:**
  - recomputed for the affected asset after each CBOM or SBOM ingestion or deactivation;
  - recomputed when the tenant's policy profile changes;
  - a bounded nightly reconcile catches drift (≤N assets per tenant per run).
- **Classifier and findings agree:** the classifier creates `CBOM-QUANTUM-VULNERABLE` and `CBOM-PQC-TRANSITION` findings, replacing the narrower `primitive` match, so the grid, cards and finding list always agree. Rule package `scoutgrid-baseline@1.1.0` ships through the existing staged rollout (OBSERVE → CANARY → BATCHED → GENERAL), so existing tenants see the change gradually.

## 6. Cross-BOM signals

These signals use the combined SBOM, CBOM and AI-BOM data, which a CBOM-only tool doesn't have. All of them stay inside one tenant.

- **Crypto library catalog (platform reference data):**
  - Holds a package identity (purl or CPE) for each crypto library, such as OpenSSL, BoringSSL, Bouncy Castle, Go `crypto`, the JDK and liboqs.
  - Records the version range from which each library supports ML-KEM, ML-DSA and SLH-DSA, for example OpenSSL 3.5+, Go 1.24+ and JDK 24+, with a source citation per entry.
  - It is maintained by the platform owner and versioned, with tenant overrides in a tenant table.
- **Library readiness per application:** match SBOM components to the catalog and mark each one "PQC-capable version", "upgrade needed" or "unknown".
- **Crypto-blind applications:** an application with crypto libraries in its SBOM but no active CBOM is flagged `NO_CRYPTO_EVIDENCE` with reason "crypto libraries present". This creates a coverage work item instead of a silent gap.
- **Harvest-now-decrypt-later urgency:**
  - Rank vulnerable key exchange by data sensitivity and retention period.
  - Inputs:
    - AI-BOM dataset sensitivity, where declared;
    - CBOM `sensitivity`;
    - a new optional asset attribute for how long the data must stay secret, in years.
  - The attribute is tenant-entered and stored in the tenant schema.
- **Aggregated risk:**
  - Add crypto fields to `ApplicationRiskResponse`: readiness state, confidence, open crypto findings by severity, next deadline.
  - Define how crypto contributes to the application risk score, documented and tenant-tunable within bounds.

## 7. Policy profiles, deadlines and replacements

- **Policy profile catalog (platform reference data):**
  - NIST IR 8547: classical public-key algorithms at 112-bit security deprecated after 2030 and disallowed after 2035.
  - CNSA 2.0 milestones.
  - A blank custom profile.
  - Dates are cited to the source document and versioned.
- **Tenant selection:** each tenant picks a profile and may tighten dates per environment or criticality. A tenant can never loosen a mandatory profile it has declared.
- **Deadlines and replacements:**
  - Each vulnerable finding gets a due date and a recommended replacement.
  - Key exchange: ML-KEM-768 or the X25519MLKEM768 hybrid.
  - Signatures: ML-DSA, or SLH-DSA for long-lived signatures.
  - Replacements come from a rule-package table, not free text.
- **Migration campaigns:** the existing PQC campaigns order members by deadline, harvest-now-decrypt-later urgency and criticality. Progress per application rolls up from `campaign_findings`.

## 8. Views (UI 2.0 standard)

Follow `Working Knowledge/New UI 2.0/ui-development-standard.md`. No new shared primitives without approval.

- **Application PQC readiness grid**, a new view in the BOM Inventory segmented views:
  - columns: application, criticality, owner team, state, confidence, vulnerable key exchange, vulnerable signatures, PQC-capable libraries, CBOM age, next deadline, open crypto findings;
  - filters: business unit, environment, criticality, state, owner;
  - keyset paging.
- **Application drill-down:**
  - crypto assets grouped by function;
  - the SBOM libraries behind them;
  - the blast-radius graph (already built);
  - campaign status;
  - confidence inputs and blockers.
- **Portfolio:** readiness heatmap by department or owner team (portfolio grouping exists), and a burn-down of vulnerable applications from the daily trend snapshots.
- **States:** explicit empty, permission, unavailable and stale states. `NO_CRYPTO_EVIDENCE` is labelled as missing evidence, not as a good result.

## 9. Outputs

- **CycloneDX CBOM export per application:** merges the active CBOMs for the asset into one CycloneDX 1.6 or 1.7 document with source attribution, validated against the schema before download. Tenant-scoped, audited, row-capped.
- **Readiness report** per application and per portfolio, in JSON, HTML, PDF and CSV, laid out for OMB M-23-02-style inventory reporting, with the checksum and the rule-package and profile versions used.
- **Supplier tracking:**
  - which supplier provided each CBOM;
  - which applications wait on a supplier CBOM;
  - VEX-style statements ("RSA not in use") recorded with their source.
  - All of it is held per tenant.

## 10. Phases

Each phase ends with the "done" criteria in root `CLAUDE.md`: tests, CI green, no new warnings, PR template, screenshots for UI.

| Phase | Work | Migrations | Exit criteria |
|---|---|---|---|
| 0. Baseline | Perf fixtures and benchmark; record current numbers; confirm whether the upload and push paths apply quotas | none | Baseline recorded in this folder |
| 1. Import fidelity | Read the spec certificate fields with the old names as fallback; classify by algorithm name, OID and 1.7 family; store OID, mode, `cryptoFunctions`, security levels, cipher suites; JSON-schema validation for 1.6/1.7 with per-source import issues; classifier produces findings (rule package 1.1.0 via staged rollout); fix the "Cloud/Container BOM" wording in `docs/business-logic-guide.md` and `CLAUDE.md` | tenant V97: new `cbom_components` columns | Spec-conformant fixtures (1.6 and 1.7) produce the expected expiry, classification and findings; legacy fixtures still pass |
| 2. Scalable ingestion | Accept-then-process for upload and push; quotas on all paths; streaming parse; checksum skip; set-based diff and batched upserts; chunked commits with version switch; fair worker claiming; mirror throughput | tenant V98: job type, unique keys and indexes needed for upserts | Phase 0 targets met; two-tenant fairness IT; idempotent retry IT |
| 3. Readiness model | `cbom_application_readiness` and its single writer; states, function breakdown, confidence; incremental recompute and nightly reconcile; API `GET /api/bom/cbom/applications` (+ `/{assetId}`) | tenant V99 | Two-tenant isolation IT; recompute on ingest, delete and profile change |
| 4. Cross-BOM | Platform library catalog and tenant overrides; SBOM library readiness; crypto-blind detection; data-lifetime attribute; crypto fields in `ApplicationRiskResponse` | platform V35, tenant V100 | Catalog contains no tenant data (test); application-risk response includes crypto |
| 5. Profiles and deadlines | Platform profile catalog; tenant selection and tightening; due dates and replacements; campaign ordering | platform V36, tenant V101 | Deadline and replacement on every vulnerable finding; a tenant cannot loosen a mandatory profile |
| 6. Views | Readiness grid, drill-down, portfolio heatmap and burn-down | none | Vitest page tests; journey, visual and axe checks; screenshots |
| 7. Outputs | CBOM export, readiness reports in PDF and CSV, supplier tracking | tenant V102 | Export validates against the schema; export cap and audit tests |

Migration numbers are indicative. Take the next free version at implementation time.

## 11. Risks and open questions

- **Library catalog accuracy:** the catalog's PQC version claims need a maintained source and an owner. Wrong entries would mislead every tenant. Decide the owner and review cadence before Phase 4.
- **Classification change:** classifier-driven findings change what existing tenants see. The staged rule rollout limits the impact. Decide whether old `primitive`-matched findings are resolved or withdrawn on upgrade.
- **Version switch and supersede:** the chunked commit with a version switch must keep the current rule that a superseded document withdraws findings rather than resolving them.
- **Push API latency:** asynchronous upload changes the response of `POST /api/bom/upload`. Keep a compatibility response for one release or version the endpoint.
- **Benchmark scope:** targets are proposals until Phase 0 measures the lab database; they are not commitments.
- **Profile dates:** policy profile dates must cite the published documents. Re-check them before each release.
