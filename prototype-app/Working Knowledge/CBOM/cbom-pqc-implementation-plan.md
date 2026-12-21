# CBOM Grid PQC Readiness: Implementation Plan (Backend and Frontend)

Status: implemented in the working tree, December 20, 2026 (tests green; not yet committed). Originally proposed December 17, 2026. Checked against `main` at `aea7e9bd` (December 18, 2026).

This plan replaces the phasing in `cbom-application-pqc-readiness-plan.md`. That file keeps the rationale; this one is the build list. UI reference: `cbom-pqc-readiness-mockups.html`.

## 0. Decisions that shape this plan

- **Import only.** BOM Grid reads SBOM, CBOM and AI-BOM files produced by other tools. No discovery, collectors or scanners.
- **No customers, no compatibility.**
  - Legacy code, aliases, compatibility endpoints, backfill tools and cutover jobs are removed, not kept behind flags.
  - API shapes change freely, and frontend and backend change together.
  - Schema changes take their final shape directly, with no backfill, dual-write or compatibility columns.
- **Schema changes.** Express them as one new tenant migration and one new platform migration. Drop and recreate tables freely, and don't edit the applied V1 baselines.
  - Current heads on `main`: platform V51, tenant V109. New migrations are platform V52 and tenant V110.
  - `main` renumbered the platform V35–V51 and tenant V97–V109 files. Local databases must be recreated from scratch, not repaired.
- **Unchanged.** Tenant isolation, authentication and authorization are unchanged. `TenantService`, `TenantContext`, `TenantResolutionFilter` and `SecurityConfig` are not edited.

## 1. Invariants (acceptance criteria for every PR)

**Tenant boundaries**
1. Customer-derived data lives only in tenant tables with `tenant_id`, `FORCE ROW LEVEL SECURITY` and a `tenant_isolation` policy.
2. Platform tables hold reference data only: the crypto library catalog and policy profiles. They never hold tenant IDs or tenant-derived values. Tenant choices and overrides live in tenant tables.
3. Nothing is computed across tenants. Platform metrics carry a tenant ID tag and counts only, never names, algorithms or document content.
4. Workers iterate `tenantService.listActiveTenants()` and run each tenant through `TenantWorkRunner`, with the transaction opened inside, never before (see `backend/CLAUDE.md`).
5. Advisory locks, caches and rollup rows are keyed by `tenant_id`. There are no global in-memory maps keyed by asset or BOM ID.
6. Every new endpoint has `@PreAuthorize`, resolves the tenant through the workspace, and is covered by a two-tenant Postgres IT. That IT proves tenant B cannot read or change tenant A's data through the API, the worker, or the repository under the runtime role.
7. Exports and reports are tenant-scoped, audited and capped by `max_export_rows`.

**Performance**
8. No per-row database round trips in ingestion or re-evaluation. Reads are preloaded and writes are batched upserts.
9. No CBOM is processed inside an HTTP request.
10. Fair scheduling: bounded work per tenant per worker tick, with per-tenant concurrency limits.
11. Grid and summary reads come from precomputed rollups with keyset paging.

## 2. Legacy code to remove

| Remove | Why | Replaced by |
|---|---|---|
| `controller/LegacyCbomAcceptController` | Returns 410 for a retired route | Nothing |
| `controller/PlatformCbomBackfillController`, `service/cbom/CbomAssessmentBackfillService`, and the `assessment-backfill` routes in `CbomController` | Backfill for pre-existing data; there is none | `CbomAssessmentWorkerService.enqueueForTenant`, called by the rule rollout |
| `service/LegacyCryptoSuppressionCutoverService` and `app.cbom.legacy-suppression-cutover.*` | One-time cutover | Nothing |
| `service/cbom/CbomDiffService` and `GET /api/bom/cbom/diff` | Duplicates `CbomSemanticDiffService` | `GET /api/bom/inventory/{bomId}/diff` (semantic) |
| `GET /api/bom/cbom/governance/pqc-readiness` and the readiness part of `CbomGovernanceService` | Asset-level counts that disagree with findings | Application readiness API (B4) |
| Non-spec aliases in `CbomComponentParser`: `notAfter`, `validUntil`, `expires`, `issuer`, `subject`, `signatureAlgorithm`, `keyLength`, `parameterSize` | Not CycloneDX; producers must use spec names | Spec field names only (B1) |
| `primitive`-value matching in `CbomRiskEngine` (`WEAK_PRIMITIVES`, `rsa` checks) and the `CBOM-WEAK-CRYPTO` rule for `UNKNOWN` assets | Wrong field, wrong semantics | Algorithm identity classification (B2) |
| Rule package `cbom-rules/scoutgrid-baseline/1.0.0.json` | Superseded | `scoutgrid-baseline/2.0.0.json` |
| Rule lifecycle features with no users: deprecation notices, forced upgrades, the grace period in `CbomRuleRolloutReconciler.scheduledLifecycle` | No tenants pinned to old packages | Keep only the staged rollout (OBSERVE → CANARY → BATCHED → GENERAL) |
| Synthetic CBOM SQL in `CustomerDemoDatasetService` (~lines 529-620) | Fakes rows the pipeline never produced | Demo seeds ingest fixture CBOM, SBOM and AI-BOM files through the real pipeline |
| Synchronous upload `POST /api/bom/upload` (`BomController.uploadBom`) and synchronous CI push processing in `BomApiIngestService.ingest` | `main` already has the async upload flow at `/api/bom/uploads` (`BomUploadService`, `bom_upload_intents`, `BOM_UPLOAD` job), used by the frontend. The old endpoint still processes inline | Remove the endpoint. CI push moves to jobs (see B3) |
| Frontend: readiness cards and high-priority list in `pages/BomManagementPage.tsx` (lines ~1163-1202), `CbomDiffPanel` uses of `/bom/cbom/diff`, `client.getCbomPqcReadiness`, `CbomPqcReadiness` type | Replaced | New panels (F-series) |
| Docs: "Cloud/Container BOM" wording in `docs/business-logic-guide.md:341-343`, root `CLAUDE.md`, `backend/CLAUDE.md` | Wrong; CBOM is cryptographic | Corrected wording |

## 3. Backend changes

Package root: `backend/src/main/java/com/prototype/vulnwatch/`.

### B1. Faithful CycloneDX parsing and model
- **`CbomComponentParser` (JSON and XML), CycloneDX 1.6/1.7 names only.** The current parser is DOM-based for XML and tree-based (`JsonNode`) for JSON. The rewrite is streaming (below).
  - `algorithmProperties`: `primitive`, `parameterSetIdentifier`, `curve`, `mode`, `padding`, `cryptoFunctions[]`, `executionEnvironment`, `implementationPlatform`, `certificationLevel[]`, `classicalSecurityLevel`, `nistQuantumSecurityLevel`.
  - `algorithmProperties`, 1.7 only: `algorithmFamily` and `ellipticCurve`.
  - `oid` on `cryptoProperties`.
  - `certificateProperties`: `subjectName`, `issuerName`, `notValidBefore`, `notValidAfter`, `signatureAlgorithmRef`, `subjectPublicKeyRef`, `certificateFormat`, `certificateExtension`.
  - `protocolProperties`: `type`, `version`, `cipherSuites[]` (name, algorithms, identifiers), `cryptoRefArray`.
  - `relatedCryptoMaterialProperties`: `type`, `id`, `state`, `size`, `algorithmRef`, `format`, `securedBy`, and the lifecycle dates `creationDate`, `activationDate`, `updateDate`, `expirationDate`.
  - Ref fields (`signatureAlgorithmRef`, `algorithmRef`, `subjectPublicKeyRef`, `cryptoRefArray`) are resolved to components after parsing.
- **Crypto libraries:** a CycloneDX `library` component that `provides` crypto assets is parsed as a new asset type, `LIBRARY`, with purl and version.
- **`CbomRelationshipExtractor`:** reads `dependencies[].provides` and `dependsOn` in both JSON and XML. Today XML reads only the dependency graph.
- **Streaming parser:** a new `CbomStreamingParser` built on Jackson `JsonParser` yields `CbomParsedComponent` records one at a time. XML uses StAX with XXE disabled, as the BigFix parser does. Memory is O(components), not O(document). Note: `service/patch/bigfix/BigFixQueryParser` uses DOM, not StAX, so it is not a model for the XML reader. XXE is disabled as the existing DOM parsers do (`disallow-doctype-decl`).
- **Schema validation:** a new `CbomSchemaValidator` validates against bundled CycloneDX 1.6 and 1.7 JSON schemas (`resources/cyclonedx/`) with `networknt/json-schema-validator`. Errors become `cbom_validation_issues` rows, and a schema-invalid document is rejected with the issue list. Unsupported `specVersion` is rejected.
- **`CbomAssetType`:** `ALGORITHM`, `CERTIFICATE`, `PROTOCOL`, `RELATED_CRYPTO_MATERIAL`, `LIBRARY`. `UNKNOWN` is removed, and unknown types become validation issues.
- **`CbomComponent` entity and table:**
  - Add `oid`, `mode`, `crypto_functions text[]`, `classical_security_level`, `nist_quantum_security_level`, `algorithm_family`, `certificate_format`, `cipher_suites jsonb`, `material_size`, `library_purl`, `library_version`, and `algorithm_ref_id` (FK to the referenced component).
  - Add two derived columns: `crypto_function_class` (`KEY_ESTABLISHMENT | SIGNATURE | ENCRYPTION | HASH_MAC | OTHER`) and `quantum_class`.
  - Drop the custom-property-only fields that duplicate spec fields.

**PR 2 decisions (as built):**
- Schema validation covers JSON only. The bundled CycloneDX 1.6 and 1.7 JSON schemas (`resources/cyclonedx/`, fetched 2026-12-19 from cyclonedx.org) are checked with `com.networknt:json-schema-validator` 1.5.9, which runs on Jackson 2 like the rest of the app. XML has no bundled schema, so XML is checked only for a supported specVersion and parsed structurally.
- Schema validation builds a tree of the whole JSON document. Memory is bounded by the 50 MB input cap, but it is not O(components). Components are then parsed one at a time from a second pass over the bytes.
- Rejections are `CbomValidationException` with JSON-pointer issues. Storing them in a `cbom_validation_issues` table is deferred to PR 4, where F10 shows them.
- Material `size` is stored in the existing `key_size` column rather than a new `material_size` column.
- `serial_number` and `key_usage` are dropped (not spec). `signature_algorithm` stays; for certificates it holds the referenced algorithm's primitive until PR 3 reads the reference directly.
- `algorithm_ref_id` is resolved after the document's components are saved.
- Crypto libraries: a `library` component is kept as `LIBRARY` only when a `dependencies[].provides` entry names it. Dependency edges `PROVIDES` are added to the relationship graph.
- The demo CBOM files under `demo-data/` are not conformant (`cryptographic-asset` components with no `cryptoProperties`). Nothing parses them yet; PR 9 replaces them.
- Test fixtures that used non-spec fields were changed: `keySize` moved to `relatedCryptoMaterialProperties.size`, `primitive: RSA` became `pke`, and padding `none` became `raw`.

### B2. One classification path and rules
- **`CbomAlgorithmIdentity`, a new component:** resolves each algorithm to a canonical identity `{family, variant, keySize/parameterSet, curve}`.
  - Resolution order: OID, then 1.7 `algorithmFamily`, then a normalised name (`RSA-2048`, `ECDH-P256`, `X25519MLKEM768`, `ML-KEM-768`…), then `parameterSetIdentifier`.
  - It uses a versioned identity table in the rule package (OID ↔ family ↔ names).
- **`CbomQuantumClassifier`** becomes the only classifier, used by both rules and readiness.
  - **Outputs:** `quantum_class` (`QUANTUM_VULNERABLE | CLASSICALLY_WEAK | HYBRID | PQC | QUANTUM_SAFE_SYMMETRIC | UNKNOWN`) and `crypto_function_class`.
  - **Hybrid** becomes a state of its own instead of reason text.
  - **Certificates** inherit the class of `signatureAlgorithmRef` and `subjectPublicKeyRef`.
  - **Protocols** inherit the class from their cipher suites and key-exchange groups.
- **`CbomRiskEngine` is rewritten on top of the identity and class.** Each rule reads the class and identity, never `primitive` strings.

  | Rule | Checks |
  |---|---|
  | `CBOM-QUANTUM-VULNERABLE` | Classical public-key algorithm; severity depends on function |
  | `CBOM-PQC-TRANSITION` | Hybrid key exchange present but classical-only paths remain |
  | `CBOM-WEAK-ALGORITHM` | MD5, SHA-1 signatures, DES, 3DES, RC4 |
  | `CBOM-WEAK-KEY` | RSA/DH below the profile minimum, symmetric keys under 128 bits, ECC curves under 224 bits |
  | `CBOM-CERT-EXPIRED`, `CBOM-CERT-EXPIRING` | Certificate validity, using `notValidAfter` |
  | `CBOM-CERT-WEAK-SIGNATURE` | Weak certificate signature, via `signatureAlgorithmRef` |
  | `CBOM-DEPRECATED-PROTOCOL` | SSL, TLS 1.0 and 1.1, and weak cipher suites |
  | `CBOM-MATERIAL-COMPROMISED` | Key material in a compromised state |
  | `CBOM-MATERIAL-EXPIRED` | Key material past `expirationDate` |
  | `CBOM-SECRET-ENV-STORAGE` | Secret stored in an environment variable |
  | `CBOM-MISSING-USAGE` | Key material with no recorded usage |
- **Rule enable/disable:** the engine honours the package's per-rule `mode` (mandatory or optional), and tenants can disable optional rules through `CbomRuleConfiguration`.
- **Rule IDs on `main` (package 1.0.0):** `CBOM-WEAK-ALGO` becomes `CBOM-WEAK-ALGORITHM`; `CBOM-RSA-SMALL-KEY` becomes `CBOM-WEAK-KEY`; `CBOM-WEAK-CRYPTO` is retired (it reads `primitive`). `CBOM-QUANTUM-VULNERABLE`, `CBOM-CERT-*`, `CBOM-DEPRECATED-PROTOCOL`, `CBOM-MATERIAL-COMPROMISED`, `CBOM-MISSING-USAGE` and `CBOM-SECRET-ENV-STORAGE` keep their IDs. `CBOM-PQC-TRANSITION` and `CBOM-MATERIAL-EXPIRED` are new. There are no customers, so rename outright and keep no aliases.
- **Rule package `scoutgrid-baseline/2.0.0.json`** carries the rules, the identity table, the replacement map (B6) and the severity matrix. `CbomRulePackageRegistry` loads it, and its digest covers all of these.
- **`CbomRiskScorer`:** severity × sensitivity × exposure × function weight (key establishment weighted highest), capped at 10.

**PR 3 decisions (as built):**
- The identity table (39 entries) and the severity matrix live in package 2.0.0. The package digest covers the rule lines, the sorted severity matrix and the sorted identity entries. A duplicate name, OID or family fails the package load.
- Package 1.0.0 is removed. Rule modes are `mandatory` or `optional` only, and the supported evaluator major is 2. V110 resets configurations pinned to, or effective at, 1.0.0 to FOLLOW_LATEST.
- The replacement map moves to PR 5, together with profiles (B6). Package 2.0.0 has no replacement map.
- `signature_algorithm` is dropped. Certificates follow `signatureAlgorithmRef` and `subjectPublicKeyRef` through the relationship graph (`CbomComponentGraph`, depth 3, cycle-safe; the worst class wins, and QSS stands only when every reference is decided).
- The protocol type is stored in `component_type`. Material `activationDate`/`expirationDate` map to `not_before`/`not_after`.
- `CBOM-QUANTUM-VULNERABLE` is raised only on ALGORITHM components, so a certificate or protocol never duplicates its algorithm's finding. Certificates and protocols still carry the inherited class for readiness.
- Classification floors are fixed (factoring 2048, curve 224, symmetric 128). `CBOM-WEAK-KEY` uses the tenant's `minimumRsaBits`.
- Protocol versions are compared after removing spaces, dots, dashes and underscores, so `TLSv1.0` and `TLS 1.1` are legacy.
- Libraries are UNKNOWN until the library catalog (PR 5).
- Tenants disable optional rules through `cbom_rule_configurations.disabled_rule_ids` (V110). Preview rejects unknown and mandatory rule IDs. The rules panel shows a Runs column.
- The preview fields are renamed `projectedWeakKeyFindings` and `currentWeakKeyFindings`.

### B3. Ingestion at scale
- **Accept, then process:**
  - Upload already works this way on `main`: `POST /api/bom/uploads` creates an intent, the bytes go to object storage, and `POST /api/bom/uploads/{id}/complete` verifies size and SHA-256 and enqueues a `BOM_UPLOAD` job (`IngestionJobService.enqueueBomUpload`). Reuse this flow; do not add a `bom_uploads` table or a `CBOM_INGEST` job type.
  - The CBOM-specific cheap checks still to add are size ≤ 50 MB, content type, secret detector, schema validation, and component count ≤ `app.cbom.max-components` (default 100,000). They run at `create`/`complete`, before the job is enqueued.
  - CI push (`/api/bom/ingest`, `BomApiIngestService`) is still synchronous. It gets the same job path, keeps the gate token, and returns `202 {jobId, bomId, statusUrl}`.
  - The CI push response keeps the gate token, and `GET /api/bom/ingest/{bomId}/status` reflects job state.
- **Quotas on every path:** `TenantQuotaService.assertCanCreateBomIngestionJob(tenant, bomType)` (renamed from the SBOM-only method) applies `max_daily_sbom_uploads`, `max_active_sbom_jobs` and the rate window to upload, push, fetch and GitHub alike.
- **`CbomIngestionWorker`, a new worker:**
  - Polls `ingestion_jobs` per active tenant, round-robin.
  - Claims at most `app.cbom.ingest.max-claims-per-tenant` (default 2) jobs per tenant per tick with `FOR UPDATE SKIP LOCKED`.
  - Documents above `app.cbom.ingest.large-threshold` (default 20,000 components) go to a separate lane with its own pool, so CI pushes are not queued behind them.
  - Stale `PROCESSING` jobs are recovered after a timeout.
- **`CbomIngestionService.ingestPrepared` is rewritten as set-based processing:**
  1. If the checksum equals the source's current version, record `UNCHANGED` and stop.
  2. Stream-parse, then classify and evaluate every component in memory.
  3. Preload the source's existing components and findings: one query each, keyed by fingerprint.
  4. Diff into new, changed, unchanged and gone.
  5. Write with `JdbcTemplate.batchUpdate`, using `INSERT … ON CONFLICT (tenant_id, source_bom_id, component_fingerprint) DO UPDATE` for components and `(tenant_id, component_id, finding_fingerprint)` for findings. Unchanged rows get one bulk `last_seen_at` update, and gone findings are resolved with one set-based `UPDATE`.
  6. Commit in chunks of `app.cbom.ingest.chunk-size` (default 1,000) into the new source version. Readers keep the previous current version until a final short transaction switches `bom_sources.current_version_id`. Retries are idempotent because every write is an upsert.
  7. After the switch:
     - relationships are written in one batch;
     - posture roll-up runs;
     - `CbomApplicationReadinessService.recompute(tenant, assetId)` runs (B4);
     - `CBOM_DELTA` IDs are enqueued in one batch;
     - one assessment job is queued, deduplicated per BOM.
- **Re-evaluation uses the same path:** `CbomEvidenceExpiryService` and the rule rollout reuse the evaluate-diff-upsert path from stored components, so they never re-parse documents or write row by row.
- **Findings mirror:**
  - `finding_delta_queue` drains per tenant with `app.findings.delta.batch-size` (raise from 100; set by benchmark).
  - Tenants run in parallel, bounded by `app.findings.delta.tenant-parallelism`.
  - `CbomFindingMirrorService` writes canonical findings in batches.
- **Metrics (`CbomOperationsMetrics`):** job duration, components per second, queue wait, chunk count, unchanged skips, mirror lag. Tags are tenant ID, lane and outcome only.
- **Benchmarks:**
  - `CbomIngestionScaleBenchmarkPostgresIntegrationTest` (`-Dcbom.perf=true`) and `backend/scripts/perf/cbom/run_benchmark.sh`.
  - Fixtures at 1k, 10k, 50k and 100k components, plus a 50 MB document.
  - Targets, to be confirmed by the first run:
    - 10k components in under 60 s;
    - unchanged re-upload in under 5 s;
    - worker heap under 512 MB per job;
    - another tenant's p95 queue wait under 2 minutes while a 100k import runs.

**PR 4 decisions (as built):**
- Every CBOM ingest creates a new `bom_ingestion_records` row, so its components are new rows. "Set-based" therefore means:
  - one preload of the document's existing rows (for idempotent retries);
  - one preload of their findings;
  - `saveAll` with session-scoped JDBC batching (`Session.setJdbcBatchSize(500)`).
  The diff against the previous version is not needed for writes. The semantic diff already covers it for readers. Hibernate batching is not turned on globally, so other domains keep their flush behaviour.
- A fingerprint repeated within one document updates one row, as the old per-row lookup did.
- The per-document cap is `app.cbom.max-components` (default 100,000). Above it the push is refused with 413 `CBOM_TOO_MANY_COMPONENTS` before anything is stored, and the message asks for one CBOM per application. Splitting is not automatic (open decision 3).
- Schema rejections return 422 `CBOM_SCHEMA_INVALID` with `issues[] {path, message}` on both the CI push and the multipart upload. The upload form lists them by field path (`features/cbom/ValidationIssues.tsx`). A `cbom_validation_issues` table is not needed.
- The CI push stays synchronous. Its gate token binds to the stored BOM id, and with batched writes a 10k-component push stays well under the HTTP timeout. Asynchronous push is deferred until a measured document needs it. The synchronous multipart `POST /api/bom/upload` also stays: durable uploads need S3 (`app.bom.uploads.enabled`), which is off by default, so removing it would leave local and default deployments with no file upload.
- Quotas: `assertCanCreateSbomIngestionJob` is renamed `assertCanCreateBomIngestionJob`. CI pushes are checked against it, and stored pushes (`source_method = 'API'`) count in the daily and burst windows beside accepted jobs. An unchanged retry is free. The interactive multipart upload is not counted.
- No new `CbomIngestionWorker`. `IngestionJobWorkerService` already polls active tenants round-robin with per-tenant concurrency and typed groups. A separate large-document lane is deferred, since the component cap and per-tenant concurrency bound one tenant's effect on others.
- Metrics: `cbom.ingest.components` and `cbom.ingest.evaluation.duration`, without tenant tags (as the rest of `CbomOperationsMetrics`).
- Benchmark: `CbomIngestionScaleBenchmarkPostgresIntegrationTest` always runs a 500-asset correctness pass. `-Dcbom.perf=true -Dcbom.perf.components=N` measures and enforces the targets. `scripts/perf/cbom/run_benchmark.sh` runs the sizes.

**PR 5 decisions (as built):**
- The replacement map lives in code (`CbomDeadlineService`), not in the rule package, so a package digest does not change when advice is reworded.
- The canonical `CRYPTO` finding due date stays with `FindingRiskService`, its single writer. The profile deadline is stored on the CBOM finding (`due_date`, `profile_id`, `recommended_replacement`) and shown beside it.
- Maximum evidence age is stored on `cbom_policy_selection`, not `cbom_tenant_settings`.
- Catalog minimum versions come from the research note. NIST IR 8547 dates are from the final publication; CNSA 2.0 dates are from secondary sources and are marked so in the seed.
- A profile or override change re-evaluates every active CBOM in the same transaction. A library override change also recomputes readiness (oldest first, bounded; the nightly run finishes the rest).
- There is no foreign key from the tenant `profile_id` to the platform profile table, because tenant schemas do not reference platform rows. Selection is validated in code.
- Per-environment and per-criticality overrides are not built.

### B4. Application readiness model
- **Tenant table `cbom_application_readiness`:**
  - Key: `(tenant_id, asset_id)`.
  - Columns:
    - `state` (`NO_CRYPTO_EVIDENCE | QUANTUM_VULNERABLE | IN_TRANSITION | PQC_READY`);
    - `no_evidence_reason`;
    - counts per function class × quantum class (`jsonb`);
    - `vulnerable_key_establishment`, `vulnerable_signature`;
    - `hndl_exposed boolean`;
    - `confidence smallint` with `completeness`, `freshness_days` and `coverage` stored beside it;
    - `next_deadline date`;
    - `blocker_count`, `blockers jsonb`;
    - `library_status` (`OK | UPGRADE_NEEDED | UNKNOWN | NONE`);
    - `source_bom_ids uuid[]`, `profile_id`, `profile_version`, `computed_at`.
  - Indexes: `(tenant_id, state)`, `(tenant_id, next_deadline)`, `(tenant_id, hndl_exposed) WHERE hndl_exposed`.
- **`CbomApplicationReadinessService`, the single writer:** `recompute(tenant, assetId)` and `recomputeAll(tenant)` (bounded batches).
  - **State rules:**
    - no active CBOM → `NO_CRYPTO_EVIDENCE`;
    - any `QUANTUM_VULNERABLE` key establishment or signature with no `HYBRID`/`PQC` alternative in that function → `QUANTUM_VULNERABLE`;
    - classical and hybrid/PQC both present → `IN_TRANSITION`;
    - otherwise → `PQC_READY`, and only if symmetric and hash sizes meet the profile.
  - **Confidence** = weighted (completeness from the assessment run, freshness against `cbom_tenant_settings.max_evidence_age_days` (default 90), coverage = SBOM crypto libraries explained by the CBOM).
  - **HNDL** = vulnerable key establishment and (sensitivity ≥ high, or `assets.data_secrecy_years` ≥ the profile threshold, or AI-BOM dataset sensitivity ≥ high).
  - **Recompute triggers:**
    - CBOM ingest, supersede or delete;
    - SBOM or AI-BOM ingest for the asset;
    - a change to the tenant profile or library override;
    - asset attribute changes;
    - a nightly `CbomReadinessReconcileJob` (≤ 500 assets per tenant per run).
- **Assets:** add `assets.data_secrecy_years smallint`, editable through the existing asset update API by `TENANT_ADMIN` and `INVENTORY_ADMIN`.
- **`ApplicationRiskResponse` and `BomInventoryReadService.getApplicationRisk`:**
  - Add `pqcState`, `pqcConfidence`, `hndlExposed`, `openCryptoFindings` by severity, and `nextPqcDeadline`. These are read from the rollup, with no live joins.
  - The application `riskScore` includes crypto: max(component risk, CVE risk) blended with crypto risk. Weights live in `risk_policies`.

**PR 6 decisions (as built):**
- Readiness lives in tenant V112. V110 already shipped the component columns, and V111 holds the policy tables.
- **States:** weak algorithms make an application `QUANTUM_VULNERABLE`. Hash and symmetric sizes are not checked against the profile; the weak-algorithm rules already cover them.
- **Confidence:** 50% completeness (the share of classified assets that are not `UNKNOWN`), 30% freshness (full until the maximum age, then falling linearly to zero at twice that age), 20% coverage (SBOM crypto libraries that the CBOM also declares; 100% when the SBOM has none).
- **HNDL:** vulnerable key establishment plus either CBOM sensitivity of high or above, or a data lifetime at or above the profile threshold. AI-BOM dataset sensitivity is not used yet.
- **Recompute triggers:**
  - CBOM ingest, re-evaluation and delete;
  - SBOM and AI-BOM ingest, for applications and for assets already tracked;
  - library override changes;
  - data lifetime edits;
  - the nightly `CbomReadinessReconcileJob` at 03:20 UTC, ≤ 500 per tenant, oldest first. It also writes the daily snapshot.
- **Data lifetime:** there is no general asset update API, so `PUT /applications/{assetId}/data-secrecy` (`TENANT_ADMIN`, `INVENTORY_ADMIN`) sets it. `Asset` has no JPA field for it.
- **Owner filter:** it uses the effective ownership cache, not free-text `owner_team`.
- **`ApplicationRiskResponse`:** it gains `pqcState`, `pqcConfidence`, `hndlExposed` and `nextPqcDeadline`. Open crypto findings by severity and the risk-score blend are not added (open decision 2 stays open; risk stays max(component, CVE, crypto)).

### B5. Cross-BOM: crypto library catalog
- **Platform table `platform.crypto_library_catalog`:** package identity (purl type and name, CPE vendor and product), PQC support per algorithm (`ml_kem`, `ml_dsa`, `slh_dsa`, `hybrid_tls`) with `min_version` and version scheme, `source_url`, `reviewed_at`, `catalog_version`. Seeded with OpenSSL, BoringSSL, AWS-LC, Bouncy Castle (Java and .NET), Go stdlib, JDK, liboqs, wolfSSL, rustls/aws-lc-rs, libsodium and .NET.
- **Platform owner API:** `GET`/`PUT /api/platform/crypto-library-catalog`. Tenants read it through `GET /api/crypto-library-catalog`, which is reference data that resolves no tenant, like `/api/ai-frameworks`.
- **Tenant overrides:** a tenant table `crypto_library_overrides` holds `(tenant_id, purl_name, status, note)` for in-house forks.
- **`CryptoLibraryReadinessService`:**
  - Matches the asset's active SBOM components (purl/CPE through existing normalisation) and CBOM `LIBRARY` components to the catalog.
  - Produces `library_status`, the blocker entries (`LIBRARY_UPGRADE_NEEDED`, `LIBRARY_VERSION_UNKNOWN`) and the coverage input.
  - A tenant's SBOM data is never written to platform tables.
- **Crypto-blind applications:** crypto libraries present in the SBOM but no active CBOM gives `NO_CRYPTO_EVIDENCE` with `no_evidence_reason = CRYPTO_LIBRARIES_WITHOUT_CBOM`.

### B6. Policy profiles, deadlines and replacements
- **Platform table `platform.pqc_policy_profiles`:** NIST IR 8547, CNSA 2.0 and a blank custom profile.
  - Each profile holds per-function deadlines (`deprecate_after`, `disallow_after`), a minimum classical key size, an HNDL secrecy threshold in years, a version and a citation URL.
  - Dates are checked against the published documents before seeding.
- **Tenant table `cbom_policy_selection`:** `(tenant_id, profile_id, profile_version, overrides jsonb)`.
  - Overrides may only tighten: earlier dates, larger sizes, lower HNDL threshold.
  - Per-environment and per-criticality overrides are allowed.
  - Validation rejects any loosening.
- **`CbomDeadlineService`:** stamps each `CBOM-QUANTUM-VULNERABLE` or `CBOM-WEAK-*` finding with `due_date`, `profile_id` and `recommended_replacement`.
  - The replacement comes from the rule package replacement map: key establishment → `X25519MLKEM768` then `ML-KEM-768`; signatures → `ML-DSA-65` (`SLH-DSA` for long-lived signing); RSA encryption → ML-KEM plus AEAD.
  - The canonical finding due date uses the earlier of the profile date and the SLA.
- **PQC campaigns:** `CbomEnterpriseService` orders members by due date, then HNDL, then criticality. Campaign creation accepts `state`, `hndlOnly`, `department` and `ownerTeamId` scopes.

### B7. API surface (final)
All routes are under `/api/bom/cbom`, tenant-scoped, read by all tenant roles. Writes as noted.

| Method and path | Purpose |
|---|---|
| `GET /applications?state&department&environment&criticality&ownerTeamId&hndl&q&cursor&limit` | Readiness grid (keyset paged) |
| `GET /applications/summary` | Counts per state, HNDL count, crypto-blind count |
| `GET /applications/{assetId}` | Detail: state, confidence inputs, function breakdown, assets per function, libraries, blockers, evidence sources, campaign status |
| `GET /applications/{assetId}/cbom?specVersion=1.6\|1.7` | Merged CycloneDX CBOM export, schema-validated, audited |
| `GET /applications/{assetId}/report?format=json\|html\|pdf\|csv` | Readiness report |
| `GET /portfolio/readiness?groupBy=department\|ownerTeam\|environment\|businessCriticality` | Heatmap |
| `GET /portfolio/readiness/trend?days=180` | Burn-down from daily snapshots |
| `GET`/`PUT /policy-profile` | Tenant profile selection and overrides (`TENANT_ADMIN`) |
| `GET`/`PUT /library-overrides` | Tenant library overrides (`TENANT_ADMIN`) |
| `POST /pqc/campaigns` | Extended scopes (B6) |
| `GET /api/crypto-library-catalog` | Reference catalog (read) |
| `GET`/`PUT /api/platform/crypto-library-catalog` | Platform owner |

Removed: `/diff`, `/governance/pqc-readiness`, `/assessment-backfill`, `/findings/{id}/accept`, `/api/platform/cbom/assessment-backfill`.

### B8. Reports, exports and snapshots
- **`CbomExportService`, a new service:** merges the active CBOMs of an asset into one CycloneDX document.
  - Components are deduplicated by canonical identity, and `bom-ref`s are kept with a source-prefix.
  - Each component carries its source BOM in `properties` (`scoutgrid:source-bom`).
  - Output is validated with `CbomSchemaValidator` before it is returned.
- **`CbomReportService`:** adds an application readiness report (schema 2.0) and portfolio report, with PDF via OpenHTMLtoPDF and CSV. Each report includes the checksum, rule-package digest and profile version.
- **Daily snapshots:** `CbomVisibilityService` also writes per-tenant readiness counts by state and department to `cbom_readiness_snapshots` (tenant table).

**PR 8 decisions (as built):**
- **Export:** the source documents are not stored, so the export rebuilds components from the stored rows. Identity is asset type, name, primitive, parameter set, size, curve, mode, padding, protocol version, material type, library purl and version, and certificate subject, issuer and expiry. A merged component lists every source document as a `scoutgrid:source-bom` property. An export that fails the schema returns 500 `CBOM_EXPORT_INVALID` with the issues.
- **Report:** the readiness report is produced on demand (`CbomReadinessReportService`) as JSON, CSV or HTML. It is not a stored `CbomReportService` artifact, so it has no retention. It carries the schema `scoutgrid.cbom.application-readiness/2.0`, the profile, the rule-package digest and a SHA-256 of its JSON body, which is also sent as `X-Report-Checksum`. Both export and report are audited.
- **PDF:** not built (open decision 4). The HTML report prints.
- **Snapshots:** written by the readiness reconcile job, not by `CbomVisibilityService`. Each run replaces the day.
- **Burn-down:** shown as a snapshot table, like the existing posture trend. There is no chart and no profile target line yet.
- **Finding detail:** the migration block reads `GET /api/bom/cbom/findings/{cbomFindingId}/migration?findingId=` and shows campaign membership through `campaign_findings`.
- **Campaign scopes:** the B6 campaign scopes (`state`, `hndlOnly`, `department`, `ownerTeamId`) are not built.

### B9. Schema summary
- **Tenant migration (tenant V110):**
  - alter `cbom_components` (B1 columns, drop duplicates);
  - new `cbom_application_readiness`, `crypto_library_overrides`, `cbom_policy_selection`, `cbom_readiness_snapshots`;
  - `assets.data_secrecy_years`;
  - finding columns `due_date`, `profile_id`, `recommended_replacement` on `cbom_risk_findings`;
  - `cbom_tenant_settings.max_evidence_age_days`;
  - unique keys for the upserts;
  - drop `UNKNOWN` from the asset-type check.
- **Platform migration (platform V52):** `crypto_library_catalog` and `pqc_policy_profiles` with seeds.
- **Every new tenant table:** `tenant_id`, `FORCE ROW LEVEL SECURITY`, `tenant_isolation` policy.

### B10. Backend tests
- **Parser:** spec-conformant 1.6 and 1.7 fixtures for each asset type, including refs, cipher suites and libraries. Non-spec documents are rejected with validation issues.
- **Classifier and rules:** a table-driven test over the identity table (OID, name and family variants), covering hybrid, PQC, weak and edge sizes.
- **Ingestion:**
  - set-based path correctness: new, changed, unchanged, gone;
  - idempotent retry after a mid-chunk failure;
  - readers keep the old version until the switch;
  - checksum skip;
  - quota enforcement on upload and push.
- **Fairness:** a two-tenant IT where tenant A's 100k import does not starve tenant B's small push.
- **Readiness:** state transitions, confidence, HNDL and crypto-blind cases, and recompute on each trigger.
- **Catalog and profiles:** the catalog holds no tenant data (structural test); a tenant can't loosen a profile; deadlines are stamped.
- **Isolation:** a two-tenant controller IT per new endpoint, plus worker isolation.
- **Export:** the output validates against both schemas.
- **Benchmark:** as in B3.

## 4. Frontend changes

Root `frontend/src/`. Follow the UI 2.0 standard. Readiness is always shown as text plus a dot, never colour alone. The mockups map to the panels below.

### F1. API client and types
- **`api/client.ts`:**
  - Add `getCbomApplications`, `getCbomApplicationSummary`, `getCbomApplication`, `downloadCbomApplicationExport`, `downloadCbomApplicationReport`, `getCbomPortfolioReadiness`, `getCbomReadinessTrend`, `get/putCbomPolicyProfile`, `get/putCryptoLibraryOverrides`, `getCryptoLibraryCatalog`, and `getIngestionJob` (if no hook exists).
  - Remove `getCbomPqcReadiness`, `/bom/cbom/diff` and backfill calls.
- **`features/cbom/types.ts`:**
  - Add `PqcState`, `CbomApplicationReadiness`, `CbomApplicationDetail`, `CbomReadinessSummary`, `PqcPolicyProfile`, `CryptoLibraryStatus`, `CbomPortfolioReadiness`.
  - Remove `CbomPqcReadiness`.
  - Extend `ApplicationRiskSummary` with the B4 fields.
- **`features/cbom/queries.ts`, new:** TanStack Query hooks with tenant-scoped keys `['cbom', tenantId, …]`. Invalidate on ingestion-job completion.
- **`features/cbom/labels.ts`:** state labels, function labels, replacement labels, HNDL copy.

### F2. Shared readiness components (`features/cbom/readiness/`)
- **`PqcStatePill`:** dot plus label, with a hollow dot for no evidence and an optional reason line.
- **`HndlTag`** and **`LibraryStatusCell`** (✓ / ✗ / ? plus the library text).
- **`ConfidenceMeter`:** percentage plus a tooltip listing completeness, freshness and coverage.
- **`StaleEvidenceBanner`** and **`NoCryptoEvidenceState`:** actions are Upload CBOM, Request from supplier, Set up CI push.
- These live in the feature directory. No new shared primitives, unless approved under the UI standard.

### F3. Applications dashboard (`features/inventory/ApplicationsDashboard.tsx`), mock screen 1
- Add a PQC readiness stat tile from `getCbomApplicationSummary`.
- Add **PQC readiness** and **Confidence** columns from the extended `ApplicationRiskSummary`.

### F4. Application readiness segment, mock screen 2
- `pages/BomInventoryPage.tsx`: add a segment `{ value: 'app-readiness', label: 'Application readiness' }` after Cryptographic inventory, with a URL-synced view parameter.
- **New `features/cbom/ApplicationReadinessPanel.tsx`** (split to stay under ~300 lines):
  - **Profile banner** with a Change profile action (`TENANT_ADMIN` only), linking to F9.
  - **Summary cards** per state.
  - **Toolbar:** search, state, department, environment, criticality, owner team, HNDL.
  - **Grid columns:** Application, Crit., Owner, Readiness, Conf., Key exchange vulnerable (plus HNDL), Signatures vulnerable, PQC libs, CBOM age, Deadline or Request CBOM.
  - **Behaviour:** filters sync to the URL, paging is keyset, export is CSV, and clicking a row opens F5.

### F5. Application detail, PQC readiness tab, mock screen 3
- `features/inventory/ApplicationDetailPanel.tsx`: add a tab `'pqc'`, labelled **PQC readiness**.
- **New `features/cbom/ApplicationPqcTab.tsx`:**
  - stat cards for readiness, confidence, next deadline and blockers;
  - a by-function table with found algorithms and recommended replacements;
  - a crypto libraries table (from the SBOM);
  - evidence sources (CBOM, SBOM and AI-BOM versions, data lifetime);
  - actions: View crypto assets (filters the Cryptographic inventory by asset), Blast radius (existing `CbomBlastRadius`), Add to PQC campaign (existing `CryptoCampaignDialog`, pre-scoped), Export CBOM, Readiness report.
- **Data lifetime:** an inline editor for `data_secrecy_years`, for `TENANT_ADMIN` and `INVENTORY_ADMIN`.
- **No CBOM:** renders `NoCryptoEvidenceState`.

### F6. Portfolio & PQC, mock screen 4
- `features/cbom/CbomPortfolioPanel.tsx`: add a readiness heatmap table, with group-by, bars plus counts and a click-through to F4 filtered.
- Add a burn-down chart from `getCbomReadinessTrend`, with a profile target line, built with the charting already used in the app. Follow the dataviz rules: label values, and don't rely on colour alone.

### F7. Cryptographic posture card, mock screen 5
- `features/cbom/CbomOverviewPanel.tsx`: replace the quantum-vulnerable stat with an **Application PQC readiness** card (counts per state, segmented bar, HNDL and crypto-blind lines, link to F4).

### F8. Crypto finding detail, mock screen 6
- Add a Migration block to the finding detail for `CRYPTO` findings (`pages/FindingDetailPage.tsx` via a new `features/cbom/CryptoMigrationBlock.tsx`). It shows the profile, due and disallow dates, the replacement, library blockers, HNDL urgency and campaign membership.

### F9. Settings
- **BOM Management → CBOM governance (`pages/BomManagementPage.tsx`):**
  - Remove the readiness cards.
  - Add a **PQC policy profile** panel (`features/cbom/PolicyProfilePanel.tsx`) for profile selection and tighten-only overrides. Validation errors come from the API.
  - Add a **Crypto library overrides** panel (`features/cbom/LibraryOverridesPanel.tsx`) that shows the catalog read-only with tenant overrides.
  - Add a **max evidence age** setting.
- **`CbomRulesPanel`:** a per-rule enable toggle for optional rules.

### F10. Asynchronous upload experience
- The BOM upload UI and `IngestionPage` handle `202 {jobId}`. They show job progress (queued, processing with a chunk count, done, failed with validation issues) and refresh the CBOM queries on completion.
- Validation issues from the schema validator are listed per field path.

### F11. Remove legacy frontend code
- Remove the readiness cards and high-priority list in `BomManagementPage.tsx`.
- Point `CbomDiffPanel` at the semantic diff endpoint.
- Remove the backfill UI, if any.
- Remove the `CbomPqcReadiness` type and its query.
- `main` already has `CbomPqcReadinessBlogPage` in `pages/DemoPublicPages.tsx`, routed at `/demo/blog/post-quantum-readiness-starts-with-a-list`. Decide whether it stays. If it does, its claims must match what this plan delivers (checked in PR 9).

**PR 7 decisions (as built):**
- **Readiness segment:** the view lives in the `bomView` query parameter. Filters, and the selected application (`pqcApp`), are also in the URL. The grid pages with Load more.
- **CSV export:** built in the browser from the loaded rows, with formula characters neutralised.
- **Readiness tab:** the actions are Export CBOM and the readiness report. View crypto assets, Blast radius and Add to PQC campaign are not on the tab yet.
- **Applications dashboard:** the PQC tile is computed from the `application-risk` rows, so no extra request is made.
- **Shared parts:** they live in `features/cbom/readiness/`. Their styles are inventory-family classes (`cbom-pqc-*`), not new shared primitives.

### F12. Frontend tests
- Vitest page tests for `ApplicationReadinessPanel` (render, filter, row click), `ApplicationPqcTab` (vulnerable, ready and no-evidence variants), `PolicyProfilePanel` (tighten-only error), and the upload job states.
- Update `CbomPanels.test.tsx` and `GovernancePanels.test.tsx`.
- Journey, visual and axe checks for the new segment and tab, with screenshots attached to the PR.

## 5. Delivery order (PRs)

| # | PR | Contents | Depends on |
|---|---|---|---|
| 1 | Remove legacy | Section 2 backend and frontend removals, doc wording fix. Rebuild on `main`: the earlier attempt on the old base is kept as `SG-backups/cbom-pqc-pr1-20261218/pr1-remove-legacy.patch` for reference | — |
| 2 | Parser and model | B1, B9 component columns, B10 parser tests | 1 |
| 3 | Classifier and rules | B2, rule package 2.0.0, B10 rule tests | 2 |
| 4 | Scalable ingestion | B3, quotas on all paths, F10, benchmark and fairness ITs; remove the synchronous `POST /api/bom/upload`; CI push moves to jobs | 2 |
| 5 | Library catalog and profiles | B5, B6, platform tables, F9 | 3 |
| 6 | Readiness model and API | B4, B7, readiness ITs, isolation ITs | 3, 4, 5 |
| 7 | Readiness UI | F1-F5, F7, F12 | 6 |
| 8 | Portfolio, finding detail, exports | B8, F6, F8, export tests | 6 |
| 9 | Demo data and docs | Demo seeds ingest fixture files through the pipeline; update `docs/business-logic-guide.md`, `docs/database.md` and both `CLAUDE.md` files | 8 |

PRs 3 and 4 can run in parallel after PR 2.

**PR 9 decisions (as built):**
- The two demo CBOMs (`demo-data/checkout-crypto.cbom.json`, `partner-gateway.cbom.json`) were rewritten as CycloneDX 1.6 documents with `cryptoProperties` and are ingested through `CbomIngestionService`. The synthetic `cbom_components`, `cbom_risk_findings` and `cbom_posture_summary` inserts are gone; components, findings, posture and readiness are what the pipeline produces. `CbomFixtureConformanceTest` keeps both files schema-valid.
- The AI-BOM and SBOM demo seeds keep their SQL. Only the synthetic CBOM SQL was in scope (section 2).
- Open decision 5: the blog page stays. Its asset classes now list hybrid separately (six classes), it describes per-application readiness and profiles, and the rule-package "notice and grace period" claim is removed.

## 6. Decisions (resolved December 20, 2026)

1. **Catalog ownership:** the platform owner (`PLATFORM_OWNER`) keeps the shared library catalog current, reviewing it quarterly. A tenant admin (`TENANT_ADMIN`) can override a library's status for their own workspace only (`PUT /api/bom/cbom/library-overrides`, `crypto_library_overrides`, UI `LibraryOverridesPanel`); overrides never change the shared catalog.
2. **Crypto in application risk:** crypto risk counts at a weight of 0.5 towards the application risk score (`app.cbom.crypto-risk-weight`, 0 to 1), and the full crypto score is always shown separately as `cryptoRiskScore`.
3. **`max-components` default:** 100,000 (`app.cbom.max-components`); a larger CBOM is refused with `CbomTooManyComponentsException`, not split.
4. **PDF library:** OpenHTMLtoPDF (`openhtmltopdf-pdfbox` 1.0.10). `GET .../report?format=pdf` renders the HTML report; the Applications export panel has a PDF button.
5. **Blog page:** stays (see PR 9).
