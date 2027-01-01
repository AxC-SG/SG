# CLAUDE.md

## CBOM/PQC forward integration

The packaged heads are platform V62 (`search_database_private_link_fact`) and tenant V121 (`cbom_policy_shipping`; see "CBOM policy flow" in the root `CLAUDE.md`). Main's applied AgentCore V53 remains unchanged; crypto catalog migrations follow it at V54–V56, V58 and V59, and tenant CBOM migrations are V115–V117 and V119–V121. The migration catalog test verifies both heads. Local lab databases that received unpublished SQL-preserving upgrades under different version labels need a separately reviewed preserving reconciliation before using the merged migration runner. Do not reset, rebuild, or rewrite an existing database to align those labels. This source integration does not qualify deployment or lift any release block.


## Ownership Release 2 integration — November 17, 2026

The combined ownership/AWS/CI/CD candidate is **lab-only and release-blocked**. Packaged heads are now platform V62 and tenant V121 (V16/V27 at this integration); base and prod
schema bounds must agree with `TenantSchemaCompatibility` and the packaged catalog. Preserve Spring injection of the
runtime-role guard in AWS and GCP discovery: API and schema-migrator nodes must not sweep scheduled discovery.
`CloudDiscoveryRuntimeRoleTest` covers the wiring for both providers and all three roles.
V26 drops existing campaign recipient email without backfill; new CUSTOM email writes require tenant encryption. The user
accepted these limitations for lab-only integration, retaining the release block. Ownership has one model since the
November 25, 2026 cleanup (no per-domain authority switch or read waves); campaign ledger writes and the worker
reconciler always run, and cron `-` stops only the reconciler. V27 is a forward migration and is incompatible with simply restoring the V23 binary. Do not modify
applied migrations or shared/deployed data to make local tests pass. Deployment and live qualification remain pending.

> **Current prerequisite contract (October 21, 2026):** release is not qualified. Generic Azure, local archive operations, runtime evidence and destructive tenant purge remain contained (tenant OSV correlation was released December 12, 2026: OSV advisories publish and correlate like GHSA); Fix Intelligence and the patch connectors are re-enabled (tenant V9) but not yet release-qualified; deployed pilot generative assistance remains off. The unsupported Patch Management mock forms and credential-logging handlers have been retired. Documentation completion is not release qualification.

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

> The root `../CLAUDE.md` contains full project conventions, architecture, scheduling, and the never-touch list. This file adds backend-specific runtime detail.

## UI 2.0 integration contract (October 28, 2026)

The frontend migration is complete: app/auth routes share UI 2.0 and `/demo` content retains its public boundary. Backend APIs, DTOs, authorization, tenant scoping and schema were not redesigned by that migration. Preserve those contracts when adding screens; do not enable contained capabilities or add mock success responses to match a design.

Keep feature behavior server-authorized and report unavailable/permission/validation/error states explicitly. Shared UI architecture or interaction changes require the user's approval during development with alternatives, pros/cons and an app-wide consistency plan.

## Commands

See [local setup](../README.md#backend). The base configuration does not supply APP_ENVIRONMENT or APP_RUNTIME_ROLE; both must be explicit. Copy the ignored local profile from its committed example before using it, and configure private signing/encryption material for browser flows.

```bash
# Run the API server (port 8080, default profile)
mvn spring-boot:run

# Run with configured local example profile and local secrets
mvn spring-boot:run -Dspring-boot.run.profiles=local

# Unit tests only (Surefire; excludes *PostgresIntegrationTest.java)
mvn test

# Unit + Postgres integration tests (Failsafe; requires local Postgres)
mvn -Ppostgres-it verify

# Run a single test class
mvn test -Dtest=MyServiceTest

# Run a single Postgres IT class
mvn -Ppostgres-it verify -Dit.test=MyServicePostgresIntegrationTest

# Remove old packaged migration resources before bootstrapping a fresh development DB
mvn clean
```

## Authentication and request auth model

### JWT modes and current authority

`APP_JWT_AUTH_MODE` selects `LOCAL` or `EXTERNAL` in `JwtDecoderConfig`. LOCAL uses a configured local issuer and at least 32 bytes of HMAC secret, without external issuer/JWK settings. EXTERNAL requires an issuer URI and no local HMAC secret; its JWK URI is optional. Both validate issuer, audience and `token_use=access`. Local login, setup and context-token issuance require LOCAL mode; EXTERNAL does not issue local tokens.

`JwtTenantAuthenticationService` checks the current ACTIVE user, stored global grants (including supported owner aliases/compatibility state), and current membership or support grant on each authentication. Human role claims do not create global grants or tenant membership. A stale PLATFORM_OWNER claim without current stored ownership is rejected. `TenantRolePolicy` allows only `TENANT_ADMIN`, `INVENTORY_ADMIN`, `SECURITY_ANALYST` and `READ_ONLY_AUDITOR` for membership assignment and consumption; platform, compatibility and machine roles cannot be assigned as tenant roles.

Tenant claims select a registered workspace; they do not authorize it. A platform owner entering a tenant must carry an explicit current membership or support mode/reference. Revoked/expired support or membership and inactive users fail on revalidation. SERVICE_ACCOUNT tokens must claim only that role and select an explicit tenant; `ServiceAccountJwtAuthorizationService` requires an ACTIVE, same-tenant registry entry keyed by the verified JWT subject. The registry key ID alone is not a credential.

### Local API-key compatibility

`ApiKeyAuthenticationFilter` still supports `X-API-Key` only when `APP_ALLOW_API_KEY_AUTH=true` and an actual `APP_API_KEY` is configured (empty by default). It grants OPERATOR/SECURITY_ANALYST; a matching `X-Creator-Key`, or an unconfigured creator key, additionally grants CREATOR/PLATFORM_OWNER/TENANT_ADMIN/INVENTORY_ADMIN. `X-User-ID` selects the local identity, default `local-analyst`. These are local compatibility authorities, not the deployed JWT authority model. Deployed validation rejects API-key auth and creator-key configuration. A Bearer failure never falls back to API-key authentication.

### Public and protected endpoints

`SecurityConfig` permits OPTIONS, health/readiness/liveness/info, POST login/setup-password/setup-session and demo-requests, GET `/api/auth/csrf`, and GET/POST demo-invite and tenant-invite exchange routes. Public exchange does not bypass token/lifecycle checks. Setup-password uses its setup cookie plus CSRF; verified header authentication bypasses CSRF only after successful authentication, with setup-password explicitly excluded.

Other actuator routes and `/api/**` require authentication, with additional route/controller/service checks. `/api/platform/**` and `/api/operations/**` require PLATFORM_OWNER; GET operations quality and software-identity search also admit the listed tenant reader/admin roles in `SecurityConfig`. `/api/auth/context` and `/api/me` require authentication. `/api/fix-intelligence/**` requires authentication (the former denyAll rule was removed when Fix Intelligence shipped); writes are role-checked in `FixIntelligenceController` (create/edit `TENANT_ADMIN`/`SECURITY_ANALYST`, approve/retire `TENANT_ADMIN`, and the approver must differ from the proposer). Static host-context evidence requires SERVICE_ACCOUNT plus producer/principal binding; runtime ingestion/read paths remain HTTP 410 / `RUNTIME_OUT_OF_SCOPE`.

## Multi-tenancy

`TenantAwareDataSource` wraps every connection from the HikariCP pool and runs:
```sql
SELECT set_config('app.current_tenant_id', '<uuid>', FALSE);
SELECT set_config('search_path', '<tenant_schema>,platform', FALSE);
```
On connection close it resets both; a failed reset or unfinished transaction causes physical connection eviction/abort. Platform work uses `platform,public`; required but absent tenant context gets a sentinel UUID that cannot match tenant rows. Search path chooses the schema; forced RLS and the restricted role enforce row isolation. `TenantSchemaExecutionService` rejects tenant/schema switches through its scoped runner inside an active transaction (FAIL is the only accepted mode). Establish platform scope before starting its transaction as well.

`TenantContext` (thread-local) carries the current tenant UUID and schema name. `ApiKeyAuthenticationFilter` calls `TenantContext.clear()` in a `finally` block. JWT auth sets `TenantContext.setCurrentTenantId(actor.tenantId())` inside the filter.

`TenantResolutionFilter` is a servlet filter before the security chain; JWT authentication then installs the revalidated tenant ID **and schema** before downstream transactions. Header selection requires explicit `APP_ALLOW_HEADER_TENANT_SELECTION=true`; it is disabled in the base and deployed profiles and is not enabled by the committed local example. It cannot override JWT details installed by the auth filter. Deployed requests never fall back to a default workspace.

### Tenant context must be set BEFORE the transaction begins (critical invariant)

`TenantAwareDataSource` pins a connection's `search_path` (and `app.current_tenant_id`) **at the moment the connection is acquired**, from whatever `TenantContext` holds then — it does not re-read on later queries. A Spring transaction binds its connection at the start of the transaction. Therefore the tenant must be selected *before* the transaction opens.

This is fine for HTTP-invoked code: the auth filter sets `TenantContext` before any `@Transactional` controller/service method runs, so the bound connection already points at the right schema.

It is a trap for **background code** (scheduled jobs, async workers, `@PostConstruct`). A method shaped like this:

```java
@Transactional                                   // transaction (and connection) bound FIRST...
public X doWork(Tenant tenant) {
    return tenantSchemaExecutionService.run(tenant, () -> { ... });  // ...context switched too LATE
}
```

historically ran with a connection pinned before context selection. The current `TenantSchemaExecutionService` rejects the tenant/schema switch in an active transaction, so this pattern now fails explicitly. Missing context also fails closed under required-tenant RLS. Always establish context first rather than relying on a mid-transaction switch.

Correct pattern — context first, transaction inside:

```java
public X doWork(Tenant tenant) {                 // no method-level @Transactional
    return tenantSchemaExecutionService.run(tenant, () ->
        transactionTemplate.execute(status -> { ... }));   // tx opens with context already set
}
```

Equivalently, wrap the call at the background call site in `tenantSchemaExecutionService.run(tenant, () -> service.theTransactionalMethod(...))`. Audit any `@Transactional` method that calls `tenantSchemaExecutionService.run(...)` internally and is reachable from a scheduled/async path.

A scheduled poller/drain over a **per-tenant** table (`ingestion_jobs`, `finding_delta_queue`, etc.) must iterate `tenantService.listActiveTenants()` and run each tenant's claim+process inside `run(tenant, …)` — the scheduler thread carries no tenant context. A bare drain cannot safely select customer work.

### AI Grid reporting boundaries

`GET /api/ai-frameworks` reads global platform reference data and deliberately does not resolve a tenant, so a platform owner can use framework labels and filters before entering a workspace. `GET /api/ai-framework-coverage` and `/api/ai-assessment-states/latest` are tenant-bound and must route through `AiGridController.tenant()`.

The customer-facing assessment vocabulary is derived centrally by `AiGridFindingService.AssessmentResult.deriveAssessmentState`: `PASS`/`FAIL` remain direct; `OUT_OF_SCOPE`, `CAPABILITY_UNAVAILABLE`, and `NOT_APPLICABLE` become `NOT_ASSESSED`; evidence collection errors and incomplete/stale evidence become `UNKNOWN`. `AiGridApiService.latestAssessmentStates()` applies that same derivation to each policy version's latest run and returns per-state totals—do not duplicate the mapping in SQL or another controller.

`AiGridManifestApprovalService` remains the tenant control plane for approved manifests and component allowlists. Manifest approval requires an agent/version relationship and active listed components.

### Runtime telemetry deferred

Runtime event/log collection, execution evaluation, curated activity summaries, readiness reporting, and findings are outside the current release. `AiRuntimeScope` hard-blocks runtime admission/read paths even when a flag is enabled. The scheduled adapter worker never claims work, static scans skip the runtime evaluator, and Copilot permission checks never query transcripts. Startup rejects an enabled runtime flag in every environment. Fresh tenant V1 starts without runtime history and the retention scheduler is disabled; the standalone runtime-exclusion doc was archived outside the repo under `Other Docs/Archive/`; see `../docs/business-logic-guide.md#ai-security--ai-grid-pipeline`.


## Database migrations

There are **two independent Flyway migration lines**, each restarted at a fresh `V1` baseline by a one-time migration-history reset — do not mix them up:

- **Platform/public:** `src/main/resources/db/migration/postgres_reset/V1__platform_schema.sql` owns public/platform DDL, migration-owned reference seeds, and the empty `tenant_default` schema. Every file starts with `-- migration-guard: platform-only`. No AGCF-RT distributions are seeded; any catalog distributions with runtime evaluation modes are unavailable, DISABLED, PAUSED, and unpinned.
- **Tenant:** `src/main/resources/db/migration/tenant/V1__tenant_schema.sql` owns the complete tenant DDL, RLS, constraints, and budget seed. Each tenant has its own `tenant_schema_history`, applied by the tenant control plane or `ProductionBootstrapCli`; application startup Flyway does not apply this line. The baseline uses `${tenantSchema}` and `${tenantId}` and starts without customer/runtime data.
- Current packaged targets are platform **V62** and tenant **V121**, independently resolved by `PackagedMigrationCatalog`. The next platform migration is V63 and the next tenant migration is V122; each must update `MigrationCatalogTest`. This binary requires exactly tenant V121 (`TenantSchemaCompatibility` minimum and maximum, and the `application.yml` / `application-prod.yml` bounds), including V121 (CBOM policy state, no rule-package pinning, versions recorded with each result), V120 (IKEv2 transforms and the CBOM reader version), V119 (evidence behind a "PQC-ready" crypto library override), V118 (one on/off choice per AI policy, `findings.suppressed_by_policy_id`), V114 (tenant crypto library override minimum versions), V113 (spec-declared CBOM component properties), V112 (application PQC readiness, readiness snapshots, `assets.data_secrecy_years`), V111 (tenant PQC profile selection, crypto library overrides, CBOM finding deadlines), V110 (CycloneDX 1.6/1.7 CBOM component fields, quantum and function classes, optional-rule disabling), V104–V109 (BOM evaluation jobs, application component findings and finding automation), V103 (selections, parameters, scopes, overrides and unreferenced assessments of the AI Grid rules platform V41 and V42 deleted are removed), V102 (AI posture findings of the AI Grid rules platform V41 and V42 deleted are closed), V101 (malicious-package owner email outbox and its `findings` insert trigger), V100 (stored Risk reasons, deadline clock columns, `findings_score_version`, the recommended Findings Score configuration for every tenant and the `RISK_RESCORE` triggers), V99 (asset linking phases 3–7: exclusions, reader switches, linking stats, AI artifact groups, lowercase Azure AI IDs), V98 (asset linking layer), V97 (AI Grid preview results), V96 (free-text finding assignee and investigation lead dropped; the assignee and lead are workspace members), V95 (inventory revision bumped once per transaction), V94 (AI artifact owner columns and AI Grid owner history dropped), V93 (campaign owner-at-add without pending migration), V92 and V91 (legacy owner label and rule tables dropped), V81 (ownership-only `inventory_components` updates no longer bump the intelligence revision), the ownership tables (V27 campaign software scope, V26 campaign ledger cleanup, V25 cloud tags as text, V24 Release 2 columns, V21 identity and teams, V22 ownership core, V23 projection columns), durable BOM uploads (V20), the CBOM tables through V19 and Fix Intelligence and patch management tables, GCP discovery tables, the ticketing framework (Jira connector, per-finding ticket provider and sync watermark), bounded retention progress and intelligence revision eligibility; a configured lower minimum cannot bypass that floor. The last observed deployed backend predates the development history reset; actual deployed histories remain unverified. Fresh reset-history V5→V6 tests do not prove deployed upgrade or rollback compatibility.
- This explicitly authorized development reset includes all changes from the former platform V1–V10 and tenant V1–V17 histories. Use a fresh database and `mvn clean` to remove stale packaged migration resources. Baselines are not idempotent repair scripts: do not replay them against existing tables or use `flyway:repair` to adopt the reset. `baseline-on-migrate` stays false.
- Outside this one-time reset, never edit an already-applied migration; add the next version instead.

## Key env vars for local dev

Copy `src/main/resources/application-local.example.yml` to the ignored `application-local.yml` when using the local profile. `application.yml` imports `backend/.env.local`; generate secrets locally from `.env.example`. Set APP_ENVIRONMENT=local explicitly if not using the example. The example does not enable header selection or disable required tenant context. Configure LOCAL signing before using browser login.

| Env var | Purpose | Local default |
|---|---|---|
| `DB_URL` | JDBC URL | `jdbc:postgresql://localhost:5432/vulnwatch` |
| `APP_JWT_AUTH_MODE` | Explicit `LOCAL` or `EXTERNAL` contract | `LOCAL` |
| `APP_JWT_LOCAL_ISSUER` | Issuer for locally issued access tokens | `urn:scoutgrid:local` |
| `APP_JWT_HMAC_SECRET` | Local signing/verification secret, at least 32 bytes | (empty; must be configured for local tokens) |
| `APP_JWT_ISSUER_URI` | Required issuer for `EXTERNAL` mode | (empty) |
| `APP_SECURITY_JWT_AUDIENCE` | Required expected access-token audience | `scoutgrid-api` |
| `APP_JWT_ROLES_CLAIM` | Role claim name (not human grant authority) | `roles` |
| `APP_ALLOW_HEADER_TENANT_SELECTION` | Trust `X-Tenant-ID` header | `false` (explicit opt-in only) |
| `APP_REQUIRE_TENANT_CONTEXT` | Enforce tenant context on every request | `true` |
| `APP_ALLOW_API_KEY_AUTH` | Enable X-API-Key auth path | `true` |
| `APP_TENANT_KEY_WRAPPER` | Per-tenant data-key wrapper for ownership PII and directory data: `disabled` or `local` | `disabled` (directory writes fail closed with 503); `local` is refused unless `APP_ENVIRONMENT` is local/test |
| `APP_TENANT_KEY_LOCAL_MASTER_KEY` | Master key for the `local` wrapper | (empty) |
| `APP_OWNERSHIP_CACHE_IMMEDIATE_MAX_ROWS` | Most effective-cache rows one ownership change refreshes right after it commits (owner filters, grouping and counts always read the cache); a broader change waits for the per-minute job; `0` leaves every change to the job | `500` |
| `app.ownership.servicenow.directory-enabled` | ServiceNow identity-source configuration, connection test, preview, enable, resume, sync-now and the scheduled directory sync (Phase 0B §1). Pause and disable always work. Not to be enabled outside test tenants until a representative instance is validated | `false` |
| `app.ownership.entra.directory-enabled` / `app.ownership.okta.directory-enabled` (`APP_OWNERSHIP_ENTRA_DIRECTORY_ENABLED`, `APP_OWNERSHIP_OKTA_DIRECTORY_ENABLED`) | Entra ID and Okta identity-source configuration, test, preview, enable, resume and sync-now, per kind. Each kind also needs its provider client (a kind without one returns 409 `PROVIDER_NOT_AVAILABLE`). The `DirectorySyncScheduler` (the single scheduled entry for every kind, cron `app.ownership.servicenow.directory-sync.cron`) runs the enabled kinds on the five-minute UTC schedule. Pause and disable always work | `false` |
| `app.ownership.cloud.producer-enabled` | AWS/GCP ownership producer after discovery syncs, GCP `projects.get` label reads, and the 15-minute-to-7-day connector interval rule (Phase 0B §2). Claims count as soon as they are published | `false` |
| `OPENAI_API_KEY` | Optional credential for explicitly enabled local assistance | empty; key alone never enables it |
| `NVD_API_KEY` | NVD rate-limited API key | (empty = unauthenticated) |
| `GITHUB_API_TOKEN` | GitHub token for SBOM/GHSA | resolved from `backend/secrets/github-api-token` |

`GenerativeAssistancePolicy` defaults assistance off (`OPENAI_ENABLED=false`) and refuses deployed production/preproduction assistance before resolving any key alias. Startup rejects pilot enablement. Deterministic recommendations/fallbacks remain available with truthful source/time metadata. EOL slug resolution is deterministic. Static AI Security / AI Grid discovery uses its separate capability/entitlement and provider controls; it does not require an OpenAI key.

AWS AI discovery uses one bounded provider-call ceiling (`APP_AI_SECURITY_PROVIDER_CALL_CEILING`) plus connector enablement, provider kill switch, retries, semaphores, and scan budgets. The former per-layer AWS maturity flags were removed; Macie remains separately opt-in because it is cost-sensitive. A real `APP_AI_SECURITY_IDENTITY_HMAC_KEY` remains required in production because prompt evidence is stored only as tenant-keyed digests.

## Postgres integration test scaffolding

Tests whose file name ends with `PostgresIntegrationTest.java` are excluded by Surefire and picked up by Failsafe under `-Ppostgres-it`. They require a local Postgres instance.

Use the composed annotations and helpers from `src/test/java/com/prototype/vulnwatch/support/`:

| Class | Purpose |
|---|---|
| `@PostgresIntegrationTest` | Service/repo-layer IT (no MockMvc) |
| `@PostgresControllerIntegrationTest` | Controller IT with MockMvc auto-configured |
| `LocalPostgresTestDatabase.provision("unique_key")` | Creates `vulnwatch_it_<key>` DB; idempotent; dropped after the class finishes or at JVM exit |
| `PostgresITSupport.registerDatabaseProperties(registry, db)` | Wires dynamic Postgres props |
| `AuthRequest.authedGet/Post/Put/Delete` | Adds `X-API-Key` header automatically |
| `AuthRequest.asPlatformOwner(request)` | Adds creator key (grants PLATFORM_OWNER) |

Minimal controller IT skeleton — see `src/test/java/com/prototype/vulnwatch/support/README.md` for the full template.

Do not add `@Transactional` to controller ITs. Mock outbound HTTP with `MockRestServiceServer`.

## Package layout

```
com.prototype.vulnwatch/
  config/      # Spring beans: SecurityConfig, ApiKeyAuthenticationFilter,
               # JwtDecoderConfig, TenantAwareDataSource, ProductionSafetyValidator,
               # TenantResolutionFilter, WebConfig, TenantSchemaReadinessHealthIndicator,
               # TenantSchemaMigratorRunner (21 files)
  controller/  # 75 REST controllers under /api/**, incl. FixIntelligenceController and the
               # Directory/OwnershipAdmin/OwnershipRead/OwnershipSubject controllers
  service/     # ~395 service files, incl. subpackages cbom/, cmdbingestion/, ownership/,
               # sbomingestion/, vulningestion/ (feed sync + the @Scheduled entry points)
  domain/      # 153 JPA entities
  dto/         # API request/response objects
  repo/        # 97 Spring Data JPA repositories
  client/      # 25 external API client files, incl. client/http/ (NVD, EUVD, JVN, GHSA, CSAF, EPSS, GitHub, ServiceNow, AWS, Azure…)
  security/    # SensitiveTenantAction annotation + interceptor, PasswordSetupCookieService,
               # PublicEndpointRateLimiter, tenantkey/ (per-tenant DEKs, enc:t1: cipher, blind
               # indexes, local wrapper, registry) (15 files)
  util/        # CPE handling, version comparison, SBOM parsing (6 files)
  migration/   # Standalone (non-Spring) production bootstrap: ProductionBootstrapCli,
               # PlatformOwnerSetupLinkIssuer, TenantSchemaMigrationCli, TenantSchemaFingerprint,
               # PackagedMigrationCatalog, TenantSearchPathFlywayCallback (6 files)
  tools/       # LegacyGithubSyncRunBackfillTool — standalone main() CLI

com.prototype.vulnwatch.aisecurity/   # separate top-level package, NOT under the tree above
  controller/  # 19 REST controllers — AI Security / AI Grid (posture management for AI/ML
               # resources discovered in AWS Bedrock / Azure AI Foundry)
  service/     # 71 services — snapshot/facts/ownership/systems/policy-assessment/exposure-
               # correlation pipeline + platform policy catalog (catalog sync,
               # rollout job, tenant switch)
  model/, policy/, aws/, azure/, copilot/  # contracts, predicate engine, AWS/Azure/Copilot Studio discovery clients
```

`aisecurity/**` tables have **no JPA entity or Spring Data repository** — every read/write goes through `JdbcTemplate`/`NamedParameterJdbcTemplate` directly in the service classes. Full module map: [business-logic-guide.md](../docs/business-logic-guide.md#ai-security--ai-grid-pipeline), schema: [database.md](../docs/database.md#ai-security--ai-grid-tables).

`FixIntelligenceController` (`/api/fix-intelligence/**`) serves Fix Intelligence reads to all tenant roles and role-checked writes; queries live in `service/fix/FixIntelligenceQueryService` (tenant-filtered SQL) and writes in `FixManagementService`. Patch connectors live in `service/patch/` (`sccm/`, `intune/`, `bigfix/`, `tanium/`) behind the `PatchProvider` contract; providers never write to the database — `PatchIngestionService` does. `FixApplicabilityDecision` and `JiraIssueBacklog` still have no migration; do not wire them. See root `CLAUDE.md` → Fix Intelligence.

Newer, less-obvious controllers worth knowing about: `CampaignController` (`/api/campaigns` — remediation campaigns), `CbomController` (`/api/bom/cbom` — cryptographic BOM posture), `BomController` (`/api/bom`), `AzureDiscoveryController` (`/api/connectors/azure-discovery`), `IngestionJobController` (`/api/ingestion-jobs`), `TenantSchemaStatusController` (`/api/platform/tenant-schema-status` — per-tenant schema migration status), `DemoDatasetController` (`POST /api/platform/tenants/{tenantId}/demo-data`, `PLATFORM_OWNER` — manual demo dataset provisioning), `TenantSupportAccessController` (`/api/tenants/{tenantId}/support-grants` + `/api/auth/support-grants/**` — tenant-initiated break-glass support access, distinct from the platform-owner-initiated `tenant_support_grants` flow).

## Ownership and tenant data keys

See root `CLAUDE.md` → Identity and Ownership for the model and what is built and open.

- `service/ownership/` owns the ownership tables through single writers; do not insert or update `ownership_*`, `team*` or `directory_*` rows from other services. Controllers guard every method with `@PreAuthorize("@ownershipAuthorization.can('ACTION')")`; add a new action to the `OwnershipAuthorization` matrix and to `OwnershipAuthorizationPostgresIntegrationTest`.
- Directory PII is encrypted per tenant through `TenantDataCipher` (`enc:t1:` prefix, AAD `tenantId|purpose|keyVersion`). Exact lookups use HMAC blind indexes and name search uses HMAC prefix tokens; never add a plaintext PII index. Writes call the tenant-key readiness check first and fail with 503 when it fails.
- `OwnershipMaintenanceJob` iterates `tenantService.listActiveTenants()` under platform scope and runs each tenant's batches through `TenantWorkRunner`, following the context-before-transaction rule above.
- `IdentitySourceService` configures ServiceNow, Entra ID and Okta identity sources; `DirectoryService` stays the single writer of `identity_source` (`OwnershipWriterControlTest`). Credentials are tenant ciphertext and write-only; changing the instance URL, auth type or username needs the secret again, and changing the URL or a filter returns the source to DISABLED. `ServiceNowDirectoryClient` pages the directory tables by `(sys_updated_on, sys_id)` keyset. `DirectoryService.observeIdentity` applies the §1.4 linking rules and never merges or relinks people; `resolveAmbiguousIdentity` is the admin answer to an `AMBIGUOUS_IDENTITY` review item.
- `DirectoryProviderSync` is the durable directory sync engine (Phase 0B §1.3, §1.5, §1.7) for every provider kind, run by `DirectorySyncScheduler` (the single five-minute UTC worker schedule); `ServiceNowDirectorySync` only forwards ServiceNow runs to it with that kind's switch. Each `identity_import_run` `PROVIDER_SYNC` row is a run's job record, written only by `DirectoryImportService`. Incremental runs never deactivate; only a complete scan with no error marks absent rows inactive, and only people with `created_source_id` = the source are changed or deactivated. A table that trips `OwnershipSourcePolicy.anomalous` writes nothing and pauses the source; resume is the approval.
- Entra ID (`EntraDirectoryClient`, `EntraDirectoryProvider`) reads users and groups (with `members@delta`) from Microsoft Graph `v1.0` delta queries and produces identities, groups and team membership only, with no ownership claims. **Setup:** register an app in the tenant, add the Microsoft Graph **application** permissions `User.Read.All` and `GroupMember.Read.All`, grant admin consent, and create a client secret. Traffic is limited to `graph.microsoft.com` and `login.microsoftonline.com` (HTTPS, redirects disabled, certificates verified, every `@odata.nextLink`/`@odata.deltaLink` revalidated against `graph.microsoft.com`). A 410 or `syncStateNotFound` promotes the run to a complete scan, and nothing is deactivated until that scan finishes without a page error; member removals in a delta are counted as rejected rows and applied only by a complete scan.
- Okta (`OktaDirectoryClient`, `OktaDirectoryProvider`) reads users, groups and group members (tables `users`, `groups`, `memberships`) and produces identities, groups and team membership only, with no ownership claims. **Setup:** create an OAuth service app with a public key and grant the scopes `okta.users.read` and `okta.groups.read` (private-key JWT; save the matching PKCS#8 or RSA private key), or use an SSWS API token of a read-only administrator. The org URL must be on `okta.com`, `oktapreview.com` or `okta-emea.com`, or a custom domain listed under `okta=` in `HTTP_OUTBOUND_ADDITIONAL_ALLOWED_HOSTS`; each request is checked by `OutboundHostPolicy.validateOkta` (HTTPS, exactly the source's org host, public addresses only), redirects are disabled, and every `Link: rel="next"` is revalidated against the org host. `X-Rate-Limit-Reset` sets the wait after a 429, and the client slows down when under 10% of the window remains. An incremental round reads only changed users (`search=lastUpdated gt`) and the members of groups whose `lastMembershipUpdated` is after the cursor; only a complete scan removes memberships or deactivates absent people. `BUILT_IN` groups (Everyone) are listed but their members are not read.
- Directory sync metrics (`DirectorySyncMetrics`, prefix `ownership.directory.sync.`) are tagged with the tenant ID, the source kind and a fixed outcome word only. `scripts/perf/ownership/run_directory_benchmark.sh` benchmarks directory search at 100,000 and 300,000 users; `DirectoryScaleBenchmarkPostgresIntegrationTest` (skipped unless `-Ddirectory.perf=true`) loads a baseline from a fake provider.
- `GroupTeamMappingService` is the single writer of `external_group_team_mapping` (`/api/ownership/group-mappings`, `MAP_GROUPS`); changes need an impact-preview token and republish the affected CIs through `ServiceNowOwnershipProducer.republish`. The directory sync only proposes SUGGESTED mappings. The producer resolves a `sys_id` `support_group` through `GroupMappingResolver` (active mapping, same instance) before team name or alias.
- The ServiceNow producer runs inside `ServiceNowCmdbSyncService.executeQueuedRun` after a successful sync, only with `app.ownership.servicenow.producer-enabled=true`. It reads the synced CMDB rows and never uses a second credential.
- Ownership integration tests: `mvn -Ppostgres-it verify -Dtest=NoSuchTest -Dsurefire.failIfNoSpecifiedTests=false -Dit.test='Ownership*PostgresIntegrationTest,*OwnershipCompatibility*PostgresIntegrationTest,TeamNamespacePostgresIntegrationTest,Directory*PostgresIntegrationTest,ManualAssignment*PostgresIntegrationTest,ServiceNowOwnership*PostgresIntegrationTest,TenantKeyRegistryPostgresIntegrationTest'`. The effective-owner benchmark is `backend/scripts/perf/ownership/run_benchmark.sh` against a disposable database.

## CBOM PQC readiness

See "PQC readiness" in [business-logic-guide.md](../docs/business-logic-guide.md#pqc-readiness-december-2026) for the model.

- `CbomRiskFinding` status `RULE_OFF` means the tenant switched the rule off. Only `CbomIngestionService.reconcileFindings` sets it and only `CbomFindingMirrorService` defers and restores the canonical finding. An evaluation holds the shared rule lock (`CbomRuleLifecycleStore.lockRulesForEvaluation`) and a rule change the exclusive one, so an upload cannot commit findings of a rule that was just switched off.
- `CbomComponentGraph.of` sorts relationships: a finding can name the first related algorithm, and that name is part of its fingerprint.
- `CbomQuantumClassifier` is the only quantum classifier, for rules and readiness alike; rules read `quantum_class`, `crypto_function_class` and the `CbomAlgorithmIdentity`, never `primitive` strings. A new algorithm name or OID is an identity-table entry in the rule package.
- `CbomApplicationReadinessService` is the only writer of `cbom_application_readiness`. Call `recompute`/`recomputeIfTracked` after the change is flushed (`CbomIngestionService.refreshReadiness` flushes first); background callers set the tenant context before the transaction, as above. `decide` is a pure static function: unit-test state, confidence and blocker changes there (`CbomApplicationReadinessServiceTest`).
- Demo CBOMs live in `src/main/resources/demo-data/*.cbom.json` and are ingested through `CbomIngestionService`; `CbomFixtureConformanceTest` keeps them schema-valid.
- ITs: `CbomApplicationReadinessPostgresIntegrationTest` (API, export, report, migration, snapshots, RLS), `CustomerDemoDatasetPostgresIntegrationTest`.

## Findings Risk

See root `CLAUDE.md` → Findings Risk for the model.

- `FindingRiskService` is the only writer of `findings.risk_score`, `risk_reasons`, `risk_config_version`, `risk_scored_at`, `risk_context_valid_until` and of the Risk-derived `due_at`. Do not set them elsewhere; call `apply` (or `evaluate` + `write`) inside the caller's transaction and tenant context. A path that restarts the remediation clock sets `sla_started_at` and clears `due_at` before scoring; a person's due date sets `due_at_manual`.
- A new rule option is one entry in `FindingRiskAttributes.OPTIONS` plus its builder line, a label in `FindingRiskReasons.LABELS` (`FindingRiskReasonsTest` checks every option has one) and the frontend option list in `features/configurations/findingsScore/model.ts` (`model.test.ts` compares it with the Java list). A new AI fact is one line in the `FindingRiskContext` fact table.
- A new Risk input that changes outside a finding write needs a producer: a trigger calling `enqueue_risk_rescore` (fire only when the input column changes) or `FindingRiskRescoreService.enqueueAllOpen`. The `finding_delta_queue` worker drains `RISK_RESCORE` entries in batches of 100; the hourly sweep (`app.findings.risk-sweep.cron`) catches expired AI context and older configuration versions.
- ITs: `FindingRiskServicePostgresIntegrationTest`, `FindingRiskRescorePostgresIntegrationTest`, `FindingRiskContextPostgresIntegrationTest`.

## Docker build

```bash
docker build -t vulnwatch-backend .
docker run --env-file /path/to/private/local-runtime.env -p 8080:8080 vulnwatch-backend
```

JVM flags in the image: `-XX:MaxRAMPercentage=60.0 -XX:InitialRAMPercentage=10.0 -XX:MaxMetaspaceSize=192m -XX:+ExitOnOutOfMemoryError`.

## Production bootstrap on ECS

The API and worker use the restricted `scout_runtime` PostgreSQL role. A standalone ECS task runs the [bootstrap wrapper](scripts/run-schema-migration.sh) with `--run-once` and the migration role. It invokes `ProductionBootstrapCli` without starting Spring, applies platform and tenant migrations, and verifies the runtime role grants before exiting. See [runtime grants](scripts/provision-runtime-role.sql).

## AI-BOM correlation boundary

Post-reset tenant V2 adds link lifecycle, dependency paths, and independent gaps; platform V1 and tenant V1 remain immutable (V2 is the first post-reset tenant migration). `AiBomResourceVulnerabilityCorrelationService` establishes tenant context before calling the Spring-proxied, per-resource `AiBomCorrelationReconciler`. Lock order is source then resource; upload promotion and document soft deletion take the same source lock, held until commit. Captured revision mismatch aborts without retirement. Never create or mutate canonical findings from this reconciler. Current readers use ACTIVE associations independently of finding status. Observation/backfill and missing-subject repair run with retirement disabled by default; the release owner records representative tenant evidence before enabling retirement. `AI_BOM_CORRELATION_WRITES_ENABLED=false` disables association writes for rollback while canonical software processing continues.
