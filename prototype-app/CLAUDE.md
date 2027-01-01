# CLAUDE.md

## CBOM/PQC forward integration

The packaged heads are platform V62 (`search_database_private_link_fact`) and tenant V121 (`cbom_policy_shipping`). Main's applied AgentCore V53 remains unchanged; crypto catalog migrations follow it at V54–V56 and V58, platform V59 moves that catalog and the PQC profiles into versioned release files, and tenant CBOM migrations are V115–V117 and V119–V121. The migration catalog test verifies both heads. Local lab databases that received unpublished SQL-preserving upgrades under different version labels need a separately reviewed preserving reconciliation before using the merged migration runner. Do not reset, rebuild, or rewrite an existing database to align those labels. This source integration does not qualify deployment or lift any release block.


The December 16 BOM/findings integration had renumbered migrations that main had already applied; the December 17 repair restored main's platform V35–V44 and tenant V97–V103 and moved the integration's new migrations after them, as platform V45–V51 and tenant V104–V109. Databases migrated with the December 16 numbering must be rebuilt (all data is disposable). Migration bodies are unchanged, except that platform V46 gained its platform-only header.

## Ownership Release 2 integration — November 17, 2026

Integration branch: `codex/ownership-release-2-integration` combines baseline main `8c76d3db` (AWS/CI/CD hardening) with ownership
`1282d2a9`. **Lab-only integration accepted; release blocked.**
[PR #136](https://github.com/AxC-SG/SG/pull/136) is the authoritative merge/check record; code integration never lifts
the retained deployment and tenant-enablement block.
Packaged heads are now platform V62 and tenant V121, and the default tenant compatibility bounds are V121 (they were V16/V27 at this integration). Keep the AWS API/worker/schema-migrator role
split and all current CI/CD qualification gates. Both discovery services must receive `BackgroundTaskExecutionPolicy`
through Spring; `CloudDiscoveryRuntimeRoleTest` tests actual injection, not manual setter calls.
Ownership has one model (cleanup, November 25, 2026); campaign writes and reconciliation always run;
V26 discards old campaign recipient emails; custom email recipients require tenant encryption, whose deployed
wrapper is not implemented. No deployment or tenant enablement
is implied by this integration, and V23 → V81 requires the forward schema release/recovery procedure.

> **Current prerequisite contract (October 21, 2026):** release is not qualified. Generic Azure, local archive operations, runtime evidence and destructive tenant purge remain contained (tenant OSV correlation was released December 12, 2026: OSV advisories publish and correlate like GHSA); Fix Intelligence and the patch connectors are re-enabled (tenant V9) but not yet release-qualified; deployed pilot generative assistance remains off. The unsupported Patch Management mock forms and credential-logging handlers have been retired. Documentation completion is not release qualification.

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Working Knowledge folder

`Working Knowledge/` only stores plans written by Claude or Codex and documents produced by research. It is a scratch record, not part of the application or its documentation:

- Do not put application files there: no code, scripts, configuration, Terraform, test evidence, binaries or business documents. Those go in the folder that owns them (`backend/`, `frontend/`, `infrastructure/`, `scripts/`).
- Do not put reference documentation there (standards, release checklists, as-built designs, runbooks, API references).
- `docs/` holds exactly five documents: `architecture.md`, `backend.md`, `business-logic-guide.md`, `database.md` and `frontend.md`. Do not add others; put new reference material into the relevant one of those five, or into a `CLAUDE.md`.
- Application docs (this file, `README.md`, `docs/`, `infrastructure/` and the other `CLAUDE.md` files) must not link to or depend on anything in `Working Knowledge/`. If a plan's outcome matters, write the fact into the live doc.

## UI 2.0 development contract (October 28, 2026)

UI 2.0 is the only application presentation. Reuse the existing shell in `frontend/src/App.tsx`, feature modules, React components and CSS primitives. App/auth routes use `data-ui="2"`; `/demo` content retains its intentional public boundary. There is no `VITE_UI_VERSION` switch or legacy bridge.

All new tenant, platform and auth screens must use the same components, tokens, state/feedback patterns and interaction conventions. A change to these shared standards needs explicit user approval during development, with the reason, alternatives, pros/cons, affected screens, verification/rollback and a plan to keep the full app consistent. Record the decision and update the standard; do not introduce a permanent per-screen fork.

The UI 2.0 code migration is complete; its historical qualification records do not certify final branch-tip release qualification.

## Commands

### Backend

Start with the [local setup prerequisites](README.md#backend): the base profile requires explicit environment/runtime intent and configured signing/encryption material for browser flows. The local example must be copied before using the local profile; it does not enable tenant-header fallback.

```bash
cd backend
mvn spring-boot:run                                    # start the API server (port 8080, default profile)
mvn spring-boot:run -Dspring-boot.run.profiles=local   # configured local example profile + private secrets
mvn test                                               # unit tests (Surefire) + JaCoCo report at target/site/jacoco/index.html
mvn -Ppostgres-it verify                               # unit + Postgres integration tests (Failsafe, requires Postgres)
mvn test -Dtest=MyServiceTest                          # run a single unit test class
mvn -Ppostgres-it verify -Dit.test=MyServicePostgresIntegrationTest  # run a single IT class
```

Surefire excludes `**/*PostgresIntegrationTest.java`; Failsafe picks them up at the `integration-test` / `verify` phase. `mvn -Ppostgres-it test` runs unit tests only — use `verify` to also run the Postgres ITs.

The development histories were reset to independent V1 baselines; packaged heads are platform V62 / tenant V121. Use fresh disposable local PostgreSQL databases and clear stale packaged resources with `mvn clean`. Preserve applied migrations and existing shared/deployed data. Older pre-reset deployment notes are historical; actual histories need read-only inspection and an authorized clone rehearsal before any forward transition or rollback. Current AWS release records do not qualify the new ownership migration catalog. `flyway:repair` cannot adopt the reset.

If the error is `Found more than one migration with version N` (after a migration file is renamed/replaced), run `mvn clean` first to purge stale copies from `target/classes/` before restarting.

### Frontend

```bash
cd frontend
npm install
npm run dev           # dev server on port 5173 (strictly)
npm run lint          # eslint .
npm run typecheck     # tsc -b --noEmit
npm run build         # tsc -b --force && vite build && node scripts/verify-production-bundle.mjs
npm run test:unit     # vitest run (non-watch)
npm run test:coverage # vitest run --coverage (enforces line/branch thresholds)
npx vitest run src/pages/FindingsPage.test.tsx  # run a single test file
```

Frontend quality gates: `npm run lint` → `npm run typecheck` → `npm run build` → `npm run test:coverage` (Vitest with configured coverage floors). Browser checks are outside the Quality gate: `frontend-e2e.yml` runs the fixture journeys nightly on `main` in the pinned Playwright image, and on demand for any branch (`gh workflow run frontend-e2e.yml --ref <branch>`; add `-f suite=sweep` for the full route and accessibility sweep, which has no schedule). Run the journeys on demand before a frontend release and for risky UI changes.

Backend CI gates: default `mvn -q verify` runs Surefire + JaCoCo `check` + SpotBugs; `mvn -Ppostgres-it verify` additionally runs PostgreSQL Failsafe integration tests. Repo-wide, `gitleaks` (config: `.gitleaks.toml`, also wired as a `pre-commit` hook via `.pre-commit-config.yaml`) scans for committed secrets.

### CI and lab tooling

Terraform's required CLI version and Linux checksum live in `.github/tool-versions.json`; Quality and lab reconcile share `.github/actions/setup-terraform`. The operator scripts enforce that same version. Run CI contract tests in a virtual environment with `.github/scripts/requirements-ci.txt` installed.

Quality splits the PostgreSQL integration tests across four `backend-postgres` jobs. `.github/scripts/postgres_shards.py` assigns every `*PostgresIntegrationTest` class to exactly one job from the source tree, and each job verifies that all its classes ran, so a new class needs no registration. `postgres-test-seconds.json` holds measured times and only affects balance. `@playwright/test` is excluded from Dependabot: update it by hand together with the image tag in `frontend-e2e.yml`.

Lab runtime configuration is rendered from `infrastructure/lab/config/runtime-common.json` plus a mode JSON by `infrastructure/lab/scripts/release_lib/runtime_config.py`; do not pass mode JSON directly to Terraform. `release.py` retains orchestration and the CLI; `release_lib/` owns checks and adapters, and `scripts/tests/support.py` owns shared fake-lab fixtures. See the [lab operations guide](infrastructure/lab/README.md#runtime-configuration-and-tooling).

## Architecture

### System Shape

VulnWatch is a security operations prototype: SBOM ingestion → vulnerability intelligence ingestion → deterministic CPE-based correlation → finding projection and workflow.

- `frontend/` — React 19 + TypeScript + Vite SPA
- `backend/` — Java 17 + Spring Boot 4.1.2, Spring Data JPA, Spring Security
- Database — PostgreSQL at `jdbc:postgresql://localhost:5432/vulnwatch`
- Schema — Flyway-owned migrations in `backend/src/main/resources/db/migration/postgres_reset/` (`ddl-auto=none`)

See `backend/CLAUDE.md` and `frontend/CLAUDE.md` for directory-specific runtime detail.

### Backend Package Layout (`com.prototype.vulnwatch`)

| Package | Contents |
|---|---|
| `controller/` | 75 REST controllers under `/api/**`, including `FixIntelligenceController` (`/api/fix-intelligence/**` — see Fix Intelligence note below) and the ownership controllers `DirectoryController`, `OwnershipAdminController`, `OwnershipReadController` and `OwnershipSubjectController` (see Identity and Ownership below) |
| `service/` | About 395 business-logic service files (including subpackages `cbom/`, `cmdbingestion/`, `ownership/`, `sbomingestion/`, `vulningestion/` — the last holds the NVD/KEV/GHSA/CSAF/EUVD/JVN sync logic and `@Scheduled` entry points) |
| `domain/` | 153 JPA entities (assets, inventory, vulns, findings, policies, CMDB, EOL, SCCM, AWS/Azure discovery, campaigns, BOM/CBOM, Fix Intelligence/patch-management scaffolding) |
| `dto/` | API request/response objects |
| `repo/` | 97 Spring Data JPA repositories |
| `client/` | 25 external API client files (incl. `client/http/`) (NVD, EUVD, JVN, GHSA, CSAF, EPSS, GitHub, ServiceNow, SCCM, endoflife.date, AWS, Azure, OpenAI, Resend) |
| `config/` | Spring beans and security configuration (`SecurityConfig`, `ApiKeyAuthenticationFilter`, `TenantAwareDataSource`, `ProductionSafetyValidator`) |
| `security/` | `SensitiveTenantAction` annotation + interceptor, `PasswordSetupCookieService`, `PublicEndpointRateLimiter`, and `tenantkey/` (per-tenant data keys: `TenantDataCipher`, `TenantKeyRegistry`, `LocalKeyWrapper`; 15 files in all) |
| `util/` | CPE handling, version comparison, SBOM parsing |
| `migration/` | Standalone (non-Spring) production bootstrap: `ProductionBootstrapCli` (platform + tenant schema migration, runtime-role provisioning, control-plane verification, optional platform-owner setup-link email), `PlatformOwnerSetupLinkIssuer`, `TenantSchemaMigrationCli` (compatibility shim delegating to `ProductionBootstrapCli`), plus `TenantSchemaFingerprint`, `PackagedMigrationCatalog`, and `TenantSearchPathFlywayCallback` (6 files total) |
| `tools/` | `LegacyGithubSyncRunBackfillTool` (standalone CLI) |

A separate top-level package, `com.prototype.vulnwatch.aisecurity` (own `controller/`, `service/`, `model/`, `policy/`, `aws/`, `azure/` subpackages — 19 controllers, 71 services), implements **AI Security / AI Grid**: discovery and governance of AI/ML resources (Bedrock agents, Azure AI Foundry projects, MCP servers, etc.) found in the org's cloud accounts, entitlement-gated per tenant (`ai.security`). Its tables have no JPA entity or repository — they're accessed via `JdbcTemplate` directly. See "AI Security / AI Grid" in [backend.md](docs/backend.md) and [business-logic-guide.md](docs/business-logic-guide.md#ai-security--ai-grid-pipeline).

Newer, less-obvious controllers (outside `aisecurity`) worth knowing about: `CampaignController` (`/api/campaigns` — remediation campaign lifecycle, see below), `CbomController` (`/api/bom/cbom` — cryptographic BOM posture), `CbomReadinessController` (`/api/bom/cbom/applications` — application PQC readiness, merged CBOM export and readiness report), `CbomReadinessPortfolioController` (`/api/bom/cbom/portfolio/readiness`), `CbomPolicyController` (PQC profile and library overrides), `CryptoLibraryCatalogController` (`/api/crypto-library-catalog`, `/api/platform/crypto-library-catalog`, read-only), `PlatformCbomRuleController` (`/api/platform/cbom/rules`: pause or resume one CBOM rule for every tenant), `BomController` (`/api/bom`) for general BOM ingestion, `BomIngestController` (`/api/bom/ingest` — raw-body CI/CD push authenticated by a tenant ingest key; `BomIngestKeyController` manages the keys), `AiBomDeclaredResourceController` (`/api/bom/declared-resources` — declared AI-BOM models/datasets, coverage setup actions, and the reviewed deployment-mapping propose/approve/remove workflow; see "AI-BOM → AI Grid Integration" in [business-logic-guide.md](docs/business-logic-guide.md)), `AzureDiscoveryController` (`/api/connectors/azure-discovery`), `TenantSchemaStatusController` (`/api/platform/tenant-schema-status` — per-tenant schema migration status; see "Tenant Schema Control Plane" in [backend.md](docs/backend.md)), `DemoDatasetController` (`POST /api/platform/tenants/{tenantId}/demo-data`, `PLATFORM_OWNER` — manual demo dataset provisioning), and `TenantSupportAccessController` (`/api/tenants/{tenantId}/support-grants` + `/api/auth/support-grants/**` — tenant-initiated break-glass support access).

### Core Data Flow

1. **Inventory in** — SBOMs (upload, endpoint fetch, GitHub repo/GHCR), BOM/CBOM uploads, or ServiceNow CMDB sync or SCCM/MECM (SQL Server JDBC, operator-approved hosts only) write `assets`, `inventory_components`, `software_identities`, `software_instances`, and normalize CPEs into `cpe_dim` + `inventory_component_cpe_map`. AWS Discovery adds EC2 assets via SSM; generic Azure discovery is contained. Static Azure AI discovery is a separate retained capability.
2. **Vulnerability intel in** — NVD, KEV, GHSA, Microsoft/Red Hat CSAF/VEX, EUVD, JVN, advisory imports populate `vulnerabilities`, `vulnerability_targets`, and read-model projections.
3. **Correlation** — CPE joins between `inventory_component_cpe_map` and `vulnerability_targets`, version-checked by `ApplicabilityDecisionService`, write `component_vulnerability_states`.
4. **Projection** — States roll up to `org_cve_records` (one row per CVE per tenant). `FindingService` drives finding create/reopen/resolve.
5. **EOL pipeline** — 4-stage async job: catalog refresh → release cycles → slug resolution → denormalization into `inventory_components.is_eol / eol_date / eol_slug / eol_cycle` (`eolDaysRemaining` is computed in DTOs, not stored).
6. **Remediation Campaigns** — `CampaignController`/`CampaignService` group findings/CVEs into a tracked remediation effort with lifecycle states (DRAFT, ACTIVE, PAUSED, BLOCKED, IN_REVIEW, CLOSED, CANCELLED), per-item exceptions, notify groups, and a watchlist. Membership is the `campaign_findings` ledger (`CampaignLedger`, the single writer, insert-only, owner-at-add snapshot from the live effective view); `CampaignMembershipReconciler` keeps CVE campaigns current and `CampaignOutcomeClassifier` buckets members (Phase 0B §4, E10). A campaign never writes ownership onto findings; before each snapshot the ledger links still-unlinked findings to their subject through `FindingSubjectAdapterRegistry.linkFindings` (the registry stays the only writer of `findings.ownership_subject_id`; `TicketRoutingService.plan` does the same before routing). Frontend at `/vuln-repo/campaigns`.
7. **AI Security / AI Grid** — entitlement-gated (`ai.security`) static definition/configuration discovery → snapshots/facts → ownership/system grouping → posture and exposure assessment → canonical `AI_POSTURE`/`AI_EXPOSURE` findings. Runtime events, logs, activity summaries, execution timelines, readiness, and runtime findings are deferred. `AiRuntimeScope` independently blocks collection/admission/read paths; worker and evaluator perform no work. Setting `APP_AI_SECURITY_RUNTIME_ENABLED=true` fails startup in every environment. `/policies` reports tenant static policies, framework coverage, and assessment totals. Fresh tenant V1 starts without runtime evidence; the runtime-retention scheduler is disabled. The standalone runtime-exclusion doc was archived outside the repo under `Other Docs/Archive/`; the live scope statement is in [business-logic-guide.md](docs/business-logic-guide.md#ai-security--ai-grid-pipeline).

### Projection Tables (Central to Read Performance)

- `component_vulnerability_states` — component-level CPE applicability truth
- `org_cve_records` — tenant/CVE rollup used by CVE Assessment Workbench UI
- `vulnerability_intel_summary` — vuln list read model (all CVEs, not org-filtered)
- `software_inventory_items` — flattened software inventory for reporting
- `software_identity_summary` — per-identity aggregation (asset/component/version counts, EOL breakdown) for Software Identities view
- `quality_issue_projection` — data quality issues by domain/severity for Operations Quality view

### Security Model

### JWT modes and current authority

`APP_JWT_AUTH_MODE` selects `LOCAL` or `EXTERNAL` in `JwtDecoderConfig`. LOCAL uses a configured local issuer and at least 32 bytes of HMAC secret, without external issuer/JWK settings. EXTERNAL requires an issuer URI and no local HMAC secret; its JWK URI is optional. Both validate issuer, audience and `token_use=access`. Local login, setup and context-token issuance require LOCAL mode; EXTERNAL does not issue local tokens.

`JwtTenantAuthenticationService` checks the current ACTIVE user, stored global grants (including supported owner aliases/compatibility state), and current membership or support grant on each authentication. Human role claims do not create global grants or tenant membership. A stale PLATFORM_OWNER claim without current stored ownership is rejected. `TenantRolePolicy` allows only `TENANT_ADMIN`, `INVENTORY_ADMIN`, `SECURITY_ANALYST` and `READ_ONLY_AUDITOR` for membership assignment and consumption; platform, compatibility and machine roles cannot be assigned as tenant roles.

Tenant claims select a registered workspace; they do not authorize it. A platform owner entering a tenant must carry an explicit current membership or support mode/reference. Revoked/expired support or membership and inactive users fail on revalidation. SERVICE_ACCOUNT tokens must claim only that role and select an explicit tenant; `ServiceAccountJwtAuthorizationService` requires an ACTIVE, same-tenant registry entry keyed by the verified JWT subject. The registry key ID alone is not a credential.

### Local API-key compatibility

`ApiKeyAuthenticationFilter` still supports `X-API-Key` only when `APP_ALLOW_API_KEY_AUTH=true` and an actual `APP_API_KEY` is configured (empty by default). It grants OPERATOR/SECURITY_ANALYST; a matching `X-Creator-Key`, or an unconfigured creator key, additionally grants CREATOR/PLATFORM_OWNER/TENANT_ADMIN/INVENTORY_ADMIN. `X-User-ID` selects the local identity, default `local-analyst`. These are local compatibility authorities, not the deployed JWT authority model. Deployed validation rejects API-key auth and creator-key configuration. A Bearer failure never falls back to API-key authentication.

### Public and protected endpoints

`SecurityConfig` permits OPTIONS, health/readiness/liveness/info, POST login/setup-password/setup-session and demo-requests, GET `/api/auth/csrf`, and GET/POST demo-invite and tenant-invite exchange routes. Public exchange does not bypass token/lifecycle checks. Setup-password uses its setup cookie plus CSRF; verified header authentication bypasses CSRF only after successful authentication, with setup-password explicitly excluded.

Other actuator routes and `/api/**` require authentication, with additional route/controller/service checks. `/api/platform/**` and `/api/operations/**` require PLATFORM_OWNER; GET operations quality and software-identity search also admit the listed tenant reader/admin roles in `SecurityConfig`. `/api/auth/context` and `/api/me` require authentication. `/api/fix-intelligence/**` requires authentication (the former denyAll rule was removed when Fix Intelligence shipped); writes are role-checked in `FixIntelligenceController` (create/edit `TENANT_ADMIN`/`SECURITY_ANALYST`, approve/retire `TENANT_ADMIN`, and the approver must differ from the proposer). Static host-context evidence requires SERVICE_ACCOUNT plus producer/principal binding; runtime ingestion/read paths remain HTTP 410 / `RUNTIME_OUT_OF_SCOPE`.

See [backend authorization and capability details](docs/backend.md#authorization-rules) and [browser session behavior](frontend/CLAUDE.md#auth-model-in-the-browser).

### Multi-Tenancy Status

Schema-per-tenant isolation is fully implemented, not aspirational: `TenantAwareDataSource` sets `search_path` + `app.current_tenant_id` per connection checkout (reset on return), `TenantSchemaService` clones `tenant_default` (tables, sequences, defaults, FKs, and RLS policies) to provision new tenant schemas, and `ProductionSafetyValidator` runs 11+ startup checks gating unsafe config in production. Tenant creation is now asynchronous: `POST /api/platform/tenants` returns 202 and the tenant sits in `PROVISIONING` status until the tenant schema control plane (below) actually creates and migrates its schema; `TenantLifecycleGuardService` denies workspace entry to anything other than `ACTIVE`.

Row-level security policies are created on each tenant schema at provisioning time. Full RLS *enforcement* is rolled out per-tenant by the **tenant schema control plane**: a second Flyway migration line under `backend/src/main/resources/db/migration/tenant/` (separate from `postgres_reset/`, its own `tenant_schema_history` table per schema), applied by `TenantSchemaMigrationService` (dev) or the standalone `ProductionBootstrapCli` (production) — never by the application's own startup Flyway run. RLS enforcement (backfilling `tenant_id` and turning on `FORCE ROW LEVEL SECURITY` per table) is baked directly into `tenant/V1__tenant_schema.sql` and rolls out per tenant (template → canary → batches of 10, verified by comparing a structural SHA-256 fingerprint against the template) rather than via a separate later migration. `ProductionSafetyValidator.validateRuntimeRoleCannotBypassRls()` is the pre-flight gate confirming the production/preprod runtime role is non-superuser and lacks `BYPASSRLS` before this rollout is allowed to run. See [database.md](docs/database.md#tenant-schema-control-plane) for the full mechanics; on AWS the migrator ECS task runs it through `backend/scripts/run-schema-migration.sh`.

### Frontend Navigation

`src/App.tsx` uses **React Router v7** (`react-router-dom` 7.x) with path-based routing. `src/app/routes.ts` owns all typed path-builder helpers. Legacy query-param URLs (e.g. `?tab=inventory`) and the older `/vulnerability-intelligence/*` paths are redirected to their current equivalents on first render.

Top-level routes and their paths:

| Path | Component | Purpose |
|------|-----------|---------|
| `/` | Role-based redirect | → `/exposure`, `/configurations`, or `/platform/tenants` depending on actor role |
| `/exposure` | `ExposureDashboardPage` | Risk-focused overview (Overview) |
| `/findings` | `FindingsPage` | Active findings |
| `/findings/:displayId` | `FindingDetailPage` | Single finding detail |
| `/fix-intelligence/:view?` | `FixIntelligencePage` | All Fixes (default), Patches, Workarounds, Compensating Controls |
| `/fix-intelligence/details/:fixId` | `FixDetailPage` | Fix detail: CVEs, patch sources, per-asset status, edit/approve/retire |
| `/operations/:operationsView?` | `OperationalDashboardPage` | Default `pipeline`; sub-views `pipeline`, `platform-health` (`quality` redirects to `/inventory` with quality-tab search params instead of rendering here — see note below) |
| `/vuln-repo` | `VulnRepoDashboardPage` | Vulnerability Repository dashboard |
| `/vuln-repo/org-cves/:cveId?` | `VulnRepoOrgCvePage` | **Unified Records** — org-correlated CVEs (CVE Assessment Workbench) |
| `/vuln-repo/vulnerabilities` | `VulnRepoVulnerabilitiesPage` | **Intelligence** — all ingested CVEs (global feed) |
| `/vuln-repo/org-cves/:cveId/assets` | `VulnRepoCveAssetsPage` | Per-CVE affected asset breakdown |
| `/vuln-repo/org-cves/:cveId/software` | `VulnRepoCveSoftwarePage` | Per-CVE affected software breakdown |
| `/vuln-repo/campaigns` | `CampaignsPage` | Remediation campaign list |
| `/vuln-repo/campaigns/:id` | `CampaignDetailPage` | Campaign detail — lifecycle, exceptions, notify groups, watchlist |
| `/vuln-repo/software-assets` | `VulnRepoSoftwareAssetsPage` | Software-centric asset breakdown |
| `/vuln-repo/host-assets/:assetId` | `VulnRepoHostAssetRoute` | Host asset detail from vuln-repo context |
| `/vuln-repo/intel/:externalId` | `PlatformVulnIntelDetailPage` | Platform-scoped intel detail |
| `/inventory/:inventoryView?` | `InventoryPage` (dispatches sub-views) | Default `overview`; `ai` sub-view shows `AiInventoryPage` |
| `/inventory/hosts/:assetId` | `InventoryHostAssetRoute` | Host asset detail |
| `/inventory/software-identities/:softwareIdentityId` | `SoftwareIdentityDetailRoute` | Software identity detail |
| `/inventory/ai/assets`, `/inventory/ai/knowledge-data`, `/inventory/ai/mcp`, `/inventory/ai/:assetId` | `AiInventoryAssetsPage`, `AiKnowledgeMcpInventoryPage`, `AiAssetDetailPage` | Static AI artifact inventory — entitlement-gated (`ai.security`) |
| `/inventory/ai/overview`, `/inventory/ai/agents`, `/inventory/ai/agent-versions` | `AiInventoryPage` / `AiInventoryAssetsPage` | Alias routes for AI inventory sub-views (`/inventory/ai/executions` redirects to `/inventory/ai`) |
| `/inventory/ai/endpoint-tools` | `AiEndpointToolsPage` | AI tools on endpoints: AI applications from every host-software source, machine counts (canonical assets), versions and machines (`?tool=`) — entitlement-gated (`ai.security`) |
| `/inventory/ai/declared-resources[/:resourceId]` | `AiBomDeclaredResourcesPage`, `AiBomDeclaredResourceDetailPage` | AI-BOM declared models/datasets, coverage setup actions, and the propose/approve/remove deployment-mapping workflow — entitlement-gated (`ai.security`); declared above `/inventory/ai/:assetId` |
| `/findings/ai`, `/findings/ai/vulnerabilities`, `/findings/ai/:findingId` | `AiFindingsPage` (tabbed: Policy Violations default, Software Vulnerabilities), `AiFindingDetailPage` | Deterministic AI policy-failure findings (Policy Violations) and canonical `VULNERABILITY` findings affecting a declared AI-BOM resource (Software Vulnerabilities) — both separate from the main CVE-workbench finding stream |
| `/findings/ai/exposures[/:exposureId]` | `AiExposuresPage` | AI Grid cross-system validated exposure paths |
| `/policies[/:policyId]` | `AiPoliciesPage`, `AiPolicyDetailPage` | Tenant AI Grid policy catalog — enable/disable plus tenant framework coverage, assessment-state totals, scope, exceptions, and parameters |
| `/cbom-policies` | `CbomPoliciesPage` | CBOM & PQC policies, sections in `?tab=` (`rules` default, `profile`, `libraries`, `suppression`). Built on the same controls as `/policies` (`src/features/policies/PolicyControls.tsx`): change the shared control, not one page |
| `/connect/:connectView?` | `ConnectPage` | Default `sources`; also `run-history`. `/connect/copilot-studio` is a separate entitlement-gated (`ai.security`) route for `CopilotStudioConnectorPage` |
| `/admin/:adminView?` | `UserManagementPage` | Default `users`; also `invites`, `roles`, `service-accounts`, `audit` |
| `/platform/:platformView?` | `PlatformConsolePage` | Default `tenants`; also `users`, `platform-audit`, `demo-requests`, `operations`, `vuln-intel`, `eol`, `ai-policies`. Platform-owner console; `/platform/ai-policies/:policyId` is the policy detail route (`/vuln-repo/policies` redirects to `/platform/ai-policies`). `ai-policies` sub-view is `PlatformAiPolicyStudio` (the platform policy catalog: status, versions, pause and resume; tenant coverage is intentionally not rendered here) |
| `/configurations/:configView?` | `ConfigurationsPage` | Default `sla`; risk policy, SLA, scoring, automation |
| `/authorized-workspaces` | `AuthorizedWorkspacesPage` (via `AuthorizedWorkspacesRoute`) | Platform-owner-only list of tenant-approved support access grants |
| `/login` | `LoginPage` | Credential login |

**`/end-of-life` no longer renders a dedicated EOL page** — it redirects to `/platform/eol` for platform-scope owners, or `/exposure` otherwise. **Legacy redirects:** `/vulnerability-intelligence*` paths redirect to their `/vuln-repo/*` equivalents.

**AI Security routing:** all `/findings/ai*`, `/policies*`, and `/inventory/ai*` routes are wrapped in `AiSecurityRoute`, redirecting to `/exposure` unless `canUseEntitlement(actor, 'ai.security')` is true and the actor is not in platform scope — an **entitlement** (per-tenant plan flag, `src/features/auth/entitlements.ts`), a separate mechanism from the role checks above. There is no shared `:aiView?` optional-param pattern for these routes; each sub-page is its own literal route.

Demo/public routes (outside auth boundary): `/demo`, `/demo/blog`, `/demo/blog/zero-day-response-hours-not-weeks`, `/demo/blog/mythos-readiness`, `/demo/blog/why-your-sbom-tool-doesnt-know-whats-exploitable`, `/demo/request`, `/demo/request/success`, `/demo/expired`, `/invite/:token`, `/tenant-invite/:token`, `/setup/:token`.

Overview (`/exposure`) is reserved for risk metrics and risk-focused summaries only. Do not place operational, pipeline, quality, freshness, correlation-efficiency, or CSAF/VEX analytics panels on Overview; those belong under Operational Dashboard.
Correlation Efficiency and CSAF/VEX Quality Analytics have moved off Operations → Pipeline and now live under Inventory (reached via `/operations/quality` redirecting to `/inventory` with quality-tab search params); `PipelinePayload` itself only carries ingestion/freshness data now.

API calls use `src/api/client.ts`, with the established `src/features/cve-workbench/api.ts` adapter for specialized CVE workflows. Without `VITE_API_BASE` the app calls same-origin `/api` (the Vite proxy to localhost:8080 in development). Vercel production builds must set it (currently `https://api-lab.scoutgrid.io/api`); `scripts/production-api-policy.mjs` rejects a missing value or an origin outside the `vercel.json` CSP `connect-src`. Auth headers are injected on every request.

### TypeScript Types

Types are **feature-colocated**, not centralised. `src/types/index.ts` re-exports them but the source of truth is in each feature directory:

- `src/features/findings/types.ts` — `Finding` and related
- `src/features/cve-workbench/types.ts` — `OrgSpecificCveExposureRecord`, `CveDetail`, etc.
- `src/features/configurations/types.ts` — `RiskPolicy` (frontend type includes 6 triage weight fields that the backend entity does not have — see Configurations Page), `SuppressionRule`
- `src/features/inventory/types.ts` — inventory-specific types
- `src/features/connect/types.ts` — connector and CMDB config types
- `src/features/ai-security/types.ts` — AI Security/AI Grid artifact, finding, policy, coverage, and exposure-intelligence types
- `src/types/ownership.ts` — `OwnershipSummary` and related
- `src/features/ownership/types.ts` — teams, directory people/groups, imports, review items, coverage, encryption and authority types for the Ownership & Directory hub

Always edit the source file in the feature directory, not the re-export in `types/index.ts`.

### Two Distinct CVE Views

These are separate pages backed by separate API endpoints — do not confuse them:

- **`/vuln-repo/org-cves`** → `VulnRepoOrgCvePage` — **"Unified Vulnerability Records"**
  Queries `org_cve_records` via `useOrgSpecificCvesQuery`. Shows only CVEs correlated
  to the org's software inventory. Primary analyst triage and investigation workflow.
  CVEs here always have a CPE match; `matchedAssetCount` / `matchedSoftwareCount`
  reflect the extent of that match.

- **`/vuln-repo/vulnerabilities`** → `VulnRepoVulnerabilitiesPage` — **"Vulnerability Intelligence"**
  Queries `vulnerability_intel_summary` via `useVulnRepoVulnerabilitiesQuery`. Shows
  ALL CVEs ingested from NVD/GHSA/KEV regardless of inventory match. CVEs with
  `matchedSoftwareCount = 0` are expected here — they exist in the global feed but
  have no org inventory correlation.

The Vulnerability Repository sub-nav shows: **Dashboard | Unified Records | Intelligence**.

### S.AI Scoring Layer (`src/lib/riskScoring.ts`)

Pure TypeScript module — no React, no API calls. Computes two frontend-only scores entirely from data already returned by existing API endpoints:

- **`computeCveRiskScore(item, policy?)`** → S.AI Risk Score (0–10, CVE level)
  Stages: CVE Published (CVSS + EPSS) → In CISA KEV → Org Exposure (blast radius) →
  EOL Risk → No Patch → Applicability decision → Findings Created.
  Displayed as a horizontal left-to-right phase timeline via `CveRiskScorePanel`
  injected at the top of the CVE Assessment Workbench.

- **`computeFindingPriorityScore(finding, policy?)`** → S.AI Priority (0–10, finding level)
  Signals: exploitability (KEV/EPSS weight), SLA breach proximity, missing owner,
  EOL component, severity boost, VEX confirmed affected.
  Shown as a column in the Findings table and a row in Finding Detail.

Both functions accept an optional `PolicyWeights` parameter — the 6 triage fields from
`RiskPolicy`. Call sites fetch these via `useRiskPolicyQuery()` and pass `policyQuery.data`
in. `DEFAULT_POLICY` (all weights = 1.0) preserves original behavior when policy is
unavailable. The `PolicyWeights` type mirrors the 6 `triage*` fields on the frontend `RiskPolicy` type (not present on the backend entity):
`triageExploitabilityWeight`, `triageBlastRadiusWeight`, `triageEolRiskWeight`,
`triageSlaBreachWeight`, `triageMissingOwnerBoost`, `triagePatchGapBoost`.

### Configurations Page (`/configurations`)

Sidebar-nav layout. Sections in order (leftmost first):

| # | Tab key | Label | Content |
|---|---------|-------|---------|
| 1 | `sla` | **SLA & Remediation** | Risk score thresholds (critical/high), remediation deadlines per severity, asset criticality SLA multipliers |
| 2 | `triage` | **S.AI Prioritization** `AI` | 6 triage urgency signal weight sliders + live Triage Score Simulator |
| 3 | `automation` | **Workflow Automation** | Auto-close rules (enabled/days), finding generation mode (AUTO/MANUAL) |
| 4 | `ownership` | **Ownership & Directory** | `OwnershipDirectoryHub` (`src/features/ownership/`), sub-views in `?view=`: Overview (coverage, tenant-key readiness), Teams, People, Groups, Sources (cloud tag ownership sources, plus manual and CSV identity sources listed read-only; ServiceNow, Entra ID and Okta directory sources are configured on the Connect page), Mappings (group-to-team mappings with impact preview), Imports, Review. The old rule editor is gone (tenant V91). See Identity and Ownership below |
| 5 | `findings-score` | **Findings Score** | The rules that set every finding's stored **Risk** (see Findings Risk below): `src/features/configurations/findingsScore/`; one rule per option (Vulnerability, Asset, Software, AI context, Finding groups), conditions add points (0–10) or set a floor, at most 30 rules; Reset to recommended (the server's `recommendedFindingsScoreConfig`); browser validation mirrors the server's; Rescore open findings (`POST /api/risk-policy/recompute-findings-scores`, queues them); simulator scores a sample CVE and a sample AI violation with a browser copy of the scorer (`model.ts`, kept equal to the Java preset and option list by `model.test.ts`). Stored as `findings_score_config` JSONB in `risk_policies` |
| 6 | `suppress` | **Suppression Rules** | Create rules that suppress CVE or Finding records when matching conditions are met; each rule has name, state (DRAFT/APPROVED/IN_REVIEW/REJECTED/EXPIRED), record type (CVE/FINDING), valid from/to, execution order, and free-form reason; persisted to `suppression_rules` table via `GET/POST/PUT/DELETE /api/suppression-rules` |
| 7 | `auto-findings` | **Auto-Finding Rules** | Automatically create findings based on CVE, software, and asset criteria |

All sections except Ownership persist to a single `RiskPolicy` record via `PUT /api/risk-policy`.
`applyTriageDefaults()` normalises API responses for older backends that predate the 6 triage weight fields
(fills missing triage fields with sensible defaults rather than crashing).
**Verified gap:** the backend `RiskPolicy` entity/DTO and both migration baselines contain no `triage*` fields (grep of `backend/src/main` finds none), so these six weights exist only on the frontend `RiskPolicy` type and are not stored by `PUT /api/risk-policy`. Treat the slider values as client-side state until a backend column is added.

**Vulnerability Sources moved off this page.** The per-tenant feed filter rule editor (`VulnerabilitySourcesSection`, `vulnerability_source_filter_configs`) is no longer a Configurations tab — it now renders inside a collapsible "Vulnerability Intelligence" accordion on the Connect page (`/connect/sources`, gated by `canManageSourceFilters(actor)`).

### Connect Page Architecture

`ConnectPage` (`/connect/:connectView?`) is a connector catalog with views: `sources` (default) and `run-history`. Under `sources`, the catalog renders as a card-grid: connector cards centre in an auto-fill grid (a column ladder in `connect.css` steps five-across down to one as the viewport narrows) rather than a fixed two-column stack, and each card shows the connector's real vendor mark (Microsoft's four squares, the `aws` wordmark, Azure's triangle, ServiceNow's `NOW` tile) drawn as inline SVG rather than committed logo files, keeping third-party trademark assets out of the repo. Each card names its status in a visible text line (`.connect-source-status`): last sync, failure, Checking status…, Status unavailable, Paused for the pilot, or Open to view status. The coloured status dot stays beside it as a decorative (`aria-hidden`) cue, so status never depends on colour alone (user decision, October 30, 2026; Stage 6d of the UI plan).

**Connector categories (rendered as connector-card grids under `sources`):** connector-card sections —

- **Inventory** — absorbs CMDB, cloud, and AI sources in one section: `sbom-github`, `servicenow-cmdb`, `sccm-cmdb`, `aws-discovery`, `azure-discovery`, `gcp-discovery`, and (entitlement-gated, `ai.security`) `ai-security-aws` (AWS Bedrock), `ai-security-azure` (Azure AI Foundry), `ai-security-copilot` (Microsoft Copilot Studio); config components `AiSecurityConnectorPage`, `AiSecurityAzureConnectorPage`, `CopilotStudioConnectorPage`
- **BOM Management** — `sbom-endpoint`, `bom-management` (SBOM/AI-BOM/CBOM/Vendor-BOM via URL or upload)
- **Incident & Ticketing Tools** — `jira-ticketing` (`JiraTicketingConnectorPage`); health reads from the last connection test rather than a sync timestamp, and the section caption says Jira overrides ServiceNow for new tickets
- **Identity & Directory** — `servicenow-directory`, `entra-directory`, `okta-directory` (`DirectoryConnectorPanel` in `src/features/ownership/`: the identity `SourcesPanel` scoped to one kind, so form, test, preview-and-enable and lifecycle actions are shared). The only place directory sources are configured. Shown only to `canViewIdentitySources` roles (`TENANT_ADMIN`/`INVENTORY_ADMIN`); each card's status comes from that kind's identity sources. The `servicenow-directory` card (people/groups) is separate from the `servicenow-cmdb` Inventory card (CIs). The Ownership hub Sources view neither lists nor adds directory sources and links here
- **Patch Management** — `patch-sccm`, `patch-intune`, `patch-bigfix`, `patch-tanium` (`PatchConnectorPage`); see Fix Intelligence below. The retired mock IDs (`sccm-patch`, `bigfix-patch`, `tanium-patch`) stay outside the allowlist and fall back to Sources.

There is no "Vulnerability Intelligence" connector-card section anymore — see the accordion note above. `endoflife-date`, `euvd-feed`, and `jvn-feed` are still declared in the `ConnectorId` union and `CONNECTORS` array (with `ConnectorDetailContent` cases) but are not included in any of the two rendered category lists above, so they currently have no clickable card anywhere in the UI — likely a real gap worth a follow-up ticket rather than intentional.

Clicking a connector card renders `ConnectorDetailContent` which delegates to a focused component per connector. Adding a new connector requires: add to `ConnectorId` union, `CONNECTORS` array, the appropriate category list, and a `ConnectorDetailContent` case.

Key connector components:
- `SccmConnectorPage` — live SCCM/MECM connector: SQL Server authentication, JDBC URL and host vetted by `SccmJdbcPolicy`, durable `SCCM_CMDB` ingestion jobs
- `AwsDiscoveryConnectorPage` — AWS EC2 discovery via SSM, multi-account via `aws_discovery_targets`
- `GcpDiscoveryConnectorPage` — GCP discovery: customer service account key (paste or upload, write-only), `gcloud` grant commands for that account, one target per project, per-permission connection test
- `AzureDiscoveryConnectorPage` — retained generic Azure code; unavailable under `GenericAzureDiscoveryPolicy`; distinct from retained static Azure AI discovery
- `VulnIntelConfigPage` — NVD, GHSA, KEV, CSAF source configuration
- `IntegrationRunQueuePage` / `InventoryRunQueuePage` — live run queue surfaces
- `IngestionPage` — SBOM endpoint / file upload

### Fix Intelligence (`/fix-intelligence`)

Fix Intelligence manages fix records of four kinds: **patches** imported from patch tools (SCCM/MECM, Microsoft Intune, HCL BigFix, Tanium Cloud), CVE Workbench **recommendations** (`FixRecordService`), and analyst **workarounds / configuration changes / compensating controls**. Views: `/fix-intelligence/all`, `/patches`, `/workarounds`, `/compensating-controls`, and `/fix-intelligence/details/:fixId`; a "Remediation options" panel (`FixContextPanel`, `GET /api/fix-intelligence/context`) appears on the CVE Workbench, finding detail and host detail. Fixes are context only — they never change a finding's status.

- **Schema (tenant V9):** `fix_records` gained `title`, `managed`, `status` (DRAFT/PROPOSED/APPROVED/ACTIVE/SUPERSEDED/RETIRED), `severity`, `ecosystem`, `external_key`, approval fields and `version`; new `fix_record_cves`, `fix_patch_details`, `fix_control_details`, `device_identities`, `patch_deployments`, `fix_assets` (per-asset status: MISSING, SCHEDULED, IN_PROGRESS, INSTALLED, FAILED, PENDING_REBOOT, NOT_APPLICABLE, SUPERSEDED, APPLIED), `fix_asset_events` (purged after `PATCH_EVENT_RETENTION_DAYS`, default 400) and `patch_connector_configs`. All have `tenant_id` with FORCE RLS and a `tenant_isolation` policy.
- **Lifecycle:** analyst controls are created DRAFT or PROPOSED (`FixManagementService`), approved by a different `TENANT_ADMIN` to ACTIVE (scoped assets become APPLIED), and retired by `TENANT_ADMIN`. Editing an ACTIVE control returns it to PROPOSED. Patch-tool and recommendation records are read-only (409). Workbench regeneration deletes only unmanaged records.
- **Ingestion:** `PatchIngestionService` matches devices within the tenant by provider identity → serial → short hostname (ambiguous matches are skipped), creates a HOST asset (`patch-device:<provider>:<id>`) for unmatched devices, deduplicates patches by KB, links tool-stated CVEs (VENDOR_STATED) and KB→CVE matches from Microsoft CSAF (`KbCveResolver`, KB_MAPPING), and records status changes as events. Absent pairs are never reconciled, so a status only changes when the tool reports it.
- **Connectors** (`/api/connectors/patch/{sccm|intune|bigfix|tanium}`, `PatchConnectorController`, Connect page "Patch Management" section, `PatchConnectorPage`): `TENANT_ADMIN`/`INVENTORY_ADMIN`, audited, blocked for demo tenants; secrets encrypted and write-only; durable `PATCH_SYNC` jobs (`PatchSyncService`, 5-minute UTC scheduler). SCCM reuses the SCCM/MECM inventory connection (fixed SQL over `v_UpdateInfo`, `v_UpdateComplianceStatus`, `v_CIAssignment`). Intune uses Microsoft Graph (provider key `intune`: `graph.microsoft.com`, `login.microsoftonline.com`), client-credentials auth, devices from `managedDevices` and Windows quality updates/deployments from the beta Windows Update for Business deployment service (needs `WindowsUpdates.ReadWrite.All`; only GETs are made); Intune never reports INSTALLED because Graph does not expose per-device install results; it also imports detected apps on `AiSoftwareCatalog` (same `DeviceManagementManagedDevices.Read.All` permission) as host software. BigFix uses `BigFixHttpTransport` restricted to `BIGFIX_ALLOWED_HOSTS` (private addresses allowed; loopback, link-local and metadata refused; TLS verified by the JVM trust store), fixed session-relevance templates and an XXE-safe StAX parser. Tanium Cloud uses the Gateway GraphQL API at the tenant's `*.cloud.tanium.com` host through `CheckedHttpTransport` (public address, 443) with GraphQL variables and the "Patch - Available/Installed Patches" sensors; deployment schedules are not imported. The Intune, BigFix and Tanium API shapes are covered by mocked-API tests only and need validation against real instances.

`FixDemoDataSeeder` remains and still refuses to generate synthetic fixes.

### Identity and Ownership (Release 1, PR #71)

Canonical ownership resolves each asset and finding to one accountable **team**.

- **Schema:** platform V16 `tenant_data_keys`, `ownership_kill_switches` (and `ownership_domain_authority`, dropped by platform V33). Tenant V21: teams and aliases, directory users/groups/memberships, external identities and groups, identity sources, import runs and encrypted search tokens. Tenant V22: ownership subjects, edges (at most 6 hops), claims, assignments, review items, append-only events, the re-resolution queue, the effective cache and its invalidation queue, the `ownership_effective_for` function and the `ownership_effective_assignment` view. Tenant V23: `assets.ownership_subject_id`, `findings.ownership_subject_id`, `findings.assignee_principal_id`, and owner-team snapshots on `finding_suppression_requests` and `finding_events`.
- **Single writers:** `OwnershipSubjectService` (subjects and edges, rejects cycles), `OwnershipClaimService`, `OwnershipResolutionService` (the only writer of `ownership_assignment`), `OwnershipReviewService`, `OwnershipEvents` and `OwnershipEffectiveCacheService`. `TeamNamespaceService` keeps team names and aliases unique under a tenant advisory lock. Do not write these tables from anywhere else.
- **Resolution:** `OwnershipResolver` is a pure function. Precedence (lower wins): manual, ServiceNow, cloud account/project, AI Grid, cloud tag/label, Entra/Okta. A direct claim beats any inherited result. Inheritance is applied only by the view, never in Java.
- **One model (cleanup, November 25, 2026):** ownership is always canonical. The per-domain LEGACY/DARK/CANONICAL authority switch, its qualification report and endpoints, `OwnershipAuthorityService`, `OwnershipCutoverService` and the per-consumer read waves are gone. Every reader uses the effective assignment; producers always publish; the maintenance job always links assets and findings and registers occurrences and AI subjects; VULNERABILITY findings target their active occurrence, else their asset (`FindingSubjectAdapterRegistry.retargetBatch`). Source and publication kill switches (`ownership_kill_switches`) still pause a source.
- **APIs:** `/api/directory/**` (people, groups, members, CSV templates, preview and commit) and `/api/ownership/**` (teams and aliases, review items, encryption status and provisioning, subject explanation and manual assignment, asset/finding reads and filters, coverage). Every method is guarded by `@PreAuthorize("@ownershipAuthorization.can(...)")`; the role matrix is in `OwnershipAuthorization`.
- **Reads:** `AssetResponse.ownership`, `HostAssetDetailResponse.ownership` and the `FindingResponse` `ownership` map always carry the effective owner (an unlinked row is Unowned); free-text `owner_team`/`support_group` are evidence only. The findings `ownerTeamId`/`ownershipStatus` filter works on the cursor (projection) path only, as does grouping findings by `owner`; offset paging refuses both with 400. Owner filters, grouping and coverage counts read the effective cache (`ownership_effective_cache`); a small change is refreshed right after it commits and larger ones by the maintenance job, and detail reads, ticket routing, notifications and snapshots read the live view. Every ticket create (finding, CVE, AI finding) routes by owner team through `TicketRoutingService` and requires the preview's routing hash.
- **Off by default:** `APP_TENANT_KEY_WRAPPER=disabled` (every directory/PII write fails closed with 503; `local` is refused outside local/test) and `app.ownership.servicenow.producer-enabled=false`. There is no AWS KMS key wrapper yet; the KMS spike is open.
- **Frontend:** `src/features/ownership/` (hub panels, queries, permissions, `resolvedOwnership` helpers). Inventory hosts show an owner column and host detail shows Resolved ownership and Observed ownership evidence panels. Findings shows an Ownership Status column and owner-team and status filters.
- **Legacy rules and owner label (removed):** `ownership_rules`, `OwnershipRuleController` and `OwnershipRuleService` are gone (tenant V91); `findings.owner_group` is gone (tenant V92). Tenant V93 clears `LEGACY_PENDING_MIGRATION` from campaign owner-at-add snapshots. Tenant V94 drops the AI artifact owner columns (`owner_name`, `owner_state`, `owner_source`, `owner_confidence*`, `owner_updated_at`) and `ai_grid_owner_history`; AI owners are canonical assignments only. `LegacyOwnershipRemovalTest` fails the build if a legacy ownership term returns to shipped backend or frontend code.

### AI policy flow (platform V57, tenant V118, December 28, 2026)

- **Define and test:** a policy version is a package in `policy-packages/agcf/`, listed in `catalog.json` as `draft`, `released` or `retired`; `node scripts/compile-ai-policy-catalog.mjs --write` builds the catalog the backend ships. `<version>.cases.json` test cases run in `AiPolicyCasesTest`; a release needs a FAIL, a PASS and a NO_DECISION case. A listed package never changes: add a version. Drafts run only with `APP_AI_GRID_INCLUDE_DRAFT_POLICIES=true` (today the lab; never production).
- **Ship:** `AiGridCatalogSync` (worker start) is the only writer of `platform.ai_grid_policy_versions`; the highest released version is live for every tenant. `AiGridPolicyRolloutJob` (every 30 seconds) checks each tenant's latest scan with new versions and creates the findings.
- **Turn off:** a tenant admin turns a policy off (`PUT /api/ai-policies/{id}/enabled`); its open findings are deferred (`POLICY_DISABLED`, `findings.suppressed_by_policy_id`) and restored when it is turned on. A platform owner can pause or resume one or more policies for every tenant, with a reason (`POST /api/platform/ai-grid/policies/pause` and `/resume`). `AiGridPolicySwitchService` is the only writer of both effects; `AiGridPolicyResolution` is the one rule for which policies run.
- There is no approval, certification, canary, preview or per-tenant rollout.

### CBOM policy flow (platform V59, tenant V121)

- **Ship:** CBOM rules are packages in `resources/cbom-rules/`, PQC profiles and the crypto library catalog are files in `resources/cbom-policy/`. Each has an `index.json` with version, digest, `status` (`draft`, `released`, `retired`) and release notes; a wrong digest or a release without notes stops startup. The highest released version runs for every tenant. A released file never changes: add a version.
- **Frameworks:** `cbom-policy/framework-results/` says what each supported framework (NIST IR 8547, NSA CNSA 2.0) answers for every rule and symmetric algorithm; post-quantum acceptance stays in the rule package's `eligibility`. `CbomFrameworkCoverageService` calculates application alignment on request and writes nothing. A new rule needs an answer per framework, never a rule per framework. `CBOM-PROFILE-NOT-ACCEPTED` raises findings from the same answers for the profile the workspace selected.
- **Refresh:** `CbomPolicyRefreshJob` compares `cbom_policy_state` with what is live and checks a tenant's CBOMs again only when its rules or its own profile changed; a new library catalog recomputes readiness only.
- **Turn off:** a tenant admin switches a rule off through the rule settings (findings `RULE_OFF`, restored when it is on again); a platform owner pauses one or more for every tenant (`POST /api/platform/cbom/rules/pause`, `/resume`, reason required and never shown to tenants).
- There is no pinning, staged rollout, availability or deprecation notice. Tenant tightening of a profile always applies the stricter of the two values.

### Asset Linking (deduplication, tenant V98–V99)

The same host reported by several tools (ServiceNow, SCCM, AWS/GCP, patch tools) is several `assets` rows. A linking layer groups them into one **canonical asset** without merging or deleting rows: source assets stay as evidence and keep their findings. Images and repositories are linked the same way.

- **Package:** `service/assetidentity/`. `AssetIdentityObservationService` is the only writer of `asset_identity_observation` (signals per source asset: cloud instance ID, CMDB object ID, serial, BIOS UUID, FQDN/short hostname, MACs, IPs). The CMDB runner (ServiceNow incl. `installed_on.fqdn/ip_address/mac_address`, CSV, SCCM incl. `v_RA_System_MACAddresses`/`v_RA_System_IPAddresses`), AWS (ENI MACs and addresses, private DNS), GCP (`networkIP`, `natIP`) and Intune (`ethernetMacAddress`, `wiFiMacAddress`) report them; each evaluation also derives cloud instance IDs from asset rows and serials from `device_identities`. `AssetLinkingService` is the only writer of the other linking tables (`AssetLinkingWriterControlTest`). `AssetLinkPlanner` is the pure, deterministic rule engine.
- **Rules:** auto-link on H1 provider + cloud instance ID, H2 CMDB object ID = cloud instance ID, H3 serial, H4 BIOS UUID, H5 usable short hostname + shared MAC, H6 FQDN + private IP; review-only suggestions (`SUGGESTION` items) on H7 hostname + private IP and H8 MAC + private IP (each value unique within its source). `app.asset-linking.medium-key-rules=false` runs H1–H3 only. Images link on the `sha256` digest (I1) and repositories on `<host>/<owner>/<repo>` (R1, `ArtifactIdentityKeys`). A hostname alone never links. A key shared by more than 50 assets is skipped; a host group that has two different instance IDs/serials/BIOS UUIDs, two members from one source, a blocked pair or more than 20 members is not linked and opens a review item. Canonical IDs are stable (a merge keeps the earliest canonical asset, a split leaves the ID with the part holding the oldest member). Manual link/unlink (pinned edges and blocks) always win. Tenants add exclusion values (`asset_identity_exclusion`: serial, BIOS UUID, MAC, hostname, IP) on top of the built-in `IdentityExclusions`; they cannot remove built-in ones.
- **Readers (Phase 4):** each consumer switches per tenant in `canonical_reader_setting` (all off by default): `INVENTORY_HOSTS` (Hosts list shows one row per real host, per-source view one click away), `ASSET_COUNTS` (`OrgCveRecordService` counts distinct canonical assets for `matched_asset_count`; `CanonicalCountRefresher` re-projects after link changes and on the switch), `FINDINGS_GROUPING` (Findings opens grouped by canonical asset + vulnerability), `SLA` (one clock per group from the earliest first-seen/due date), `OWNERSHIP` (the canonical owner is the member owner won by the highest-priority source; two teams at the same priority are a conflict; members' own assignments are unchanged), `TICKETS` (`TicketingService` links a new finding ticket to an open ticket of another finding of the same canonical asset and vulnerability), `CAMPAIGNS` (campaign detail shows real-host counts). Source findings are never merged or suppressed; `CanonicalReadService` serves these reads.
- **API:** `/api/inventory/canonical-assets/**` (`CanonicalAssetController`): list, detail, `by-asset/{assetId}`, link history, coverage gaps, `readers`, `finding-groups`, `{id}/owner` and `campaign-counts/{campaignId}` for every tenant role; review items (with each asset's signals), `link-preview`, manual link/unlink, review resolution, the pause setting, `PUT readers/{reader}` and exclusions for `TENANT_ADMIN`/`INVENTORY_ADMIN`. Every link write needs the `link-preview` token (409 when the groups changed).
- **Observability:** `asset.linking.*` gauges per tenant (source/canonical assets, duplicate ratio, edges per rule, open reviews per kind) and decision counters (`AssetLinkingMetrics`); each evaluation stores its totals in `asset_linking_stats` and logs `asset_linking_duplicate_ratio_alert` when the ratio moves more than `app.asset-linking.ratio-alert-threshold` (0.2) of its previous value. `AssetLinkingScaleBenchmarkPostgresIntegrationTest` (`-Dasset.linking.perf.hosts=N`) measured locally (first evaluation / steady state): 10k hosts 2.8 s / 0.15 s; 100k 88 s / 1.1 s (machine busy with other builds); 300k 44 s / 3.9 s.
- **UI:** host detail "Linked sources" panel (why linked, Unlink, and the canonical owner when `OWNERSHIP` is on); Inventory → Linked Assets (`/inventory/linked-assets`: linked hosts/images/repositories, review queue with side-by-side evidence, coverage gaps, settings with pause, reader switches and exclusions); Findings "By host" view; campaign "Real Hosts" tile. Code in `src/features/inventory/linking/`.
- **AI artifacts (§17):** `AiArtifactGroupService` (single writer of `ai_artifact_group`/`ai_artifact_group_member`, run after each complete discovery scope and by `AiArtifactGroupJob`) groups `MCP_SERVER` rows by endpoint (`https://host[:port]`, across AWS and Azure, with auth modes and unauthenticated usage counts), declared AI-BOM resources by digest/versioned identifier (never `SOURCE_SCOPED_REF`), and model deployments by `<provider>/<model>` with the agents that use them. Read-only `/api/ai-security/artifact-groups` (entitlement `ai.security`), page `/inventory/ai/groups`. Azure AI resource IDs are stored lowercase (`AiSecurityObservationService.storedResourceId`, tenant V99 lowercases existing rows that do not collide). Endpoint-level AI Grid policies (D-8) are not built.
- **Shared hostname normalization:** `HostIdentityNormalizer` (IPs and EC2 instance IDs are never hostnames, AWS suffixes stripped, FQDN kept, generic names not match keys) replaces the old cut-at-first-dot logic in `CiResolutionService` and `PatchIngestionService`; an ambiguous CMDB alias now matches nothing. `ApplicationIdentifierNormalizer` makes every GitHub URL form `github:<owner>/<repo>` for BOM/SBOM application assets.

### AI software vulnerabilities and malicious packages (December 12, 2026)

Known flaws in the software that makes up or runs AI systems, matched to inventory (research note sections 4–6; nothing here needs a migration).

- **OSV:** `OsvObservationNormalizer` (the only OSV/GHSA-archive normalizer) turns OSV records in package ecosystems (npm, PyPI, Go, Maven, crates.io, NuGet, RubyGems, Packagist, Pub, Hex, GitHub Actions) into an `osv` observation and `ADVISORY_PACKAGE` targets per interval (`OsvAffectedRanges`), keyed by package-URL type and advisory name (`IdentityUtil.purlTypeForOsvEcosystem`, `advisoryPackageName`: Go as `golang`, PyPI per PEP 503); `GHSA-` records from OSV are skipped (the GHSA feed owns them), and records outside package ecosystems (Linux distributions) are staged as observations without package targets. Package ecosystems with no dedicated version comparator (GitHub Actions, RubyGems, Packagist, Pub, Hex) keep their ranges. Canonical ID: the `MAL-` ID (always CRITICAL), else a CVE record's own ID, else the single CVE alias, else the OSV ID. `osv` is a tenant source setting like `ghsa` (enabled when no row exists). `OsvTenantService` (HTTP 410 stub) is gone.
- **Package matching:** `IdentityUtil.correlationCoordKeys` also emits the advisory spellings of a component's ecosystem (`pypi`→`pip`, `golang`→`go`, `gem`→`rubygems`, `cargo`→`rust`/`crates.io`, `composer`→`packagist`, `hex`→`erlang`, `github`→`actions`), the full name from the package URL (Maven `group:artifact`, `@scope/name`, Go module path) and PEP 503 PyPI names, so GHSA and OSV targets match. Package-coordinate matches (`advisory-pkg-indexed-exact`, confidence about 0.6) still stay below the 0.68 automatic-finding floor (`app.correlation.non-cpe-create-min-confidence`): they show as applicable in the CVE workbench. Two kinds create findings automatically anyway: malicious matches, and vulnerable AI software (`FindingCorrelationAnalysisService.isEligibleAiSoftwareAdvisory`): a component whose package URL is in `AiSoftwareCatalog`, with a known version, inside an `ADVISORY_PACKAGE` target with an exact version, fixed version or last-affected bound, at HIGH/CRITICAL severity or in KEV. Unknown versions, name-only host applications, open-ended ranges and MEDIUM/LOW stay applicable CVEs; other packages keep the floor.
- **Malicious packages:** a vulnerability is malicious when its canonical ID is an OSV `MAL-` ID (`MaliciousAdvisories`). The finding is always CRITICAL (severity overrides are ignored), `FindingResponse.malicious` is true and S.AI Priority is pinned to 10. It is never closed automatically: a complete scan without the package (`AUTO_COMPONENT_REMOVED`, `AUTO_NOT_OBSERVED`) keeps it OPEN with `workflow_substate = REMOVED_PENDING_ROTATION` (event `MALICIOUS_PACKAGE_REMOVED`); a source that stops reporting (asset retired or inactive) keeps it open unchanged; a disabled source behaves as before. The package reappearing clears the stage. Manual RESOLVED on a held finding is 409; the owner closes it with `POST /api/findings/{id}/malicious-removal-attestation` (`TENANT_ADMIN`/`SECURITY_ANALYST`, both confirmations required, actor from the authenticated request). Suppression uses the normal finding flow.
- **Malicious-package response (#183 follow-ups, December 13, 2026):** a new malicious finding queues one owner email (tenant V101 trigger on `findings` insert → `finding_owner_notification`). `MaliciousOwnerNotificationService` (worker nodes, every minute by default, `app.findings.owner-notification.poll-ms`) waits up to an hour for the owner link, resolves the owner team and its notification address when sending, and sends through Resend (`ResendEmailClient`, idempotency key per row, backoff, at most 8 provider attempts). Each outcome is a finding event, `OWNER_NOTIFIED` or `OWNER_NOT_NOTIFIED` with the reason (finding closed, Unowned, conflict, email not configured, tenant key not ready, team has no address, provider rejected or no answer); existing findings are not backfilled. `GET /api/findings/{id}/owner-notifications` (`FindingOwnerNotificationController`, any member who can read the finding) feeds a status line on `MaliciousPackagePanel`. The panel also prompts for a ticket when an open finding has none (the routed `FindingTicketDialog`; nothing is created automatically) and offers "Start campaign for MAL-…", a previewed CVE-scope campaign for every finding of that ID (`LaunchCampaignAction`, `canLaunchCampaigns`).
- **Package advisory match rate:** `GET /api/operations/ecosystem-match-rates` (`EcosystemMatchRateService`, platform owners) counts per ecosystem, summed over active tenants: active components with a package URL and version, those with an `advisory-pkg-*` match, applicable, with findings, findings on those matches and false positives (closed `MANUAL_FALSE_POSITIVE` or excepted `FALSE_POSITIVE`). Each tenant is read in its own context with a 20-second statement timeout; failures are counted. Shown in Operations → Pipeline (`EcosystemMatchRatePanel`, not polled). It is the evidence for extending automatic findings beyond AI software.
- **AI software:** `AiSoftwareCatalog` lists AI gateways, model serving, AI frameworks/SDKs, vector databases, MCP servers/clients and coding agents by package-URL type and name (`*` for host applications). `FindingResponse.aiSoftwareClass` names the class. Findings filters `malicious` (both paging paths) and `aiSoftware` (cursor paging only; offset paging returns 400) select them. AI Findings → Software Vulnerabilities shows the `aiSoftware` scope; Overview leads with "Malicious packages present" when any are open; Findings, Unified Records and AI findings show a Malicious badge (the KEV badge style).
- **Repository AI tool config scan:** a GitHub source with path `repository/ai-config` (sync type `GITHUB_REPOSITORY_AI_CONFIG`, BOM Management → GitHub Auto-Pipeline, one repository) reads `.mcp.json`, `.claude/settings.json`, `.cursor/mcp.json`, `.codex/config.toml` and top-level `.github/workflows/*.yml` from the default branch (`RepositoryAiConfigScanner`, `GithubSbomIngestionCoordinator.ingestAiConfigFromGithub`). MCP servers launched by `npx`/`bunx` (npm) or `uvx`/`pipx run` (PyPI) and workflow `uses:` actions (`pkg:github/<owner>/<repo>`) with an exact version become components of the repository asset, through a separate keyed BOM source (`github-ai-config:SBOM:<asset>`) so the dependency-graph SBOM is not replaced. `@latest`, ranges, floating tags (`v1`), branches and bare commit SHAs are listed as `NOT_ASSESSED` in the run results and never get a version; a SHA followed by a `# v1.2.3` comment uses that version. Each declaration's pinning (`TAG`, `SHA_WITH_VERSION_COMMENT`, …) is in the upload evidence. A scan with nothing assessable withdraws the previous scan document. Misconfiguration rules (bypass modes, `pull_request_target`) are out of scope.
- **AI tools on endpoints (December 12, 2026):** AI Inventory is the home of AI applications installed on hosts, from every host-software source (ServiceNow, SCCM, Intune, AWS SSM, GCP VM Manager): `/inventory/ai/endpoint-tools` (`AiEndpointToolsPage`, `EndpointAiToolsController` `GET /api/inventory/ai-tools`, `ai.security`) counts machines by canonical asset and shows each machine's most recently observed version. Regular inventory keeps the record and shows an "AI" label (`AiSoftwareBadge`, `aiSoftwareClass`/`aiEndpointToolKey`) linking there. `*` catalogue entries match host software only (ecosystem outside `AiSoftwareCatalog.PACKAGE_ECOSYSTEMS`), in the host normaliser's `snake_case` form. Intune adds detected apps on the catalogue (no new Graph permission) through `CmdbIngestionService.ingestRowsForKnownHosts`, which never updates the host. CLI installs and editor extensions are usually not reported (accepted gap, stated in the product); Jamf deferred.
- **Not built:** account-wide config scans, MCP servers not on the catalogue counted as AI software, Jamf, vendor bulletins, owner-team notification for other finding kinds.

### Findings Risk (AI-context risk, tenant V100, December 12, 2026)

Every finding's **Risk** (`findings.risk_score`, 0–10, the Findings list Risk column and the input to the deadline) is set by the tenant's Findings Score configuration for every finding kind (VULNERABILITY, AI_POSTURE, AI_EXPOSURE, CRYPTO), and the finding stores the rules that set it. S.AI Priority is separate and unchanged (browser-only).

- **Single writer:** `FindingRiskService` writes `risk_score`, `risk_reasons` (matched rules: option, operator, value, actual, points, floor; strongest first), `risk_config_version`, `risk_scored_at`, `risk_context_valid_until` and the deadline. Every create, recompute, intelligence refresh, AI policy, AI exposure and CRYPTO mirror path goes through it; AI Grid and CBOM no longer have their own severity-to-risk tables or due-date code. It writes only when something changes.
- **Scorer:** `FindingsScoreService.score` over `FindingRiskAttributes` (the option list). Per rule the highest matching condition's points count; rules add up; Risk = min(10, total), raised to the highest matching floor. An attribute the finding does not have matches nothing. Saving a configuration validates it (400 for unknown options or fields such as the retired `weight`, points/floors outside 0–10, conditions adding nothing, more than 30 rules) and increments `risk_policies.findings_score_version`. The recommended preset is `RiskPolicyPresets.DEFAULT_FINDINGS_SCORE_CONFIG_JSON` (severity 4/3/2/1 for CVE or AI rule severity, KEV 3, EPSS 2/1, internet-facing 2, validated exposure path 2, secret access 1.5, sensitive data 1.5, external-facing agent 1, privileged identity 1, autonomous execution 0.5, business criticality 1/0.5, end of life 0.5, malicious package floor 10). V100 reset every tenant to it.
- **AI context:** `aisecurity.service.FindingRiskContext` links a finding to AI Grid artifacts through the AI Grid assessment subject (system subjects use their members), the exposure path, or an ACTIVE AI-BOM link to a LINKED declared resource; host CVEs and endpoints get none. Only accepted `KNOWN` facts inside their validity count (same acceptance as `AiGridAssessmentService.issue`); an active exposure path is `VALIDATED_EXPOSURE` + `OPEN`. `ASSET.internetFacing` is true only through AI context until cloud discovery captures host exposure. `ASSET.owner` is the resolved owner team.
- **Deadline:** clock start (`sla_started_at`, else first observed) plus the band days for Risk and the asset-criticality multiplier (`FindingSlaService`). Kept when a person set it (`due_at_manual`), while an exposure is NEEDS_EVIDENCE, and once passed (a lower band never un-breaches). A recurrence restarts the clock.
- **Rescoring:** `RISK_RESCORE` entries on `finding_delta_queue` (finding id in `component_id`), drained by the 2-second worker through `FindingRiskRescoreService` (CVE findings with approved effective intelligence). Producers: V100 triggers that fire only when a Risk input changes (asset criticality/environment/type/state/cloud, a finding's owner link or severity override, effective owner, team rename, AI-BOM links and declared-resource links, host-context facts, discovery scope completion, exposure paths and associations, system revisions); a configuration save (every open or suppressed finding, same transaction); the manual endpoint (returns `queued`); and the hourly risk sweep. Intelligence publication rescores inline through the same method.
- **APIs:** `FindingResponse.riskReasons` and `riskScoredAt` (the query-time `findingsScore` is gone); the AI findings API returns `riskScore`, `riskReasons` and `dueAt`; `RiskPolicyResponse` returns `findingsScoreVersion` and `recommendedFindingsScoreConfig`. Per-finding ServiceNow and Jira tickets add "Risk 9.5: Severity HIGH +3, …" (`FindingRiskReasons`, whose labels match the editor); CVE batch tickets do not.
- **UI:** the Findings Risk cell's hover lists the reasons; finding detail and AI finding detail show Risk with a reasons breakdown (`src/features/findings/RiskReasonsList.tsx`, `riskReasons.ts`) beside the due date.
- **Follow-ups:** host internet exposure from cloud discovery; vendor bulletin tracking (flaws announced without a CVE). The asset recompute path scores CVEs with canonical intelligence while the other paths use approved effective intelligence (pre-existing).

### Adding a Database Migration

There are now **two independent Flyway migration lines** — pick the right one:

- **Platform/`public` schema**: after the one-time reset, use `postgres_reset/V{next}__description.sql`; `V1__platform_schema.sql` owns `public`, `platform`, and the empty `tenant_default`. Every file must open with `-- migration-guard: platform-only` and must not contain tenant DDL or placeholders.
- **Per-tenant schema DDL** (every table inside `tenant_default`/`tenant_<id>`, including RLS): use `backend/src/main/resources/db/migration/tenant/V{next}__description.sql`, beginning with `-- migration-guard: tenant-only`. This line is applied by `TenantSchemaMigrationService` or `ProductionBootstrapCli`, independently from platform startup Flyway. Files may use `${tenantId}`/`${tenantSchema}` placeholders. **Current heads: platform V62 (`V62__search_database_private_link_fact.sql`) and tenant V121 (`V121__cbom_policy_shipping.sql`)**. Platform V62 registers the fact `search.database_source_without_private_link`, which AGCF-SVC-015 2.0.0 reads. Platform V61 registers the fact `network.app_access_type_configured`, which AGCF-SVC-009 2.0.0 reads. Platform V60 adds `change_reason` to `platform.ai_grid_policy_distribution`. Platform V59 adds `platform.cbom_rule_pauses` and drops the rule-package rollout leases, the PQC profile table and the crypto library catalog table (both are now versioned files in `resources/cbom-policy/`). Tenant V121 removes CBOM rule-package pinning and rollout state, adds `cbom_policy_state` and records on each assessment run and readiness row which package, profile and library catalog versions and tenant settings produced it. Platform V58 records key-exchange and signature support, parameter-set limits and build conditions per crypto library. Tenant V120 adds the IKEv2 transforms of CBOM protocols and the reader version behind a document's stored rows. Tenant V119 adds the evidence behind a "PQC-ready" crypto library override (source, scope, review date, build condition). Platform V57 and tenant V118 replace the AI Grid approval, certification, preview and rollout machinery with one simple flow (see "AI policy flow" below); text below about previews, approvals, distribution stages and release blockers describes history. Platform V53 adds the `AWS_AGENTCORE_HARNESSES` resource family, the `AGENTCORE_HARNESSES` capability and an unapproved preview version of seven AI Grid rules that covers AgentCore harnesses, their MCP servers and runtimes (see "AgentCore coverage" in [business-logic-guide.md](docs/business-logic-guide.md#agentcore-coverage-platform-v53)). Platform V52 adds the PQC policy profiles and the crypto library catalog; tenant V110 adds the CycloneDX 1.6/1.7 CBOM component fields, the quantum and function classes and optional-rule disabling, V111 the tenant PQC profile selection, library overrides and CBOM finding deadlines, and V112 application PQC readiness, readiness snapshots and `assets.data_secrecy_years`, and V113 the spec-declared component properties (execution environment, implementation platform, certification levels, key identifier, certificate serial number) and V114 the optional per-algorithm minimum versions of a tenant's crypto library overrides (see "PQC readiness" in [business-logic-guide.md](docs/business-logic-guide.md#pqc-readiness-december-2026)). Platform V45–V51 add the intelligence feed recovery, candidate evidence and full source-field changes, and tenant V104–V109 add BOM evaluation jobs, application component findings and finding automation (see [backend.md](docs/backend.md)). Platform V44 gives the 20 paused AI Grid rules whose "why it matters" text was a placeholder real text and their new package digests (no approval, no distribution change; live rules keep their approved packages, see "Control text" in [business-logic-guide.md](docs/business-logic-guide.md#control-text)). Tenant V103 removes the selections, parameters, scopes, overrides and unreferenced assessments of the 174 rules V41 and V42 deleted, named as in V102. Platform V43 adds seven paused AI Grid hardening rules rebuilt from rules V42 deleted (AGCF-DAT-013 encrypted transport and AGCF-DAT-014 key of your own, both MULTI_CLOUD; AGCF-DAT-015 vector-store principal boundary; AGCF-MDL-005 SageMaker storage key; AGCF-SVC-013 Azure ML managed network, AGCF-SVC-014 ML deployment egress, AGCF-SVC-015 Search shared private link), the two provider-neutral store facts and the AWS `S3_ENCRYPTION` and `AWS_VECTOR_STORE_ACCESS` collector scopes and capabilities (a missing permission is "not assessed" with the fix); every rule is VALIDATED 1.0.0, unavailable, unpinned and has no release decision (see "Hardening checks" in [business-logic-guide.md](docs/business-logic-guide.md#hardening-checks-platform-v43)). Platform V42 cleans up the paused AI Grid rules: it deletes 16 duplicates of live rules and 65 rules no collector can feed (recorded under "Missing connector evidence" in [business-logic-guide.md](docs/business-logic-guide.md#missing-connector-evidence)) and gives every remaining provider-specific rule a generic category ID, leaving 62 rules (41 available, 21 paused as `VALIDATED`, previewable and unapproved). Live logic does not change: renamed live rules keep their logic and operator settings, and folded or corrected logic of live rules ships as 10 unpinned, unapproved 2.0.0 previews. Its checks name rule IDs, not counts, so an operator's toggles never stop the upgrade. The Phase 2 catalog and its tooling are gone. Tenant V102 closes the open and suppressed AI posture findings of the rules V41 and V42 deleted (`AUTO_POLICY_PLATFORM_DEPRECATED`, with an event); it names the rules because exposure findings store correlation IDs. Release stays blocked while an available rule's approval has no answer-key run or precision review (`AiGridPolicyShippingStatusService`). Platform V41 cleaned up the AI Grid catalog: it deletes nine legacy rules that were hidden or could never match, and replaces 37 provider-specific rules and the last six legacy rules (no evaluation mode, provider or package) with 24 provider-neutral AGCF packages named for the risk (`AGCF-AGT`, `-MCP`, `-MDL`, `-GRD`, `-DAT`, `-SVC` IDs), leaving 152 rules, 41 available, every one an AGCF package; see "AI Grid provider-neutral rules" in [database.md](docs/database.md). Tenant V101 adds `finding_owner_notification` (FORCE RLS, one row per finding and kind) and the `findings` insert trigger that queues the owner email for a new malicious-package finding (see AI software vulnerabilities above). Tenant V100 adds the stored Risk columns on `findings` (`risk_reasons`, `risk_config_version`, `risk_scored_at`, `risk_context_valid_until`, `sla_started_at`, `due_at_manual`, backfilled from `DUE_DATE_UPDATED` events), `finding_list_projection.risk_reasons`, `risk_policies.findings_score_version`, resets every tenant's Findings Score configuration to the recommended one, and adds the `RISK_RESCORE` triggers and lookup indexes (see Findings Risk above). Tenant V99 adds the asset linking phases 3–7 tables (`asset_identity_exclusion`, `canonical_reader_setting`, `asset_linking_stats`, `ai_artifact_group`, `ai_artifact_group_member`), a BIOS UUID index, the `EXCLUSION_ADDED`/`EXCLUSION_REMOVED`/`READER_CHANGED` event types and lowercase Azure AI resource IDs. Tenant V98 adds the asset linking layer (identity observations, canonical assets and members, link edges and blocks, review items, the append-only `asset_link_event` and the per-tenant `asset_linking_setting`; see Asset Linking below). Platform V36 and tenant V97 let `AiGridRulePreviewService` run one exact AI Grid rule version beside the live one for named test tenants; results stay in `ai_grid_preview_results` and never reach findings, assessments, coverage or distribution. Platform V35 withdraws 89 AI Grid rules that can never be evaluated (kept, not deleted; `AiGridRuleIntegrityPostgresIntegrationTest` fails the build if an available rule has no collector, fact or handler). Tenant V96 drops the free-text `findings.assigned_to`, `investigations.assigned_to` and `investigation_runbook.lead_analyst`: a finding's assignee and an investigation's lead are workspace members only (`assignee_principal_id`, `lead_principal_id`), the findings list projection carries `assignee_principal_id`, and APIs return the member's display name (`assigneeName`, `leadName`) and reject free text with 400; platform V34 drops the same leftover projection column from `public.finding_list_projection`. Tenant V95 makes the inventory correlation trigger bump `platform.tenant_intelligence_processing.required_revision` once per tenant per transaction instead of once per component row (incremental correlation off). Tenant V94 drops the AI artifact owner columns and `ai_grid_owner_history`. Platform V33 drops `platform.ownership_domain_authority`; platform V32 drops the leftover `owner_group` column of `public.finding_list_projection`. Tenant V93 sets campaign owner-at-add status `LEGACY_PENDING_MIGRATION` to not recorded and narrows its check constraint. Tenant V92 drops `findings.owner_group` and the findings list projection `owner_group` column and index. Tenant V91 drops the legacy `ownership_rules` table. Tenant V90 adds a partial unique index so a person is linked to at most one identity per source. Tenant V89 adds `ownership_subject_id` to `ai_security_artifacts` and `ai_grid_systems`. Tenant V88 adds `investigations.lead_principal_id` / `coordinating_team_id`, `investigation_runbook.lead_principal_id` and the append-only `investigation_action_evidence`. Tenant V87 drops NOT NULL on `finding_suppression_requests.compensating_control`: only an ACCEPTED_RISK request needs a control. Tenant V81 replaces the V77 `schedule_inventory_correlation()` trigger function so an `inventory_components` update that changes only `ownership_subject_id` no longer bumps the tenant intelligence revision when incremental correlation is off. Ownership Release 2: tenant V24 (Phase 0B contracts §1.8, §2.2, §3.8, §4.11), V25 (cloud tags column widened to text), V26 (campaign `include_excepted`, reconciler index, plaintext `campaign_notify_groups.group_email` dropped), V27 (`campaign_software`: the software a user adds to a CVE campaign). Ownership MVP: platform V16 tenant data keys and per-domain ownership authority; tenant V21 identity and teams, V22 ownership core, V23 ownership projection columns. Earlier: platform V11–V15 managed sessions, invitations, operator enrollment, Standard enrollment policy and connector schedule progress; tenant V20 durable BOM uploads; CBOM program: V11 suppression requests, V12 assessment foundation, V13 canonical verification, V14 relationships, V15 rule-package lifecycle, V16 posture snapshots and report artifacts, V17 campaign findings and ticket attempts, V18 contradiction review, V19 CI gate policies and single-job gate tokens; `tenant/V10__crypto_finding_kind.sql` adds the `CRYPTO` finding kind; `tenant/V9__fix_intelligence_and_patch_management.sql` adds Fix Intelligence and patch management; `tenant/V2__ai_bom_correlation_evidence.sql` adds AI-BOM link lifecycle, `ai_bom_correlation_paths`, and independent gaps). Both baselines include the complete current schema, deployment metadata, harm-assessment baselines, AI-BOM integration, and runtime exclusion. `MigrationCatalogTest` asserts both targets; the next platform migration is V63 and the next tenant migration is V122, and each must update the test (and `TenantSchemaCompatibility` for tenant heads).

Never edit an already-applied migration file. (Before the one-time migration-history reset described below, a narrow exception existed for two pre-reset files that needed a schema-qualification fix — that fix is now simply part of the `V1` baselines, so no live exception currently applies; don't treat historical precedent as license to edit an applied migration today.)

The baseline migrations are `postgres_reset/V1__platform_schema.sql` (74 platform/public tables) and `tenant/V1__tenant_schema.sql` (145 tenant tables). They were regenerated from a disposable fully migrated database, including migration-owned catalog/budget seeds and no customer data. This explicitly authorized development reset replaces the previous V1–V10 platform and V1–V17 tenant histories. Use fresh task-owned databases for local bootstrap tests. Existing shared/deployed histories require read-only inspection and a separately authorized preservation/transition plan; do not reset them, repair their histories or overlay baselines on populated schemas. Future changes remain append-only (next platform V63, tenant V122).

### Scheduled Jobs

All source cron callbacks explicitly use UTC. Fixed-delay pollers have no wall-clock time zone. Deployed revisions/settings require separate verification. Manual EOL requests persist queue intent, including on API nodes, and execute through an eligible worker.

| Time | Job |
|---|---|
| `00:15` daily | Lifecycle date sweep (EOL/EOS transitions) |
| `01:00` daily | NVD incremental + KEV sync |
| `01:15` daily | GHSA sync |
| `01:45` daily | Microsoft + Red Hat CSAF/VEX sync |
| `02:00` daily | EUVD sync |
| `02:05` daily | Mark stale assets inactive |
| `02:30` daily | VEX staleness recompute; JVN sync |
| `02:45` daily | OSV platform sync: stages every record into `osv_advisories` and, for package ecosystems, an `osv` observation plus `ADVISORY_PACKAGE` targets (`OsvObservationNormalizer`; only records modified since the `osv:correlation` watermark, less one day, after the first run). Published records correlate through the normal pipeline |
| `03:15` daily | EPSS score refresh |
| `07:00` daily | Bidirectional ticket sync for ServiceNow and Jira (`FindingIncidentSyncService`) |
| `02:00` Sunday | EOL catalog refresh (stage 1) |
| `03:00` Sunday | EOL release data refresh (stage 2) |
| `03:30` Sunday | EOL slug resolution (stage 3) |
| `04:00` Sunday | EOL denormalization (stage 4) |
| Every 5 min | Run enabled GitHub SBOM sources |
| Every 5 min | Run enabled ServiceNow / SCCM / AWS / GCP Discovery scheduled syncs; generic Azure remains disabled for the pilot |
| Every 5 min | Directory sync (`DirectorySyncScheduler`, the single entry for ServiceNow, Entra ID and Okta): queued or due runs of enabled identity sources, per kind behind `app.ownership.servicenow.directory-enabled`, `app.ownership.entra.directory-enabled` and `app.ownership.okta.directory-enabled` (all off by default). Skipped on `api` and `schema-migrator` nodes |
| Every 15 min | Reopen expired suppressions |
| Every 15 min | Campaign membership reconciler (`CampaignMembershipReconciler`, Phase 0B §4.3): adds new and reopened in-scope findings to CVE campaigns and finishes MATERIALIZING ones; ≤20 campaigns per tenant, ≤1,000 members each. Skipped on `api` and `schema-migrator` nodes |
| Every 15 min | Campaign exception expiry (`CampaignExceptionExpiryJob`, Phase 0C §3.5): sets APPROVED campaign exceptions past `expires_at` to EXPIRED and records an `EXCEPTION_EXPIRED` activity (counts only). Skipped on `api` and `schema-migrator` nodes; refuses to run without an explicit tenant context |
| Every 2 sec | Drain `finding_delta_queue` (batches of 100) |
| Every 1 min (default) | Recover stale `PROCESSING` finding-delta-queue entries (sibling of the 2s drain, recovers from a worker dying mid-batch) |
| Every 30 min (default) | Entitlement shadow-mode sweep — recomputes corrected-vs-legacy entitlement decisions per tenant/key |
| Every 30 sec (default) | Demo dataset provisioning poll — seeds/repairs requested tenants' demo data once `ACTIVE` |
| Every 3 sec (default) | Poll `ingestion_jobs` for AI Security AWS/Azure discovery jobs |
| Deferred | `AiGridRuntimeIngestionWorker` is blocked and does not claim telemetry batches |
| Daily 02:17 (default) | `AiAgentExecutionRetentionService` — returns immediately while `AiRuntimeScope.excluded()` |
| Every 5 sec (default) | AI Grid assessment worker (`AiGridAssessmentWorker`); AI-BOM projection worker poll (`AiBomProjectionWorker`) |
| Every 60 sec (default) | AI-BOM projection reconcile; Copilot Studio schedule poll (`CopilotStudioScheduleService`) |
| Every 5 min (default) | BOM contribution backfill (`BomContributionBackfillService`) |
| Every 10 min (default) | Asset linking (`AssetLinkingJob`, `app.asset-linking.cron`): derives host identity observations, links hosts (H1–H6), images (I1) and repositories (R1) into canonical assets, opens H7/H8 suggestions, stores the duplicate-ratio baseline (alert on a >20% change), re-projects CVE affected-asset counts when `ASSET_COUNTS` is on and links changed, and logs a daily `asset_linking_summary` per tenant. `app.asset-linking.enabled=false` stops it; a tenant can pause automatic linking. Skipped on `api` and `schema-migrator` nodes |
| Every 10 min at `:05` (default) | AI artifact grouping (`AiArtifactGroupJob`, `app.ai-artifact-groups.cron`, `app.ai-artifact-groups.enabled`): MCP endpoint, declared-resource and model groups for tenants entitled to `ai.security`. Skipped on `api` and `schema-migrator` nodes |
| Every 1 min (default) | Ownership maintenance (`OwnershipMaintenanceJob.run`): claim expiry, re-resolution queue, asset/finding linking, occurrence and AI subject registration, and effective-cache refresh for changes not already refreshed after commit. Skipped on `api` and `schema-migrator` nodes |
| Every minute at `:45` (default, deployed profiles with `enforce-schema-version`) | Tenant schema state line (`TenantSchemaStateReporter.report`): `tenant_schema_state unready_tenants=N supported=MIN..MAX active_versions=MIN..MAX packaged_target=N`, the control-plane view that readiness keeps UP through. `release.py` reads it. Skipped on `api` and `schema-migrator` nodes |
| Every minute at `:30` (default) | Worker progress line (`TenantWorkProgress.report`): `tenant_work_progress outcome=healthy|degraded|failing|idle succeeded=N failed=M` for the outermost tenant-scoped background calls since the last report. Lab release alarms and `release.py verify` read it. Skipped on `api` and `schema-migrator` nodes |
| Every 60 sec (default, `app.findings.owner-notification.poll-ms`) | Malicious-package owner email (`MaliciousOwnerNotificationService.poll`): claims due `finding_owner_notification` rows per active tenant under a lease, sends through Resend and records the outcome on the finding. Runs only where background tasks are allowed |
| Hourly at `:23` UTC (default, `app.findings.risk-sweep.cron`) | Risk sweep (`FindingRiskRescoreService.sweep`): queues `RISK_RESCORE` for findings never scored, scored under an older configuration version, or whose AI context expired (`risk_context_valid_until`), at most 5,000 per tenant per run. Runs only where background tasks are allowed (`finding-risk.sweep`) |
| Hourly at `:07` (default) | Ownership effective-cache reconciliation (`OwnershipMaintenanceJob.reconcileCache`): queues active subjects with no cache row |
| Every 15 min (default) | Bounded `CRYPTO` mirror repair (`CbomFindingMirrorSweep`, ≤500 drifted findings per tenant); routine mirroring is `CBOM_DELTA` on `finding_delta_queue` |
| Every 60 sec (default, `app.cbom.policy-refresh.interval-ms`) | CBOM policy refresh (`CbomPolicyRefreshJob`): brings each tenant in step with the live rule package, platform rule pauses, PQC profiles and library catalog, ≤20 tenants and ≤200 reassessment jobs per run, claimed per tenant in `cbom_policy_state`. Runs only where background tasks are allowed (`cbom-policy.refresh`) |
| `00:30` daily | CBOM posture trend snapshot per tenant (`CbomVisibilityService`) |
| `03:20` daily | CBOM PQC readiness reconcile (`CbomReadinessReconcileJob`, `app.cbom.readiness.reconcile-cron`): recomputes application readiness (≤ 500 per tenant, oldest first) and replaces the day's `cbom_readiness_snapshots` rows |
| `02:40` daily | CBOM evidence expiry: re-evaluate certificates/keys that crossed expiry or warning thresholds (`CbomEvidenceExpiryService`, ≤100 CBOMs per tenant) |
| Hourly (default) | CBOM report retention: clear content past `app.cbom.reports.retention-days` (default 90) and mark EXPIRED |
| Every 60 sec (default) | Demote AI Grid validated exposures with expired evidence |
| Daily 02:20 (default) | Sweep Azure AI credential profiles for expiry |
| Every 30 sec (default) | Bring each active tenant in step with the AI policy catalog (`AiGridPolicyRolloutJob`, worker nodes) |
| Hourly | Policy-based auto-close findings |
| Hourly | Demo tenant expiry check |
| Midnight | Nightly re-run of all approved suppression rules |

A handful of additional infra-level jobs also run (ingestion job polling every 2s, finding-projection maintenance and BOM-projection reconciliation every 5 min, vulnerability queued-run polling every 5s, performance telemetry snapshot every 30s) — see [backend.md](docs/backend.md) for the full list.

### Known Limitations

- `POST /api/cve-detail/{cveId}/suppress` persists suppression state via `OrgCveRecordService.suppress()` and returns a `SuppressionResponse`. Suppression expiry is handled by the 15-minute reopen job.
- Multi-tenant schema-per-tenant isolation is implemented (see "Multi-Tenancy Status" above). Full RLS enforcement across production tenants remains gated by `ProductionSafetyValidator.validateRuntimeRoleCannotBypassRls()` (confirms the runtime role is non-superuser and lacks `BYPASSRLS` before enforcement is allowed to proceed).
- The live CVE workflow is the CVE Assessment Workbench at `/vuln-repo/org-cves`. The unused standalone `CveDetailPage.tsx` was removed during UI 2.0 cleanup; use the workbench and its feature components.
- GHCR attestation ingestion does not yet perform cryptographic signature verification.
- Generative assistance defaults off and is hard off for the deployed pilot before credential resolution; startup rejects enablement. Deterministic recommendations and honest fallback remain. See `GenerativeAssistancePolicy` and [business guidance](docs/business-logic-guide.md#ai-integration-openai).
- Ticket creation goes through `TicketingService` (`com.prototype.vulnwatch.ticketing`) and lands in the tenant's active system — the Jira connector overrides ServiceNow for new tickets, while existing tickets stay with the system in `findings.incident_provider`. `POST /api/cve-detail/{cveId}/servicenow-incident` and `POST /api/findings/{id}/servicenow-incident` keep their paths for existing clients; prefer `/api/cve-detail/{cveId}/ticket` and `/api/findings/{id}/ticket`, whose responses name the provider. `FindingIncidentSyncService` (daily 07:00 UTC) syncs both directions per finding, with `incident_pushed_status` as the loop breaker. The Jira host has no default in the outbound allowlist: add a `jira=` entry to `HTTP_OUTBOUND_ADDITIONAL_ALLOWED_HOSTS`, which extends the default catalogue (`OutboundHostPolicy.DEFAULT_ALLOWLIST`). Setting `HTTP_OUTBOUND_ALLOWED_HOSTS` replaces that catalogue instead.
- The CVE Workbench findings tab's "Create tickets in ServiceNow" checkbox is a create-tickets toggle (unchecked sets `ticketTarget` to `JIRA` and creates none); its label predates the Jira connector.
- S.AI Risk Score and S.AI Priority are computed entirely in the browser from existing API data — they are not stored in the database and recalculate on every render. They are distinct from a finding's stored Risk (Findings Risk above).
- SCCM/MECM is live (`SccmCmdbSyncService`, durable `SCCM_CMDB` ingestion jobs). `SccmJdbcPolicy` admits only `jdbc:sqlserver://host[:port]` URLs whose host is listed in `SCCM_ALLOWED_HOSTS` (empty approves nothing, so the connector cannot connect until an operator names the hosts), with a short property allowlist and no credentials in the URL; it is re-checked on every connection. SQL Server authentication only — Windows integrated authentication would use the backend host's identity and is rejected — and mock mode is rejected at save. Private addresses are allowed; loopback, link-local and metadata addresses are not. The policy resolves the host before connecting, but the driver resolves it again, so keep the allowlist operator-curated.
- GCP Discovery (`gcp-discovery`, `GcpDiscovery*` services, durable `GCP_DISCOVERY` jobs, tenant V8 `gcp_discovery_configs`/`gcp_discovery_targets`). The customer configures the connector with their own GCP service account key (JSON), stored encrypted in `credential_secret`, never returned, and covered by `ProviderCredentialMigrator`; they grant that account `roles/browser`, `roles/cloudasset.viewer`, `roles/compute.viewer` and `roles/osconfig.inventoryViewer` on each project. `GcpServiceAccountKey` accepts only `type: service_account` keys with Google's own `token_uri` and universe, because the auth library follows the key's token URI and other credential types name arbitrary URLs or files. The first save adds the key's own project as a target; more projects can be added. Compute Engine VMs become HOST assets with VM Manager packages fed through `CmdbIngestionService`; GKE, Cloud Run, Cloud Functions, Cloud SQL, Storage and Artifact Registry come from Cloud Asset Inventory as CLOUD_RESOURCE assets. Resource APIs go through `OutboundHttpClient` (provider `gcp`, fixed `*.googleapis.com` hosts); token minting uses the Google auth library's own transport to `oauth2.googleapis.com`. Assets are marked INACTIVE only when their type was listed completely and non-empty in that run. Projects only; folder/org scope is not implemented.
- **Cloud Resources** (`/inventory/cloud-resources`, `CloudResourcesPage`, `GET /api/cloud-resources`) lists every asset with cloud metadata across AWS, Azure and GCP, with provider/account/region/type/state facets and search; VMs link to host detail.
- AWS Discovery (`aws-discovery` connector) is scoped to EC2 instances via SSM; multi-account/region support via `aws_discovery_targets` with cross-account role ARN + external ID.
- Generic Azure Discovery is contained independently of entitlements; Azure AI static discovery is separately retained under its provider, role and entitlement controls.
- Remediation Campaigns (`CampaignController`, `/vuln-repo/campaigns`) and cryptographic BOM tracking (`CbomController`, `/api/bom/cbom`) are shipped and now covered in [business-logic-guide.md](docs/business-logic-guide.md) and [database.md](docs/database.md), though not at the same field-level depth as the core finding/CVE workflow — read the controllers/DTOs directly if you need more.
- AI-BOM → AI Grid integration (common BOM lifecycle, declared AI inventory, transitive-dependency correlation into canonical findings, and the reviewed deployment-mapping workflow) is fully shipped — see "AI-BOM → AI Grid Integration" in [business-logic-guide.md](docs/business-logic-guide.md) and the "BOM Common Lifecycle" / "AI-BOM Declared Resources" tables in [database.md](docs/database.md). Model scanning, new BOM-derived exposure rules, CBOM findings consolidation, and broader package identity normalization were deliberately excluded from scope, not deferred by oversight. BOM coverage policies remain disabled in the AI Grid policy catalog on purpose — `provenance.ai_bom_present` is registered as `COVERAGE_CONTEXT` evidence only, never a `POSTURE_FINDING` input.
- AI Security / AI Grid (`com.prototype.vulnwatch.aisecurity`, entitlement-gated `ai.security`) is a large, separately-governed module — see [business-logic-guide.md](docs/business-logic-guide.md#ai-security--ai-grid-pipeline) for the full pipeline. Its tables have no JPA entity/repository (JdbcTemplate-only); Azure discovery is newer/less battle-tested than AWS and has its own kill switch; Macie/Purview integrations are strictly read-only against existing classification results.
- The development migration reset is intentional and explicitly authorized: the complete platform and tenant histories are each consolidated into V1. The reset/adoption procedure doc (`development-v1-baseline-reset.md`) was archived outside the repo under `Other Docs/Archive/`. `.github/scripts/check-migrations.py` has no reset exception (the former all-V1 exception was removed on November 14, 2026); a future reset needs its own explicitly authorized change to that checker. Preserve its location; do not restore it to justify a reset. Shared/deployed history must be inspected before any separately authorized transition.
- Operational source references are [bootstrap wrapper](backend/scripts/run-schema-migration.sh) and [runtime-role grants](backend/scripts/provision-runtime-role.sql).
- **Ownership (Release 1)** is built but off by default and not release-qualified: open items are the KMS spike, benchmarks at expected size, 100k/300k-user search plans, a real ServiceNow CMDB sample, and browser/live verification (the staleness and anomaly thresholds follow plan §12.1/§12.3). Schema reset and baseline adoption clone tables but not functions, triggers or views, so a reset tenant lacks `ownership_effective_for`, `ownership_effective_assignment` and the `ownership_event` append-only trigger; normal provisioning through tenant Flyway is unaffected.
- **Fix Intelligence** is re-enabled (see the Fix Intelligence section). The Intune, BigFix and Tanium providers are verified only against mocked APIs; validate them against real instances before release qualification.

- **Leftover scaffolding:** `FixApplicabilityDecision` and `JiraIssueBacklog` entities have no migration, and `JiraIssueStatusSyncService` was removed; do not wire them without a migration. The patch-management scaffolding (`Fix`, `CveFixMap`, `AssetFixStatus`, `PatchConnectorCredential`, `FixApplicabilityService`, `dto/patch/*` and the `.disabled` patch configs) was removed when the real pipeline replaced it.
- The production-bundle credential check (`frontend/scripts/verify-production-bundle.mjs`, run as part of `npm run build`) scans the built output for dev-credential literals and provider secret patterns. Production builds also reject static authentication inputs. New pages, including `src/features/fix-intelligence/`, must use the shared API layer so base URL, authentication and error handling stay consistent; do not add raw authenticated requests or inline credentials.

### GitHub Token

For GitHub SBOM / GHCR / GHSA features, place a token in `backend/secrets/github-api-token` (gitignored). Resolution order: `GITHUB_API_TOKEN_FILE` → `backend/secrets/github-api-token` → `GITHUB_API_TOKEN`.

## Conventions

These are prescriptive. PRs that violate them will be rejected.

### What counts as "done"

A change is done when **all** of these are true:

1. **Behavior is verified.** Backend: at least one test exercises the changed code path (unit, controller IT via `@PostgresControllerIntegrationTest`, or service IT). Frontend: at least one vitest test exercises the changed page or hook. "Verified by manual testing" is not done.
2. **CI is green.** All gates above pass: lint, typecheck, build, coverage thresholds, JaCoCo line floor, SpotBugs, Failsafe ITs.
3. **No new warnings introduced.** ESLint or `tsc` warnings on touched files block merge — fix them in the same PR.
4. **PR template is filled in.** Scope, why, repro, test added/changed, blast radius, rollback. Empty sections = reject.
5. **UI changes follow the shared standard.** Reuse the shared UI 2.0 shell, components and tokens, run relevant journey/axe checks, and record approved departures with their pros/cons and app-wide consistency plan. Type-check passing does not establish working behavior or visual consistency.

### When to add a test

| Change | Test required |
|---|---|
| Bug fix | Yes — a regression test that fails before the fix and passes after. |
| New API endpoint | Controller IT covering happy path + at least one auth/error case. |
| New service method called from a controller | Service-layer IT or a controller IT that exercises it end-to-end. |
| New frontend page / new top-level component | Vitest page test asserting render + at least one interaction. |
| Refactor with no behavior change | No new test, but existing tests must still pass. If they don't exist, that's a separate gap — file it as an issue, don't silently leave the code uncovered. |
| Migration-only PR | A repo IT that asserts the new schema state, OR a service IT that exercises the new column. |
| Frontend-only style/copy change | No test required if no logic changed. |

### When to refactor vs. leave alone

- **Bug fix scope is the bug.** Don't refactor surrounding code in the same PR even if it's tempting. File a follow-up issue.
- **If you must refactor to fix the bug**, keep the refactor and the fix in **separate commits** so the fix is reviewable without the noise.
- **Don't migrate old code to new patterns opportunistically.** The scaffolding READMEs (`backend/src/test/java/com/prototype/vulnwatch/support/README.md`, `frontend/src/test/README.md`) explicitly say: migrate when you're already in the file for another reason. Otherwise, leave it.
- **Premature abstraction is rejected.** Three similar lines is fine. Don't introduce a helper for two callers, an interface for one implementation, or a feature flag for hypothetical future configurability.

### Naming and commit conventions

- **Migrations**: `V<next>__short_snake_case.sql` in the appropriate independent line: `backend/src/main/resources/db/migration/postgres_reset/` for platform/public DDL or `backend/src/main/resources/db/migration/tenant/` for tenant-schema DDL.
- **Tests**: backend Postgres ITs end with `PostgresIntegrationTest.java` (Surefire-excluded, Failsafe-included). Frontend page tests live next to the page as `<Page>.test.tsx`.
- **Commits**: imperative subject ≤72 chars. Body explains the *why*, not the *what* — the diff already shows the what.
- **Branch names**: `<type>/<short-slug>` where type is `fix`, `feat`, `refactor`, `chore`, `docs`. Example: `fix/correlation-applicable-state-filter`.

### Never-touch list (require explicit approval before changing)

- **Already-applied Flyway migrations** (`backend/src/main/resources/db/migration/postgres_reset/V*.sql`). Add a new migration; never edit an applied one.
- **Security config** (`com.prototype.vulnwatch.config.SecurityConfig`, `ApiKeyAuthenticationFilter`, anything that decides who's authenticated or authorized).
- **Tenant scoping** (`TenantService`, `TenantContext`, multi-tenant filter logic). Cross-tenant leaks are the worst class of bug.
- **Deploy infra** (`infra/`, `Dockerfile`, `.github/workflows/`). Changes here affect deploy/build for everyone — flag in PR description.
- **Golden contract fixtures** (`backend/src/test/resources/fixtures/golden/*.sha256`). Changing a hash means the canonicalized output changed — that's an API contract change. Justify in the PR.
- **`scripts/`** — operator scripts that touch the running database or production-like state.

### Things that get rejected on sight

- Edits to applied migrations (re-edit V21 instead of writing V42).
- New `console.log` / `System.out.println` left in shipped code.
- `// TODO` comments without an owner or linked issue.
- Mocking the database in integration tests instead of using `@PostgresIntegrationTest`.
- Adding `--no-verify` / `--no-gpg-sign` to git commands in CI or scripts.
- Coverage thresholds lowered — floors only move up, never down. Raise them as new tests are added.
- New `any` types in TypeScript or `@SuppressWarnings("unchecked")` in Java without a comment explaining why.
- New external HTTP calls without a corresponding `MockRestServiceServer` test (see `ApiContractGoldenPostgresIntegrationTest`).
- Files added to `frontend/src/components/` larger than ~300 lines — split into a feature directory under `frontend/src/features/<feature>/`.
# Database migration rules

The database uses independent V1 Flyway baselines: platform V1 owns `public`, `platform`, and the empty `tenant_default` schema; tenant V1 owns complete per-tenant DDL, RLS, constraints, and tenant-safe seeds. Migration files are append-only and applied migrations must never be edited, deleted, renamed, or moved. Fresh PostgreSQL validation, the static migration checks (`check-migrations.py`, `check-tenant-ddl.py`), PostgreSQL integration, and an up-to-date/merge-queue branch are required before merge. The explicitly authorized development reset/adoption procedure (doc now archived, see Known Limitations); it does not authorize a shared/production database reset.
