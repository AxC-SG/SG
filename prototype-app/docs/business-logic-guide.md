# VulnWatch — End-to-End Business Logic Guide

Last updated: 2026-10-28 (UI 2.0 documentation alignment)

**Audience:** Engineers and product stakeholders who need to understand how the platform works end-to-end.

---

## UI 2.0 workflow contract

The migration is complete for tenant, platform and authentication screens. Presentation is shared through UI 2.0; business workflows still use the existing queries, DTOs, enums, mutations and authorization. The `/demo` public site intentionally has its own styling boundary.

New screens reuse the shared UI 2.0 shell and components. Keep domain distinctions visible: queue totals versus narrowed/page-local results, selection versus detail navigation, CVE applicability versus analyst impact, persisted assessments versus local drafts, and roles versus tenant entitlements. Reuse shared presentation without merging these semantics or inventing unsupported actions. Retired Fix Intelligence pages redirect to Findings; contained runtime/provider/patch capabilities remain unavailable.

Changes to shared interaction or presentation patterns require user approval during development after explaining alternatives, pros/cons and how affected screens will converge.

## Core Concept: What VulnWatch Does

VulnWatch is a vulnerability operations platform. It answers: *"Which of our software components have known vulnerabilities, how bad are they, and what should we do about them?"*

The pipeline is:

```
Inventory IN          →   Vulnerability Intel IN    →   Correlation
(SBOMs, CMDB sync,        (NVD, GHSA, KEV, CSAF,       (CPE join +
 AWS discovery)            EPSS, EUVD, JVN)             version check)
                                                             ↓
                                                      Findings + Workflow
                                                      (triage, assign,
                                                       suppress, resolve)
```

---

## Multi-Tenant Architecture

### Schema-Per-Tenant Isolation

Every tenant gets its own PostgreSQL schema. The `TenantAwareDataSource` wraps HikariCP and sets `search_path = <tenant_schema>,platform` on every connection checkout (platform-context work uses `platform,public`). This means:

- Search path routes ordinary reads; isolation additionally requires forced RLS and a restricted non-owner/non-superuser/non-BYPASSRLS role. Search path alone does not prevent explicitly qualified cross-schema SQL.
- Platform-level tables (`tenants`, `app_users`, `tenant_memberships`, etc.) live in the `platform` schema.
- Per-tenant operational tables (`findings`, `assets`, `inventory_components`, `org_cve_records`, etc.) live in each tenant's schema.

### Tenant Context Flow

1. The servlet `TenantResolutionFilter` supplies explicitly enabled local header/default compatibility before the security chain. `ApiKeyAuthenticationFilter` then validates JWT mode/issuer/audience/access use and installs the revalidated tenant ID/schema before any tenant transaction. Deployed header/default fallback is disabled.
2. Human authority comes from the current ACTIVE user, stored global grants and current membership/support access, not JWT role escalation. `TenantRolePolicy` accepts only TENANT_ADMIN, INVENTORY_ADMIN, SECURITY_ANALYST and READ_ONLY_AUDITOR as membership roles. Tenant claims select a workspace; they cannot authorize it. Machine JWTs additionally require an ACTIVE same-tenant registry entry for the verified subject; the key ID alone cannot authenticate.
3. `TenantStatusFilter`, `TenantLifecycleGuardService` and schema compatibility checks reject unavailable workspaces. Background paths establish context before their transaction (`TenantWorkRunner`); `TenantSchemaExecutionService` rejects tenant/schema switches through its scoped runner during an active transaction; establish platform context before the transaction as well.
4. `TenantAwareDataSource` sets search path and RLS context on acquisition. Platform work uses explicit platform context; missing required tenant context receives a nonmatching sentinel. Physical connections with unfinished transactions or failed reset are discarded.

See [backend authentication and capability rules](backend.md#authentication) for LOCAL/EXTERNAL, public exchanges, CSRF and independent containment.

### Tenant Lifecycle

Tenant creation returns 202/PROVISIONING. The separate schema control plane migrates, grants and verifies before activation; failure leaves PROVISIONING_FAILED and explicit retry is required. The development example can opt into synchronous provisioning on a disposable local database, not a deployed runtime.

`DemoLifecycleService.expireDemoTenants` checks the stored `demoExpiresAt` under a tenant-row lock and commits EXPIRED plus its audit together. It retains schema/data/shared history. Manual destructive deletion remains hard-disabled by `ManualTenantDeletionPolicy`; expiry does not authorize purge. `DemoDatasetProvisioningService` serializes requested seed data and completion markers in one tenant transaction after ACTIVE; it does not promise a new retention period or capacity. Existing TTL/policy values are configuration, not commitments made by this guide.

### Tenant-Authorized Support Access

`TenantSupportAccessController` (its `platform.tenant_support_grants` table lives in the `postgres_reset/V1__platform_schema.sql` baseline) lets a tenant admin grant a time-boxed, break-glass platform-owner access grant (`POST /api/tenants/{tenantId}/support-grants`, `TENANT_ADMIN`), which the invited platform owner then accepts (`POST /api/auth/support-grants/{grantId}/accept`). This is distinct from — and layers on top of — the existing `tenant_support_grants` table and `TenantSupportGrant` lifecycle described elsewhere in this doc; the new piece is that the *tenant* can initiate the grant rather than only the platform owner requesting access.

---

## Inventory Pipeline

### SBOM Ingestion

SBOMs arrive via three paths:
1. **File upload** — `POST /api/bom/upload` with multipart file (`POST /api/bom/fetch` and `POST /api/sbom-fetch` cover URL/endpoint fetch)
2. **Endpoint fetch** — backend pulls SBOM from a configured URL on a schedule
3. **GitHub** — periodic fetch from GitHub dependency graph or GHCR attestation for configured repos

**Processing flow:**
1. Parse SBOM (CycloneDX JSON/XML or SPDX JSON)
2. Normalize each component: name, version, PURL, CPE
3. Resolve or create `SoftwareIdentity` (deduplication by normalized name + ecosystem)
4. Create/update `InventoryComponent` records linking identity to asset
5. Resolve CPEs: match against `cpe_dim` and write `inventory_component_cpe_map`
6. Update `SbomUpload` status (`IN_PROGRESS` → `SUCCESS` or `FAILURE`)

**Deduplication:** Components are deduplicated by `(softwareIdentityId, assetId)`. Re-ingesting the same SBOM updates version and metadata; it does not create duplicate rows.

### CMDB Sync (ServiceNow)

`ServiceNowCmdbSyncService` pulls CI records from ServiceNow CMDB using the configured instance URL and credentials.

**Flow:**
1. Fetch discovery-model rows and software-install rows from the configured ServiceNow tables via the Table API
2. Enrich install rows with their discovery-model data and hand both to `CmdbIngestionService.ingestRows`
3. Create/update `Ci` records, `CiAlias` records for alternative identifiers, `SoftwareInstance`s, and `InventoryComponent`s
4. Write `SyncRun` with outcome metrics

### CMDB Sync (SCCM/MECM)

SCCM/MECM is a live inventory source. `SccmCmdbSyncService` admits one run per configuration under the configuration-row lock, enqueues a durable `SCCM_CMDB` ingestion job, and the worker reads active hosts and their installed software from the tenant's SCCM SQL Server (`v_R_System` joined to `v_GS_INSTALLED_SOFTWARE`), derives discovery rows per publisher and product, and ingests through the shared CMDB pipeline. `SccmJdbcPolicy` gates every connection: only `jdbc:sqlserver://host[:port]` with a short property allowlist, host listed in `SCCM_ALLOWED_HOSTS`, SQL Server authentication, no loopback/link-local/metadata address. No mock inventory substitutes for customer ingestion.

### AWS Discovery

`AwsDiscoveryClient` discovers EC2 instances via AWS Systems Manager (SSM).

**Flow:**
1. Resolve credentials via `AwsCredentialProvider` (IAM role assumption, access keys, or instance profile)
2. For each configured `AwsDiscoveryTarget` (account + region + optional role ARN):
   - Call `DescribeInstanceInformation` via SSM to get managed instance inventory
   - Map instance metadata (instance ID, OS, platform) to Scout `Asset` records (`AwsResourceIngestionService`)
3. Multi-account supported via cross-account role ARN + external ID

**Auth types** (`AwsAuthType` enum): `INSTANCE_METADATA`, `ACCESS_KEY`, `CROSS_ACCOUNT_ROLE`.

### Azure Discovery

Generic Azure discovery is contained by `GenericAzureDiscoveryPolicy` at configuration/test/admission/worker/client boundaries. Saved configurations, subscriptions and inventory are retained; customer settings or entitlements cannot enable collection. The retained static Azure AI/Foundry connector belongs to the separate AI Security pipeline, with its own availability, role, entitlement, kill-switch and evidence-completeness controls.

---

## Vulnerability Intelligence Pipeline

### Sources

| Source | Schedule | Data |
|--------|----------|------|
| NVD | Daily 01:00 + incremental | CVE records, CVSS scores, CPE applicability |
| CISA KEV | Daily 01:00 | Known-exploited CVE list |
| GHSA | Daily 01:15 | GitHub Security Advisories |
| Microsoft CSAF/VEX | Daily 01:45 | Microsoft product VEX assertions |
| Red Hat CSAF/VEX | Daily 01:45 | Red Hat product VEX assertions |
| EPSS | Daily 03:15 | Exploit Prediction Scoring System scores |
| EUVD | Daily 02:00 | EU Vulnerability Database |
| JVN | Daily 02:30 | Japan Vulnerability Notes |
| OSV | Daily 02:45 | OSV advisories (per-tenant correlation 02:50) |

### What Gets Written

- `vulnerabilities` — one row per CVE with CVSS base score, description, published date
- `vulnerability_targets` — CPE match patterns for each CVE (drives correlation)
- `vulnerability_intel_summary` — read-model projection aggregating all intel for a CVE
- `vulnerability_intel_observations` — per-CVE signals (KEV membership, EPSS score, CSAF assertions)
- `vex_assertions` — VEX statements from CSAF documents

### VEX Processing

CSAF documents contain VEX statements asserting whether specific product versions are affected, not affected, fixed, or under investigation. `VexAssertion` entities store these statements. The `VexStalenessRecomputeJob` (daily 02:30) re-evaluates VEX assertions against current inventory to handle document updates.

---

## Asset Linking (Deduplication)

One machine reported by a CMDB, a cloud account and a patch tool is three `assets` rows, so every per-asset number counts it three times. The linking layer groups such rows into one canonical asset while leaving them, and their findings, untouched. Container images and code repositories are grouped the same way.

1. **Observe.** Each host asset gets an identity observation. ServiceNow reports hostname/FQDN, serial, CMDB object ID, IP and MAC (default install fields include `installed_on.serial_number`, `object_id`, `fqdn`, `ip_address`, `mac_address`); SCCM adds BIOS serial, SMBIOS GUID, MACs and IPs; AWS adds ENI MACs, private/public addresses and the private DNS name; GCP adds `networkIP`/`natIP`; Intune adds Ethernet and Wi-Fi MACs; cloud hosts get provider + instance ID from their ARN or resource name; patch devices contribute their serial from `device_identities`. Generic serials (`To be filled by O.E.M.`, `0`, …), all-zero BIOS UUIDs, locally administered MACs, bogon IPs and generic hostnames are dropped, and a tenant can add its own values (for example the serial its cloned VMs share).
2. **Link.** Every 10 minutes (and immediately after a manual change) the tenant's assets are evaluated in full. Hosts link on a shared cloud instance ID (H1), a CMDB object ID equal to a cloud instance ID (H2), a serial (H3), a BIOS UUID (H4), a usable hostname plus a shared MAC (H5), or an FQDN plus a private IP (H6). Images link on their `sha256` digest, across registries; repositories on `<host>/<owner>/<repo>`. Names alone never link.
3. **Suggest, don't guess.** A hostname plus a private IP (H7), or a MAC plus a private IP that each source reports for one asset only (H8), opens a suggestion in the review queue instead of linking. Reviewers link or keep apart; suggestions need ≥ 70% acceptance before a rule is promoted.
4. **Refuse to guess.** A host group is left unlinked, with a review item, when its members disagree on an instance ID, serial or BIOS UUID, when two members come from the same source, when it holds a pair an admin separated, or when it has more than 20 members. A key shared by more than 50 assets is ignored as a bad key.
5. **Stay stable.** A canonical asset keeps its ID: when two groups merge the older one survives and the other points to it; when a group splits the part with the oldest member keeps the ID.
6. **Humans win.** An admin can unlink a source (it is then never linked back to those members by a rule) or link two assets the rules did not; both need a preview token and are audited.
7. **Switch readers one at a time.** Each tenant turns readers on separately (all off by default), comparing against the per-source view: the Hosts list (one row per real host), CVE affected-asset counts, findings grouped by host and vulnerability (source findings are kept, never suppressed), one SLA clock per group from the earliest first-seen (D-2), the canonical owner from the highest-priority source (D-3), one ticket per host and vulnerability, and real-host counts on campaigns.
8. **Watch the ratio.** Each evaluation stores the tenant's duplicate ratio and logs `asset_linking_duplicate_ratio_alert` when it moves more than 20% from the last run, usually a bad key or a connector change; the daily `asset_linking_summary` line gives the ratio for reporting.

**AI artifacts.** AI artifacts come from one connector each and are not merged. Instead, MCP servers that reach the same endpoint are grouped (with how many usages lack authentication), the same model or dataset declared in several AI-BOM sources is grouped (a digest or versioned identifier only), and model deployments roll up by provider and model with the agents that use them. Azure resource IDs are stored lowercase, because Azure returns the same resource with different casing.

---

## Correlation Engine

The correlation engine answers: *"Which of our software components match CVE applicability criteria?"*

### CPE-Based Matching

1. `InventoryComponentCpeMap` links each inventory component to normalized CPE 2.3 strings
2. `vulnerability_targets` stores the CPE patterns from NVD (with version range constraints)
3. A join on CPE product + vendor produces candidate matches
4. `ApplicabilityDecisionService` evaluates version constraints (using `VersionScheme`-aware comparison) to confirm or reject each candidate

**Result:** `ComponentVulnerabilityState` records — one row per `(inventoryComponent, vulnerability)` pair with `applicabilityState` (APPLICABLE, NOT_APPLICABLE, UNKNOWN).

### Org CVE Records

`org_cve_records` is a rollup projection: one row per `(tenantId, cveId)`. It aggregates:
- `matchedAssetCount` — distinct assets with applicable software
- `matchedSoftwareCount` — distinct software components matched
- `severity` — CVE severity (default `UNKNOWN`)
- `inKev` — whether the CVE is in CISA KEV
- `epssScore` — current EPSS score
- `orgImpact` — assessed organizational impact (`NONE`, `LOW`, `MEDIUM`, `HIGH`)
- `impactState` — `IMPACTED`, `NOT_IMPACTED`, `FIXED`, `NO_PATCH`, `UNDER_INVESTIGATION`, `UNKNOWN`
- `applicabilityState` — overall state for the org (APPLICABLE, NOT_APPLICABLE, UNKNOWN)

This table drives the **CVE Assessment Workbench** UI.

---

## Finding Lifecycle

### What is a Finding?

A `Finding` represents a specific, actionable security issue: a vulnerability (CVE) that is applicable to an asset in the tenant's inventory and requires a decision.

Findings are created automatically when `ComponentVulnerabilityState` transitions to APPLICABLE (only in `AUTO` generation mode — see below), or manually via `FindingCreationSource.MANUAL`.

### States

```
OPEN ──→ RESOLVED
  ↓  ↘
  ↓    AUTO_CLOSED   (auto-close policy)
SUPPRESSED ──→ OPEN  (when suppression expires)
```

`FindingStatus` enum: `OPEN`, `RESOLVED`, `SUPPRESSED`, `AUTO_CLOSED`. Analyst triage outcomes (affected / not affected / fixed / under investigation / needs review) are carried separately in `FindingDecisionState` (`AFFECTED`, `NOT_AFFECTED`, `FIXED`, `UNDER_INVESTIGATION`, `NEEDS_REVIEW`), and the reason a finding closed in `FindingCloseReason` (e.g. `MANUAL_FIXED`, `MANUAL_FALSE_POSITIVE`, `MANUAL_ACCEPTED_RISK`, `AUTO_NOT_OBSERVED`).

### Finding Events

Every status transition is recorded as a `FindingEvent` with actor, timestamp, and reason. This provides a complete audit trail for each finding.

### Delta Queue

`FindingDeltaQueueEntry` records pending state changes. The drain job processes batches of 100 every 2 seconds, applying changes atomically. This decouples the correlation engine (which produces many changes) from the finding service (which must handle them correctly).

### Risk and deadlines

Every finding has a **Risk** from 0 to 10: CVE findings, AI policy violations, AI exposures and crypto findings alike. It is the Risk column on Findings, it orders the default list, and it sets the remediation deadline. Risk comes only from the tenant's Findings Score configuration (Configurations → Findings Score), and each finding stores the rules that set it, so an analyst, a ticket and an auditor can all see why a finding scored what it did.

- **How it adds up.** Each rule looks at one fact about the finding (its CVE severity or AI rule severity, KEV, EPSS, the asset's business criticality, end-of-life software, a malicious package, and the AI context of what it affects). A rule's conditions add points, or set a floor; within one rule only the best match counts; rules add up and Risk stops at 10. A floor raises Risk to at least that value: a malicious package is always 10. A fact the finding does not have counts as unknown and adds nothing — Risk never guesses.
- **Where the thing sits (AI context).** A finding linked to an AI Grid artifact also gets that artifact's context: internet-reachable or publicly accessible, access to secrets, sensitive data, an outside-facing agent (public bot channels such as Web Chat, Slack or SMS; Teams is not public), autonomous execution, privileged identity, and whether it lies on a validated exposure path. The link is the AI policy's subject, the exposure path, or an AI-BOM declared resource that is confirmed (LINKED) to a deployed artifact. Only accepted, current facts count; stale evidence is unknown. Ordinary hosts and laptops have no AI context yet, and an asset counts as internet-facing only through AI context until cloud discovery records public exposure.
- **Recommended configuration** (every tenant starts here and can reset to it): severity CRITICAL/HIGH/MEDIUM/LOW 4/3/2/1, in CISA KEV 3, EPSS ≥ 0.5 → 2 or ≥ 0.1 → 1, internet-facing 2, on a validated exposure path 2, secret access 1.5, sensitive data 1.5, external-facing agent 1, privileged identity 1, autonomous execution 0.5, business criticality CRITICAL 1 / HIGH 0.5, end-of-life software 0.5, malicious package at least 10. Examples: a HIGH CVE with no context is 3; the same CVE in KEV on an internet-reachable AI gateway holding secrets is 3 + 3 + 2 + 1.5 = 9.5; a HIGH AI policy violation on an internet-reachable system with sensitive data is 3 + 2 + 1.5 = 6.5.
- **Deadline.** The deadline is the start of the remediation clock (first observed, or the last recurrence) plus the days for the Risk band (Configurations → SLA & Remediation), adjusted by the asset's criticality multiplier. When Risk moves to another band the deadline moves with it, except that a deadline a person set is kept, a paused exposure (needs evidence) keeps its deadline, and a finding already past its deadline stays breached even if Risk drops.
- **Kept current automatically.** Risk is recalculated when the configuration is saved, when intelligence changes (KEV, EPSS, severity), when AI Grid evidence or exposure paths change, when an asset's criticality, environment or owner changes, when an AI-BOM link is added or retired, and hourly for AI evidence that has expired. A finding is rewritten only when its Risk, reasons or deadline change. Admins can also queue every open finding with "Rescore open findings".
- **Where reasons appear.** Hovering the Risk cell on Findings, the Details panel of a finding and of an AI finding, and per-finding ServiceNow and Jira tickets ("Risk 9.5: Severity HIGH +3, In CISA KEV +3, Internet-facing +2, Secret access +1.5").
- **S.AI Priority is separate.** It is calculated in the browser from its own sliders and is unchanged; Risk is the stored value.

### Finding Generation Modes

`RiskPolicy.findingGenerationMode`:
- `AUTO` — findings created automatically when correlation determines applicability
- `MANUAL` — analysts must explicitly promote an org-CVE record to a finding (the default for a new `RiskPolicy`)

### Auto-Close

The hourly auto-close job (`FindingWorkflowService.autoCloseFindingsByPolicy`) runs per tenant and, when `autoCloseEnabled` and `autoCloseNotObservedEnabled` are set and the run interval (`autoCloseRunIntervalDays`, default 1) has elapsed, moves OPEN findings that were not observed in recent scans to `AUTO_CLOSED` (close reason `AUTO_NOT_OBSERVED`). A finding qualifies once its `autoCloseEligibleAt` has passed and its consecutive-miss count reaches `autoCloseRequiredConsecutiveMisses` (default 2); `autoCloseAssetIdentifier` optionally scopes a run to one asset. `autoCloseEnabled` defaults to false.

---

### Malicious packages

A malicious package (an OSV `MAL-` advisory, which includes OpenSSF malicious-packages data and GitHub malware advisories) is fixed by removing it and rotating credentials, not by upgrading. Its finding is always CRITICAL, ranks first (S.AI Priority 10) and is created automatically even at package-coordinate confidence. It never auto-closes: when a complete scan no longer reports the package, it stays OPEN in sub-state `REMOVED_PENDING_ROTATION` until the owner confirms credential rotation and a persistence check (`POST /api/findings/{id}/malicious-removal-attestation`). A host that stops reporting proves nothing, so the finding stays open as it was. Suppression follows the normal finding flow. Ordinary OSV and GHSA package advisories correlate the same way but, like other package-coordinate matches, stay below the automatic-finding confidence floor and appear as applicable CVEs in the workbench.

When a malicious-package finding is created, Scout emails its owner team (the team's notification address on Ownership → Teams) with the package, the asset and the removal and rotation steps. It waits up to an hour for the finding to be linked to its owner. If the email cannot go out — no owner team, ownership in conflict, email delivery not configured, tenant encryption not ready, or the team has no address — the finding records that it was not sent and why, and the malicious-package panel shows it. The panel also prompts for a ticket when there is none (it never creates one on its own) and offers a one-click campaign for every finding of the same `MAL-` ID, after the usual preview of owners.

**Match rate by ecosystem.** Package advisories create findings automatically only for AI software and malicious packages. To decide whether to extend that, platform owners see, per ecosystem and across tenants, how many identified components meet an advisory package, become applicable, become findings, and how many of those findings are later closed as false positives (Operations → Pipeline).

### Vulnerable AI software

Package-coordinate matches normally stay below the automatic-finding confidence floor (0.68) and appear only as applicable CVEs. Vulnerable AI software is the exception (decision December 12, 2026): a finding is created automatically when the component is on the `AiSoftwareCatalog` by its package URL, has a known version, falls inside an advisory package target that names an exact version, a fixed version or a last-affected version, and the advisory is HIGH or CRITICAL or in KEV. A package URL matched on ecosystem, name and version range is more precise than a CPE match. Not covered: unknown or `latest` versions, host applications matched by product name, open-ended ranges, and MEDIUM/LOW advisories; these stay applicable CVEs an analyst can promote. Other packages keep the floor until per-ecosystem match rates are measured. The rule is `FindingCorrelationAnalysisService.isEligibleAiSoftwareAdvisory`.

### AI tool configuration in repositories

Coding agents and MCP servers are often defined in the repository itself. A GitHub source of type "Repository AI tool config scan" reads the MCP files of Claude Code (`.mcp.json`, `.claude/settings.json`), Cursor (`.cursor/mcp.json`) and Codex (`.codex/config.toml`) and the repository's workflows, and reports the packages they run as components of the repository: npm and PyPI MCP server packages and GitHub Actions. Only an exact version is assessed. A server started with `@latest` or a version range, or an action pinned to a moving tag, a branch or a bare commit SHA, is listed as not assessed, because the version that actually runs is unknown and a guess would match the wrong advisories. These components correlate like any other; a pinned coding-agent action or catalogued MCP package with a HIGH/CRITICAL advisory creates a finding under the vulnerable AI software rule above.

### AI tools on endpoints

AI applications installed on laptops and servers (coding agents and AI desktop apps such as Cursor, Claude, ChatGPT, Windsurf and Copilot; local model servers such as Ollama) are recognised from the software inventory of every source that reports installed software: ServiceNow CMDB, SCCM, Intune, AWS SSM and GCP VM Manager. Recognition runs on stored inventory (`AiSoftwareCatalog` `*` entries, in the host-software normaliser's form, so "Claude Desktop" is `claude_desktop`), so a new source needs no AI-specific work. Only host software is matched this way: a component in a package ecosystem (npm, PyPI and the others in `AiSoftwareCatalog.PACKAGE_ECOSYSTEMS`) is matched only by its package entries, so npm's `cursor` package is not a coding agent.

**Home and label (decision December 12, 2026).** AI Inventory is the home: AI Inventory → AI tools on endpoints (`/inventory/ai/endpoint-tools`, `GET /api/inventory/ai-tools`, `ai.security` entitlement) lists each tool with its machine count, version distribution, open findings and reporting sources, and each tool's machines. The software record stays single and is not copied: regular inventory (components and Software Entities) still lists it with an "AI" label (`aiSoftwareClass`) that links to its AI Inventory entry (`aiEndpointToolKey`).

**Counting machines.** A machine is a canonical asset (asset linking), so a laptop that ServiceNow and Intune both report counts once and shows both sources. Host software is not retired when a source stops reporting a version, so a machine's current version is the one observed most recently; older rows stay in inventory.

**Intune detected apps.** The Intune patch connector also reads `v1.0/deviceManagement/detectedApps` with the permission it already needs (`DeviceManagementManagedDevices.Read.All`). That list has no devices, so only entries on the AI software list are expanded through `detectedApps/{id}/managedDevices`; other software is not imported from Intune. The software attaches to the host the device already matched through the shared host-software path (`CmdbIngestionService.ingestRowsForKnownHosts`), which writes software only and leaves the host's name, environment, owner and criticality as the source that owns them set them. Verified against mocked Graph responses only.

**Coverage gap (accepted).** Intune and the other device tools report installed applications, so coding agents installed from the command line (Claude Code or Codex from npm) and editor extensions (GitHub Copilot in VS Code) are usually not seen. The repository AI tool config scan covers part of that. The product states the gap on the AI tools page and the Intune setup screen. Jamf is deferred until a real instance is available.

## Suppression System

`SuppressionRule` entities define conditions under which findings or CVE records are suppressed.

**Lifecycle:** `SuppressionRule.State` is `DRAFT`, `IN_REVIEW`, `APPROVED` (active), `REJECTED`, `EXPIRED`.

**Evaluation:**
1. Only APPROVED rules execute — on demand (`SuppressionRuleService.execute`) and in a nightly midnight re-run across all tenants
2. A FINDING-type rule moves matching OPEN findings to `SUPPRESSED`; a CVE-type rule suppresses matching org CVE records
3. The 15-minute reopen job returns findings whose `suppressedUntil` has passed to `OPEN` and records a `SUPPRESSION_EXPIRED` event
4. Rules are listed/executed in `createdAt` order

**Suppress CVE (org-wide):** `POST /api/cve-detail/{cveId}/suppress` requires a reason and justification, suppresses the tenant's org CVE record directly (`OrgCveRecordService.suppress`, optional expiry from `duration`), and suppresses all existing findings for that CVE; it does not create a `SuppressionRule`. Roles: `TENANT_ADMIN`, `SECURITY_ANALYST`.

---

## Risk Policy

The `RiskPolicy` is a single record per tenant (created on tenant provisioning) that drives multiple behaviors:

| Field group | Effect |
|-------------|--------|
| `criticalSlaDays`/`highSlaDays`/`mediumSlaDays`/`lowSlaDays` (defaults 7/14/30/60), `asset*SlaMultiplier` (0.5/0.75/1.0/1.25), `criticalThreshold`/`highThreshold` (9.0/7.0) | Deadline band for a finding's Risk, for every finding kind (see Risk and deadlines) |
| `autoClose*` (enabled, after-days, consecutive misses, per-reason toggles, run interval) | Hourly auto-close job behavior |
| `findingGenerationMode` | AUTO vs. MANUAL finding creation |
| `findingsScoreConfig` (JSONB), `findingsScoreVersion` | The rules that set every finding's Risk (points and floors); each saved change increments the version and rescores open findings |

The six S.AI `triage*` weights are a frontend/Configurations-page concept (`src/features/configurations/types.ts`, `riskScoring.ts`); they are not fields on the backend `RiskPolicy` entity.

---

## End-of-Life (EOL) Tracking

### Four-Stage Pipeline (Weekly, Sunday)

1. **Catalog refresh** — fetch all products from endoflife.date API → write `EolProductCatalog`
2. **Release data** — fetch release cycles for each product → write `EolRelease`
3. **Slug resolution** — for each unique `SoftwareIdentity`, match to an EOL product slug. `EolSlugResolverService` uses a deterministic four-tier match (CPE, PURL, catalog alias, normalized name against a curated hint map) with EXACT/HIGH/MEDIUM confidence — no LLM call. Confirmed mappings stored in `SoftwareEolMapping`
4. **Denormalization** — write `eol_slug`, `eol_cycle`, `eol_date`, `is_eol` for each `InventoryComponent` based on its version and the matched EOL release data

### Daily Lifecycle Sweep (00:15)

Checks for components that have crossed their EOL date (or entered the near-EOL window) since the last run, updates `is_eol` flags, and enqueues lifecycle deltas on the finding delta queue.

---

## AI Integration (OpenAI)

`OPENAI_ENABLED` (`app.openai.enabled`) defaults **false**. `GenerativeAssistancePolicy` refuses production/preproduction before resolving all four credential aliases; deployed pilot startup rejects enablement. Direct investigation summaries use the same shared gate. Setting a key, entitlement or provider alias cannot bypass containment. The features below describe retained contracts, not pilot enablement.

Deterministic investigation/remediation/upgrade paths remain available with explicit fallback, source and generation-time metadata. Outage or malformed provider output cannot fabricate verified versions/vendor attribution. Historical persisted `OrgCveAiArtifact` results are cached artifacts, not proof of a fresh model call or verified vendor advice. Local generative experiments require explicit local enablement and a key; deployed re-enablement remains separately controlled.

**AI features:**

| Feature | Endpoint | What it does |
|---------|----------|-------------|
| Investigation summary | `POST /api/cve-detail/{cveId}/investigation-ai-summary` (saved result: `GET /api/cve-detail/{cveId}/saved-investigation-summary`) | Generates a natural-language summary of a CVE's impact on the org, citing matched assets |
| AI solution | `GET`/`POST /api/cve-detail/{cveId}/ai-solution` | Generates/returns a persisted remediation solution for the CVE |
| AI actions | `GET`/`POST /api/cve-detail/{cveId}/ai-actions` | Generates/returns persisted recommended actions for the CVE |

`OrgCveAiArtifact` stores `investigationSummaryOutputJson`/`investigationSummaryGeneratedAt`, `aiSolutionJson`/`aiSolutionGeneratedAt`, and `aiActionsJson`/`aiActionsGeneratedAt`.

---

## Ownership Rules (removed)

The legacy `OwnershipRule` engine, which wrote the free-text `finding.ownerGroup`, was removed (tenant V91 drops `ownership_rules`; tenant V92 drops `findings.owner_group`). Ownership is the canonical effective assignment from claims and assignments.

## Canonical Ownership (Release 1)

Ownership MVP Release 1 (PR #71) resolves each asset, and through it each vulnerability finding, to one accountable **team**. It is built but off by default.

**Teams and directory.** Teams have unique names and aliases in one namespace. People and groups come from manual entry or CSV import (preview, then commit of the same file within 30 minutes). Email is only a link hint: two people with the same email are never merged; the import raises an `AMBIGUOUS_IDENTITY` review item. Directory contact details are encrypted per tenant and masked in responses. Directory writes are refused until the tenant's data key is provisioned and ready.

**Claims and resolution.**
1. A source publishes a claim that a team owns a subject. Precedence, highest first: manual assignment, ServiceNow, cloud account/project, AI Grid, cloud tag/label, Entra/Okta.
2. For each subject the highest-precedence eligible claim wins. A direct claim always beats an inherited one.
3. A subject without a direct result inherits from its parent, up to 6 hops. Cycles, missing parents and longer chains produce `CONFLICT` and a review item.
4. A claim is stale after `max(2 × source interval, 24 hours)` and expires after `max(3 × source interval, 72 hours)`, capped at 30 days. `OwnershipSourcePolicy` implements the plan's §12.1 defaults.
5. The effective status is `OWNED`, `UNOWNED` or `CONFLICT`. A subject's direct assignment can also be `NONE` (claims exist but none is eligible); it then inherits from its parent.

**Manual assignment.** Tenant and inventory admins can assign any subject. Security analysts can assign only for an open finding assigned to them. A reason is required, expiry is at most 30 days, and the impact preview is capped at 100 descendants or 1,000 findings. Only admins can revoke.

**ServiceNow producer.** When enabled, each successful CMDB sync publishes claims from ServiceNow-originated CIs, retaining the support-group `sys_id` separately from its display name and resolving group-to-team mappings. Unchanged claims are re-observed without assignment writes. The source anomaly policy pauses at at least 100 proposed changes and at least 10% of active claims, or 10,000 changes regardless of percentage. First-baseline creates are exempt from the percentage check only. Claims for missing CIs end only after a complete scan.

**One model.** Since the November 25, 2026 cleanup ownership is always canonical: there is no per-domain LEGACY/DARK/CANONICAL switch, qualification report or read wave. The per-minute maintenance job always links assets and findings to subjects, registers BOM/CBOM occurrences and AI subjects, and every reader uses the effective assignment.

Release 1 covered APPLICATION and HOST assets and `VULNERABILITY` findings. Release 2 added BOM/CBOM occurrence registration, cloud claims and finding adapters, including CRYPTO findings. Release 3 added AI Grid artifacts and systems.

**Release 2 integration — November 17, 2026.** ServiceNow directory sync, AWS/GCP ownership producers, occurrence
ownership, campaign membership/outcomes and live-owner ticket routing are implemented in the combined AWS/CI/CD
candidate. **Lab-only integration is accepted; release remains blocked.** Campaign writes, automatic membership
reconciliation and the campaign-member finding delete guard always apply. V26 drops
old campaign recipient emails; new custom email recipients require tenant encryption. Every ticket create needs the
routing preview's signed hash; the CVE workbench sends it through the routing dialog.

**What users see.** Asset and finding responses always carry the effective owner team; a row with no ownership subject or claim is Unowned, and free-text owner fields are evidence only. Findings show an Ownership Status column with owner-team and status filters.

---

## ServiceNow Incident Integration

`POST /api/cve-detail/{cveId}/servicenow-incident` creates a ServiceNow incident linked to a finding.

- `incident_id` and `incident_status` are stored on the `Finding` entity
- `FindingIncidentSyncService` runs daily at 07:00 and pulls updated incident states from ServiceNow back into Scout findings
- Integration is not fully bi-directional — Scout reads incident state but does not push finding state changes back to ServiceNow

---

## Remediation Campaigns

`CampaignController` (`/api/campaigns`) — undocumented in earlier drafts of this guide, but a fully shipped feature (frontend at `/vuln-repo/campaigns`, `CampaignsPage`/`CampaignDetailPage`).

A **Campaign** groups findings/CVEs into a tracked remediation effort:

- **Lifecycle:** `DRAFT` → `ACTIVE` → `PAUSED` / `BLOCKED` / `IN_REVIEW` → `CLOSED` / `CANCELLED`.
- **Exceptions:** individual findings/CVEs within a campaign can be marked exempt from the campaign's remediation requirement, with their own status workflow.
- **Notify groups:** teams/individuals subscribed to campaign status changes.
- **Watchlist:** entries tracked for visibility without being formally part of the remediation scope.
- **Notes:** free-form campaign annotations.
- The frontend detail page retains insight UI backed by deterministic/generative policy; deployed generative assistance stays off and can bulk-add assets, CVEs, or software to a campaign.

## Cryptographic BOM (CBOM)

`BomController` (`/api/bom`) handles general Bill-of-Materials ingestion (fetch by URL or file upload), with dashboard, support-matrix, and lineage views per BOM. `CbomController` (`/api/bom/cbom`) serves the cryptographic BOM (CycloneDX CBOM) imported from other tools: per-asset cryptographic posture summaries, cryptographic assets (algorithms, certificates, protocols, related crypto material) and their risk findings. CBOM findings are mirrored into canonical `CRYPTO` findings, so triage, suppression and tickets use the common finding workflow. BOM Grid does not discover cryptography; it only reads CBOM files produced elsewhere. The Connect page's `bom-management` connector exposes SBOM, AI-BOM, CBOM, and Vendor-BOM ingestion in one place.

A CBOM keeps its cryptographic assets in `cbom_components` (findings in `cbom_risk_findings`), not `bom_components`. For CBOM records the BOM Inventory item, BOM detail and dashboard `componentCount` therefore come from active `cbom_components` rows. `GET /api/bom/inventory/{bomId}/cbom-assets` (same tenant-reader roles as the other BOM reads; 404 for an unknown or non-CBOM record) lists a CBOM's assets with their linked findings, and the BOM Inventory detail panel shows them in place of the component table. The BOM Components grid also lists each active CBOM asset as a row (ecosystem `crypto`, BOM type CBOM); those rows have no software detail page.

CBOM risk findings are mirrored into the canonical findings list as finding kind `CRYPTO` (tenant V10 widens `findings_kind_check`) by `CbomFindingMirrorService`, so analysts see them beside vulnerability findings, flagged "Crypto". `cbom_risk_findings` stays the source of truth and the mirror is idempotent, keyed by fingerprint `cbom:<cbom finding id>`: an OPEN finding on a live document is OPEN; ACCEPTED becomes SUPPRESSED; a finding the latest evaluation no longer reports is AUTO_CLOSED (`AUTO_NOT_OBSERVED`); a withdrawn or deleted document closes its findings as `AUTO_COMPONENT_REMOVED`, which is never a remediation claim. It runs inline on CBOM ingest, accept and withdrawal, and `CbomFindingMirrorSweep` (`app.cbom.finding-mirror.interval-ms`, default 5 minutes) mirrors findings that predate the kind. A crypto finding has no CVE or inventory component: the list shows its rule id in the vulnerability column and its crypto asset as the package, and the detail page shows a Crypto finding panel instead of CVE lookups. Crypto findings are counted wherever open findings are counted.

### PQC readiness (December 2026)

CBOM Grid answers, per application, whether its cryptography is ready for post-quantum migration, and what blocks it.

- **Parsing:** `CbomComponentParser` reads CycloneDX 1.6 and 1.7 spec names only (`algorithmProperties`, `certificateProperties`, `protocolProperties` with cipher suites, `relatedCryptoMaterialProperties`, `oid`); non-spec aliases are not read. JSON documents are validated against the bundled CycloneDX 1.6/1.7 schemas (`resources/cyclonedx/`, `CbomSchemaValidator`); a document that fails is refused with 422 `CBOM_SCHEMA_INVALID` and `issues[] {path, message}`, and an unsupported `specVersion` is refused. XML is checked for its spec version and parsed structurally. A `library` component becomes asset type `LIBRARY` (purl and version) when a `dependencies[].provides` entry names it, when it carries `scoutgrid:cbom:crypto-library=true`, or when its package name is cryptographic (`CryptoLibraryNames`), because other tools do not write that marker. Asset types are `ALGORITHM`, `CERTIFICATE`, `PROTOCOL`, `RELATED_CRYPTO_MATERIAL` and `LIBRARY`. A document above `app.cbom.max-components` (100,000) is refused with 413 `CBOM_TOO_MANY_COMPONENTS` before anything is stored.
- **Classification:** `CbomAlgorithmIdentity` resolves each algorithm by OID, 1.7 `algorithmFamily`, normalised name, then parameter set, using the identity table in rule package `scoutgrid-baseline/2.4.0` (older versions stay packaged as a record; the highest released version runs for every tenant). 2.1.0 adds OpenSSL-provider and liboqs spellings of SLH-DSA, Falcon and FrodoKEM, Fernet, RIPEMD-128/256 as `CLASSICALLY_WEAK`, and separate families for pre-standard Kyber, Dilithium and SPHINCS+. Names that identify no algorithm (`PRNG`, `NATIVEPRNG`) and candidates without a standard (BIKE, NTRU, CROSS, MAYO, MQOM, SNOVA, UOV) stay `UNKNOWN`. 2.2.0 (evaluator 2.1) adds HashML-DSA, HashSLH-DSA, LMS, HSS, XMSS and XMSSMT as identities of their own, the SSH names of OpenSSH, bare curves (`EC-secp256r1`, `UNKNOWN` until the CBOM says what the key is for) and the parameter sets of each standard algorithm. Under it the OID, `algorithmFamily`, name and parameter set are checked against each other: a more precise field refines a general one (family `HPKE` with name `X-Wing`), and fields that contradict each other make the asset `UNKNOWN` with a reason and leave its open findings open. A name that spells both a post-quantum and a classical public-key algorithm (`x25519_mlkem512`, `mldsa44_ed25519`), or X-Wing or a BIKE hybrid, is `HYBRID` whichever half comes first; a declared OID or `algorithmFamily` still wins. `CbomQuantumClassifier` is the only classifier: it stores `quantum_class` (`QUANTUM_VULNERABLE`, `CLASSICALLY_WEAK`, `HYBRID`, `PQC`, `QUANTUM_SAFE_SYMMETRIC`, `UNKNOWN`) and `crypto_function_class` (`KEY_ESTABLISHMENT`, `SIGNATURE`, `ENCRYPTION`, `HASH_MAC`, `OTHER`). Certificates inherit the worst class of their `signatureAlgorithmRef`/`subjectPublicKeyRef` (depth 3, cycle-safe); protocols inherit from their cipher suites. Libraries are rated by the crypto library catalog.
- **Rules (package 2.4.0; twelve are unchanged from 2.0.0):** `CBOM-QUANTUM-VULNERABLE` (algorithms only, so a certificate never repeats its algorithm's finding, and not the half of a hybrid when the document refers to that half only from the hybrid, stored as a `HYBRID_PART` relationship), `CBOM-PQC-TRANSITION`, `CBOM-WEAK-ALGORITHM`, `CBOM-WEAK-KEY` (tenant `minimumRsaBits`), `CBOM-CERT-EXPIRED`, `CBOM-CERT-EXPIRING`, `CBOM-CERT-WEAK-SIGNATURE`, `CBOM-DEPRECATED-PROTOCOL`, `CBOM-MATERIAL-COMPROMISED`, `CBOM-MATERIAL-EXPIRED`, `CBOM-SECRET-ENV-STORAGE`, `CBOM-MISSING-USAGE`, and from 2.4.0 `CBOM-PROFILE-NOT-ACCEPTED` ("Algorithm not accepted by your profile", `MEDIUM`, risk class `NOT_ACCEPTED_BY_PROFILE`). The last one follows the profile the workspace selected: it reports a used algorithm that the profile's `eligibility` excludes (draft versions, algorithms and parameter sets off the list) or whose symmetric answer in `cbom-policy/framework-results/` is `NOT_ACCEPTED` (`CUSTOM` follows NIST in both). An undecided algorithm, one a library only offers, the half of a hybrid and key material are not reported, nor is one that is already weak or quantum-vulnerable. It is due on the profile's date, and selecting another profile checks every active CBOM again. Changing a symmetric answer needs a new rule package version, because only that checks existing CBOMs again. A tenant admin can switch any rule off (`cbom_rule_configurations.disabled_rule_ids`, with a preview, a reason, history and audit); a rule's `mandatory` or `optional` mode is a label only. Switching a rule off sets its open CBOM findings to `RULE_OFF`, not `RESOLVED`, and defers the canonical findings with `suppressed_by_policy_id` set to the rule ID, without an end date or approval. Switching it on checks the active CBOMs again: a finding that still applies reopens with a new remediation clock, one that no longer applies closes, and one whose document was replaced closed when that happened. Findings a person deferred, accepted or closed are not touched. Gates and posture count open findings only, so a build can pass once a rule is off; the readiness state comes from classification and does not change. The CBOM comparison reports such a finding as `RULE_OFF`, never as remediated. A platform owner can pause a rule for every tenant (Platform console, AI policies page, "Crypto rules"); it has the same effect as switching it off, and tenants see that the platform paused it but not the reason.
- **Shipping and refresh:** rule packages (`resources/cbom-rules/`), PQC profiles and the crypto library catalog (`resources/cbom-policy/`) ship with the release. Each version is listed in an index with its digest, status (`draft`, `released`, `retired`) and release notes, and the highest released version is live for every tenant; there is no pinning or staged rollout. `CbomPolicyRefreshJob` (every minute) compares each tenant's `cbom_policy_state` with what is live. A new rule package, a pause or resume, or a new version of the tenant's own profile checks its active CBOMs again (stored assets, findings and readiness); a new library catalog recomputes readiness only; a new version of a profile the tenant did not select does nothing. Every assessment run and readiness row records the package, profile and library catalog versions and the tenant settings it used.
- **Protocol details (package 2.3.0, evaluator 2.2):** a protocol's TLS groups and signature schemes (CycloneDX 1.7, stored in `cipher_suites`) and its IKEv2 transforms (`ikev2_transform_types`) are read by `CbomProtocolDetails`. Key exchange and authentication are judged separately: a hybrid key exchange does not make RSA or ECDSA authentication post-quantum. These lists say what is offered, so a hybrid counts only when no classical or unrecognised option is offered beside it. An OID written as an algorithm's name is read as an OID. A document stored by an earlier reader has a null `cbom_extractor_version`; when it is a 1.7 document with protocols, or has IKE or IPsec, the blocker `PROTOCOL_DETAILS_NOT_CAPTURED` asks for the original file. `POST /api/bom/cbom/applications/{assetId}/cbom/reread` (`TENANT_ADMIN`, `INVENTORY_ADMIN`; the file as the body) accepts only a file whose SHA-256 matches an active CBOM of that application (otherwise 409), replaces the stored details in place, keeps component ids and assesses the document again; repeating it changes nothing (`ALREADY_CURRENT`). A 1.6 export leaves out what only 1.7 can carry and names it in the property `scoutgrid:omitted-fields`.
- **Accepted algorithms per profile:** the rule package's `eligibility` table (`CbomPqcEligibility`) says which post-quantum algorithms and parameter sets a profile accepts; `CbomApplicationReadinessService` applies it to the algorithms an application uses. `NIST-IR-8547` accepts ML-KEM, ML-DSA, HashML-DSA, SLH-DSA, HashSLH-DSA, the SP 800-208 sets of LMS, HSS, XMSS and XMSSMT, and the hybrids `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`; every other hybrid, X-Wing and the OpenSSH methods included, is recognised but not accepted. `CNSA-2.0` accepts ML-KEM-1024 and ML-DSA-87 and no hybrid; single-tree LMS and XMSS are for signing software and firmware only, a use the CBOM does not show, so they are undecided there. `CUSTOM` uses the NIST list. An algorithm the profile does not accept is the blocker `ALGORITHM_NOT_ACCEPTED` and turns `PQC_READY` into `IN_TRANSITION`; one described too loosely to decide (ML-KEM without a parameter set) is `ALGORITHM_ELIGIBILITY_UNKNOWN`; contradicting fields are `CONFLICTING_ALGORITHM_EVIDENCE`. The last two give `INSUFFICIENT_EVIDENCE`.
- **Profiles and deadlines:** the versioned files in `resources/cbom-policy/pqc-profiles/` hold NIST IR 8547, CNSA 2.0 (dates from secondary sources, marked in the file) and a custom profile, each with per-function deprecate/disallow dates, a minimum classical key size and an HNDL secrecy threshold. A tenant selects one (`GET`/`PUT /api/bom/cbom/policy-profile`, `TENANT_ADMIN`) with overrides that may only tighten; a change re-evaluates every active CBOM. When a later profile version becomes stricter than a stored override, the stricter value applies. `CbomDeadlineService` stamps quantum-vulnerable and weak findings with `due_date`, `profile_id` and `recommended_replacement` (key establishment → X25519MLKEM768 then ML-KEM-768; signatures → ML-DSA-65, SLH-DSA for long-lived signing; RSA encryption → ML-KEM plus AEAD). The canonical `CRYPTO` finding's own due date stays with `FindingRiskService`.
- **Crypto library catalog:** the versioned file in `resources/cbom-policy/library-catalog/` lists the first release of common libraries (OpenSSL, BoringSSL, AWS-LC, Bouncy Castle, Go, JDK, liboqs, wolfSSL, rustls, .NET and others) with ML-KEM, ML-DSA, SLH-DSA and hybrid TLS. Tenants read it at `GET /api/crypto-library-catalog`; it changes only with a release (add a file version with release notes), so every tenant is rated with the same reviewed list. Tenant `crypto_library_overrides` (`/api/bom/cbom/library-overrides`, `TENANT_ADMIN`) rate in-house forks. A `PQC_READY` override counts only with its evidence (an https source, the algorithms and operations, a first supporting version, a review date, and a build condition that is met or not needed); without it the library is `UNKNOWN`, "Marked PQC-ready by you; not independently verified". A library with post-quantum signatures but no post-quantum key exchange says so. `CryptoLibraryCatalogService.assess` rates a library `OK`, `UPGRADE_NEEDED` or `UNKNOWN` (a version that is a source commit has no order, so it is `UNKNOWN`); tenant SBOM data is never written to the catalog.
- **Catalog version 2 (86 libraries):** adds Botan, Node.js, OpenSSH, NSS, Libgcrypt, SymCrypt, strongSwan, libssh, Conscrypt, Bouncy Castle LTS, Netty QUIC, noble curves and SimpleWebAuthn, and lists http-signature and two Netty class packages as needing usage evidence. Each first version comes from the project's own release notes, source or published package. The name must match exactly by package type: distribution packages (deb, rpm, apk) are not rated by the upstream version, because they carry backports. SLH-DSA is judged by its own first version, not by the one for ML-DSA, and a library without key exchange by its signatures alone.
- **Library support per function (platform V58):** `CryptoLibraryCatalogService` rates key exchange and signatures separately, each from its own first version, and `forUse` then answers for the functions the CBOM shows the application taking from that library (`provides` edges to algorithms in use). A library with only post-quantum key exchange is therefore not ready for signatures, and one with only signatures is ready for exactly those. A build condition that is unknown or not met (for example Bouncy Castle beside Apache MINA SSHD, or the liboqs behind oqs-provider) keeps the library `UNKNOWN` until the tenant records it as an override; an algorithm outside the recorded `parameter_sets` does the same. When the CBOM does not say which library an algorithm comes from and no library of the application supports that function, the blocker is `LIBRARY_FUNCTION_NOT_SUPPORTED`. Support the catalog has no answer on raises it only when that function is not already quantum-vulnerable. A usage review whose algorithms changed since stays stored, stops counting, and the library's reason asks for a new review.
- **Application readiness:** `CbomApplicationReadinessService` is the only writer of `cbom_application_readiness` (one row per asset). With no active CBOM the state is `NO_CRYPTO_EVIDENCE` (reason `NO_CBOM`, or `CRYPTO_LIBRARIES_WITHOUT_CBOM` when the SBOM has crypto libraries). Weak algorithms, or quantum-vulnerable key establishment or signatures with no hybrid/PQC alternative in that function, make it `QUANTUM_VULNERABLE`; any other quantum-vulnerable asset makes it `IN_TRANSITION`; otherwise `PQC_READY`. Assets a library only offers and the halves of a hybrid count neither as risk nor as an alternative. Pre-standard Kyber, Dilithium or SPHINCS+ in use keeps an otherwise ready application `IN_TRANSITION` (`PRE_STANDARD_PQC`). A CBOM that names no library gives `LIBRARY_COVERAGE_UNKNOWN` instead of `INCOMPLETE_LIBRARY_COVERAGE`; both block `PQC_READY`. A cryptographic library that the catalog and overrides do not assess always blocks `PQC_READY` (`UNASSESSED_CRYPTO_LIBRARY`), including a package that only the SBOM lists and only its name identifies; it does not change confidence there, and a `NOT_CRYPTO` override clears it. A library whose name says nothing about cryptography is not recognised. A CBOM whose algorithms are all only provided by a library (`dependencies[].provides`), with nothing in use depending on them and no source location in a file that calls the library, also blocks `PQC_READY` (`CAPABILITY_ONLY_EVIDENCE`); those assets are linked to the application as `LIBRARY_CAPABILITY`, the rest as `APPLICATION_USES`. An asset linked as `LIBRARY_CAPABILITY` raises no algorithm finding, because nothing is shown to use it. The link is set at ingest, so a CBOM stored earlier needs a new upload. Confidence is 50% completeness (assets not `UNKNOWN`), 30% freshness (full up to the tenant's maximum evidence age, `cbom_policy_selection.max_evidence_age_days`, default 90, falling to zero at twice that age) and 20% coverage (SBOM crypto libraries the CBOM also declares). HNDL (harvest now, decrypt later) exposure is vulnerable key establishment plus CBOM sensitivity of high or above, or a data lifetime (`assets.data_secrecy_years`, `PUT /api/bom/cbom/applications/{assetId}/data-secrecy`, `TENANT_ADMIN`/`INVENTORY_ADMIN`, 0–100) at or above the profile threshold. Blockers: vulnerable key establishment, vulnerable signature, weak algorithm, library upgrade needed, library version unknown, stale evidence. It is recomputed on CBOM ingest, re-evaluation and delete, SBOM and AI-BOM ingest of a tracked asset, library override and data lifetime changes, and nightly by `CbomReadinessReconcileJob` (03:20 UTC, ≤ 500 per tenant, oldest first), which also writes the day's `cbom_readiness_snapshots` rows per department and state.
- **APIs** (all tenant reader roles unless noted): `GET /api/bom/cbom/applications` (filters `state`, `department`, `environment`, `criticality`, `ownerTeamId` from the effective ownership cache, `hndl`, `q`; keyset `cursor`, `limit` ≤ 200; worst state first), `/applications/summary`, `/applications/{assetId}` (function counts, where `NOT_COUNTED` holds what a library only offers and the halves of a hybrid; blockers, libraries, confidence inputs, evidence), `/applications/{assetId}/cbom?specVersion=1.6|1.7` (merged CycloneDX export rebuilt from stored rows, deduplicated by identity, each component listing its source documents as `scoutgrid:source-bom` properties, schema-validated, 500 `CBOM_EXPORT_INVALID` if not, audited), `/applications/{assetId}/report?format=json|csv|html` (schema `scoutgrid.cbom.application-readiness/2.0` with profile, rule-package digest and a SHA-256 of the JSON body, also sent as `X-Report-Checksum`; audited; PDF is not built), `GET /api/bom/cbom/portfolio/readiness?groupBy=department|environment|businessCriticality|ownerTeam`, `/portfolio/readiness/trend?days=` (1–730, from snapshots) and `GET /api/bom/cbom/findings/{cbomFindingId}/migration?findingId=` (profile dates, replacement, readiness state, HNDL, library blockers and campaigns). `ApplicationRiskResponse` carries `pqcState`, `pqcConfidence`, `hndlExposed` and `nextPqcDeadline`.
- **UI:** BOM Inventory → Application readiness (`?bomView=app-readiness`: URL-synced filters, stat cards, CSV export, profile banner), application detail PQC readiness tab (blockers, by-function table with replacements, libraries, evidence, data lifetime editor, export and report buttons), Applications dashboard PQC tile and columns, CBOM Overview readiness card, Portfolio readiness heatmap and snapshot table, and a Migration panel on crypto finding detail. Code in `frontend/src/features/cbom/` and `features/cbom/readiness/`.
- **Demo data:** the customer demo ingests `demo-data/checkout-crypto.cbom.json` and `partner-gateway.cbom.json` through `CbomIngestionService`, so its components, findings, posture and readiness are what the pipeline produces.
- **Not built:** asynchronous CI push and a large-document lane, per-environment profile overrides, AI-BOM dataset sensitivity in HNDL, the crypto blend in the application risk score, PDF reports, a burn-down chart with a profile target, and the PQC campaign scopes (`state`, `hndlOnly`, `department`, `ownerTeamId`).

## AI-BOM → AI Grid Integration

Lets customers upload AI-BOMs and see declared AI resources and their software vulnerabilities in AI Grid *even without a cloud connector*. Reuses existing software identity resolution, vulnerability correlation, and the canonical `findings` table rather than building a parallel evaluator; deliberately excludes model scanning, new exposure rules, CBOM findings consolidation, and broader package identity normalization. Shipped across three milestones — see [database.md](database.md#bom-common-lifecycle-tenant-v4-v6) and `#ai-bom-declared-resources-tenant-v7v11-platform-v5` for the schema.

### Milestone 1: common BOM lifecycle

Before this work, a document upload replaced-by-inference on asset + supplier alone, and a partial replacement omitting a component looked identical to that component vanishing — there was no way to withdraw one source's support without it reading as "the software is gone." `BomIngestionOrchestrator` now runs every BOM (SBOM, AI-BOM, vendor BOM, CBOM) through one lifecycle: validate → preserve the document → classify components → resolve identity → record the source's contribution → hand off to specialized evaluation (software correlation, declared-AI-inventory recording, or CBOM evaluation, depending on component category).

- **Source identity** (`bom_sources`) is independent of document id/checksum. Uploading with no `sourceId` creates a new independent source; supplying one replaces that source's current version. `completeness` (`PARTIAL` default, or `COMPLETE_ASSET_SOFTWARE`) travels with every upload and every replacement must repeat the assertion (`bom_source_completeness_assertions`) — it is never inherited.
- **Re-upload of the same document:** a document whose SHA-256 checksum equals the source's current version is not an error: the response carries the existing upload with `action` `UNCHANGED` and a warning, and no components or evaluation are created. A matching serial number with different content is a new version.
- **Evidence reconciliation** (`bom_component_contributions`) tracks a *standing claim*, separate from a component's `ACTIVE`/`RETIRED` status: `SUPPORTED` (a source currently vouches for it), `CONFLICTING` (a complete replacement asserted absence while another source still reports it — never auto-resolved), `WITHDRAWN` (every claim withdrawn — presence unknown, not disproved), `LEGACY_UNKNOWN` (predates contribution tracking or its asset isn't backfilled yet — never a basis for retirement). Only an `authoritative_absence` (a complete-scope replacement that omitted the component, with no conflicting support) can retire a component, and only through the existing policy-controlled removal workflow. Withdrawal never advances missing-scan counters, changes applicability to "not impacted," refreshes observation timestamps, or counts as remediation.
- **Backfill gate** (`bom_asset_backfill_state`): an asset's components stay `LEGACY_UNKNOWN` until backfilled; missing contribution rows can never justify retirement in the meantime. Ships in the same migration as the schema it protects.
- Asset ingestion is serialized with `pg_try_advisory_xact_lock` — concurrent uploads for the same asset fail fast rather than racing.

### Milestone 2: declared AI inventory and durable projection

Models and datasets extracted from a BOM (component `category = AI_MODEL`) are recorded as **declared resources** (`ai_bom_declared_resources`), not connector-discovered `ai_security_artifacts` — a declaration is a claim a document made, not an observed deployment. Every new declaration starts `deploymentState = UNVERIFIED`; a re-upload of the same document never re-evaluates a resource that's already `LINKED`.

- **Identity, in descending trustworthiness:** an immutable content digest, an explicit versioned identifier (e.g. a purl carrying a version), or a source-scoped reference used when the document offers nothing stronger. A display name is never an identity — two unrelated models are routinely both called "classifier."
- **Automatic deployment linking** (`AiBomDeploymentLinkingService`) only attempts a match for `MODEL` resources identified by a versioned identifier, against `ai_security_artifacts` by name (+ version, when the candidate exposes one). A single unambiguous name match links; two or more same-named candidates with no matching version become `AMBIGUOUS` rather than a guess. Digest-identified resources, dataset resources, and source-scoped-ref resources have no automatic match path at all — see Milestone 3's reviewed mapping workflow below.
- **Declared dependency relationships** (`bom_component_relationships`) are stored verbatim, never interpreted — a CycloneDX `dependsOn` edge from a model to a library states a document-declared dependency, not that the model was trained on it or serves it at inference time.
- **Projection**: an AI-BOM upload's `provenance.ai_bom_present` fact is projected asynchronously (`AiBomProjectionWorker`, backed by `ingestion_jobs` with type `AI_GRID_BOM_PROJECTION`) after the ingest transaction commits, keyed by source revision so a redelivered or out-of-order job can't double-project, and idempotent via `ai_bom_projection_receipts`. The fact lives in its own `ai_bom_provenance_facts` table, not `ai_grid_facts` (which requires a connector-observed artifact/snapshot/run a BOM-only asset never has), with evidence class `BOM_DOCUMENT` (never `CONFIGURATION`) and workflow use `COVERAGE_CONTEXT` (never `POSTURE_FINDING`) — a document's existence is not a posture claim, and treating it as one would enable the BOM coverage policies that are deliberately kept disabled.
- **Budget and entitlement**: AI-BOM projection has its own daily admission budget (100/tenant/day default, `app.ai-bom.projection.daily-admission-limit`) and its own queued/running cap (100/tenant default) — deliberately not shared with `ai_grid_budget_admissions`/cadence rules, which are keyed by a connector `run_id` and don't apply to a document-upload-triggered job. Overflow beyond the cap is coalesced per source into durable dirty-source state and surfaced as `bom_sources.state = DEFERRED` rather than dropped. A tenant without the `ai.security` entitlement keeps ordinary BOM ingestion and vulnerability processing; its sources are marked `HELD_ENTITLEMENT` instead of enqueuing a job per upload, and on entitlement grant each held source's latest revision is scheduled through the same bounded queue.

### Milestone 3 part 5.1: canonical applicability, one authority

The shared component-assessment path remains the sole writer of software vulnerability applicability and remediation state. AI-BOM reconciliation only records a source-scoped association to an existing canonical `VULNERABILITY` finding, including a closed finding when its inventory component remains active. A bounded resolver follows the current document's `DEPENDS_ON`/`COMPOSED_OF` paths and requires an unambiguous ecosystem/namespace/package/version identity. The reconciler atomically maintains path support, ACTIVE/RETIRED association lifecycle, gaps, and secondary `AFFECTED_AI_RESOURCE` subjects. It never changes finding status, owner, due date, suppression, or canonical finding identity/count.

A PARTIAL replacement still withdraws that source's omitted dependency assertions; it does not prove installed software disappeared. Missing versions, ambiguous identity, failed/unavailable reads, and traversal limits retain the affected prior support with a visible gap, while unrelated definite removals can retire independently. Removing the last authoritative path retires its association and secondary subject; restoration reuses association identity and preserves lifecycle history. Source locking coordinates uploads with per-resource transactions, and tenant/resource failures remain isolated. Retirement is disabled by default pending representative tenant observation.

Deliberately not built: a model/dataset's own identity matching a CVE directly. A component declared as a model/dataset stays outside the current shared software inventory pipeline, so there is no `Finding` to bridge to in that case — the pre-existing `bom_component_vulnerability_links` table already records a document-level match without needing one.

### Milestone 3 part 5.2: separate contracts and views

`FindingsFilter`/`FindingsFilterRequest` gained three fields, applied identically by both the JPA-`Specification` path (offset-paginated `GET /api/findings`, via `FindingFilterSpecifications.byFilter`) and the raw-SQL path (`finding_list_projection` — cursor list, `/groups`, `/summary`, `/distributions`, `/backlog-health`, via `FindingProjectionQueryService.buildSqlFilter`) so a client never sees a different answer depending on which endpoint it happened to land on:

- **`findingKind`** — null/empty means every kind (keeps All Findings inclusive by default); the Software Vulnerabilities view selects `VULNERABILITY` explicitly. Never inferred from `vulnerability_id`/`package_name`/`ecosystem`, which the projection overloads with an AI policy id when `finding_kind` isn't `VULNERABILITY`.
- **`affectedAiResourceId`** — restricts to findings transitively affecting one of these declared-resource ids.
- **`hasAffectedAiResource`** — `true`/`false` restricts to findings that do/don't affect any declared AI resource at all; ANDs with `affectedAiResourceId` when both are set.

`FindingResponse.affectedAiResources` (batch-loaded by `AiBomAffectedResourceSummaryService`, two queries regardless of page size — never a join into the findings query itself, which would multiply rows ahead of pagination) is populated only on the paginated list endpoints (`listByTenantPage`/`listByTenantCursor`), not `listByTenant`/`listLatestByTenant`. AI-policy findings keep their own separate `FindingResponse`-shaped DTO (a private nested record in `AiSecurityApiService`) — this was already true before 5.2, nothing changed there.

### Milestone 3 part 5.3: inventory, administration, and the AI Findings split

- **AI Findings** (`/findings/ai`) split into two `fd3-tab`-style tabs: **Policy Violations** (unchanged — the existing `AiSecurityApiService`-backed feed) and **Software Vulnerabilities** (new — `/findings/ai/vulnerabilities`, queries the generic `/findings` endpoint with `findingKind=VULNERABILITY&hasAffectedAiResource=true`). Both open their own kind of finding detail — software findings resolve to the canonical `FindingDetailPage`, policy findings keep `AiFindingDetailPage`.
- **Declared-resource detail** (`/inventory/ai/declared-resources[/:resourceId]`, `AiBomDeclaredResourceController`) shows, per declared resource: which BOM document version declared it, the standing completeness assertion, deployment status, the backing BOM component, whether the declaration is still current in the latest source revision (a `bomId` that no longer matches the source's `currentBomId` — evidence going stale, not necessarily wrong, since AI-BOM resources have no `BomComponentEvidence`/`BomContributionState` of their own to check), projection status, a link to the linked/proposed `ai_security_artifacts` resource, and the findings transitively affecting it (`GET /api/bom/declared-resources/{id}/findings`, the reverse lookup 5.2 deferred here).
- **Coverage setup actions, not policy violations**: unlinked/ambiguous declared resources and entitlement-held/backlog-deferred sources surface as setup work (`GET /api/bom/declared-resources/setup-actions`) computed live from `ai_bom_declared_resources`/`bom_sources` — deliberately not a persisted-and-swept table like AI Grid's own `ai_grid_setup_actions`, since AI-BOM's source tables are already the durable live truth and there's no separate scan-run snapshot to reconcile against.
- **Reviewed mapping — propose/approve/remove** (`AiBomResourceMappingService`): the human-reviewed path the automatic matcher deliberately doesn't perform. *Propose* (role `SECURITY_ANALYST`+) stages a candidate `ai_security_artifacts` id after checking it exists for the tenant, without touching `deploymentState`. *Approve* (role `INVENTORY_ADMIN`/`TENANT_ADMIN`/`CREATOR` — narrower than propose) promotes it to `LINKED`/`link_method=REVIEWED`/`link_reviewed_by`. *Remove* clears any link or pending proposal back to `UNVERIFIED`. Each mutation is a `@SensitiveTenantAction` with an explicit `audit_events` row; the global `SensitiveTenantActionInterceptor` (any write method) also applies its usual support-session restrictions with no extra code needed here.

---

## AI Security / AI Grid Pipeline

Not to be confused with [AI Integration (OpenAI)](#ai-integration-openai) above — that section covers VulnWatch *using* an LLM internally (CVE investigation summaries, AI solutions and actions, campaign insights). This section covers VulnWatch *discovering and governing other systems'* AI/ML resources (Bedrock agents, Azure AI Foundry projects, MCP servers, etc.) as a security posture management capability, entitlement-gated per tenant behind the `ai.security` key (`TenantEntitlementService.AI_SECURITY`). It backs the `/findings/ai`, `/policies`, and `/inventory/ai` frontend routes and lives in its own top-level backend package, `com.prototype.vulnwatch.aisecurity` (19 controllers, 63 services — separate from the main `controller`/`service` packages).

AI Grid is the sole policy and findings generation. It evaluates governed, versioned policies against discovered artifacts; canonical findings retain the host workflow. `AiSecurityController` remains only for shared artifact inventory, graph, discovery-run, and compatibility finding reads.

### Discovery

`AiSecurityJobWorkerService` polls `ingestion_jobs` for `AI_SECURITY_AWS_BEDROCK` / `AI_SECURITY_AZURE_DISCOVERY` job types (every 3s by default) and dispatches to a provider:

- **AWS** (`AwsBedrockDiscoveryService`) — via AWS SDK v2, discovers Bedrock agents/action-groups/knowledge bases/guardrails/models/inference profiles/prompts/flows, AgentCore gateways/targets/harnesses/runtimes, and SageMaker domains/endpoints/pipelines; checks IAM policies for wildcard actions, Lambda function-URL auth, and S3 bucket public-access status. Optionally reads *existing* AWS Macie PII classification findings for referenced S3 buckets (`AwsMaciePiiLookupService` — never triggers a new Macie scan). Gated by `AiSecurityAwsAdmissionService` (per account/region semaphores) and the budget service below. One bounded provider-call ceiling plus connector enablement, provider kill switch, retries/semaphores and scan budgets controls the version-rooted definition graph, IAM identity graph and AgentCore static surface inventory — see [AWS deployed-agent graph](#aws-deployed-agent-graph) below.
- **Azure** (`AzureAiDiscoveryService` / `AzureAiManagementClient`) — raw ARM API calls discovering Cognitive Services/AI accounts, Foundry projects/deployments/RAI policies/agents, ML workspaces/endpoints, AI Search services/indexers/knowledge sources, Bot Service, diagnostic settings, RBAC assignments, Storage accounts. `AzureRaiPolicyAnalyzer` conservatively parses RAI content-filter configs. Optionally reads *existing* Microsoft Purview Data Map classification results for Storage accounts (`AzurePurviewClassificationClient` — read-only). Gated by `AiSecurityAzureAdmissionService` and a config-driven kill switch (`AiSecurityAzureKillSwitchService`).

Microsoft Copilot Studio discovery uses the same durable ingestion path as AWS and Azure. `POST /{connectorId}/run` and scheduled discovery both enqueue an `AI_SECURITY_COPILOT_STUDIO` job; `AiSecurityJobWorkerService` claims it under the provider concurrency limit and dispatches `CopilotStudioDiscoveryProvider`. The worker—not the request thread—starts and completes the `SyncRun`, applies the connector kill switch immediately before collection, and records terminal job state for queue visibility. The discovery service also records a tenant budget admission before its Dataverse metadata sweep. It emits the same `ObservationEnvelopeV1` (`provider = MICROSOFT_COPILOT`) into `AiSecurityObservationService` as the other providers.

Both async connectors emit `ObservationEnvelopeV1` chunks (validated, allow-listed-field-only via `AiSecurityMetadataSanitizer` — no prompt bodies, secrets, or free-text PII) which `AiSecurityObservationService` persists idempotently by receipt and, once a scan scope completes, hands to the AI Grid pipeline.

#### AWS deployed-agent graph

AWS posture is derived from the canonical deployed definition graph. Discovery is bounded by the shared provider-call ceiling; connector enablement, kill switches, budgets, concurrency, retries, and separately costed integrations remain operational controls.

```text
AI_AGENT
  ├── HAS_COMPONENT ──> AWS_BEDROCK_AGENT_ALIAS (AI_COMPONENT)
  │                        └── SERVES_VERSION ──> AI_AGENT_VERSION

AI_AGENT_VERSION (AWS_BEDROCK_AGENT_VERSION)
  ├── VERSION_OF ──> AI_AGENT
  ├── USES_MODEL ──> AI_MODEL
  ├── USES_PROMPT ──> AI_PROMPT            (digest only, never the body)
  ├── USES_TOOL ──> AI_TOOL                (AWS_BEDROCK_ACTION_GROUP)
  ├── USES_KNOWLEDGE_BASE ──> KNOWLEDGE_BASE
  ├── USES_GUARDRAIL ──> AI_GUARDRAIL      (exact guardrail version)
  └── ASSUMES_ROLE ──> AWS_IAM_ROLE

AI_TOOL ── IMPLEMENTED_BY ──> AWS_LAMBDA_FUNCTION
```

Semantics worth knowing before extending this:

- **Alias routing is the authority on what is served.** `DRAFT` is collected as a version like any other, but a version counts as deployed only because some alias's `routingConfiguration` points at it. Multiple aliases and multiple served versions per agent are supported — there is no single "active version".
- **Four distinct evidence states** are modelled and must not be conflated in UI or policy copy: *configured* (attached to the definition), *reachable* (an evidence-backed graph path exists), *activity observed* (a governed external source reported activity), *confirmed* (an exposure template's evidence contract is satisfied).
- **Retyping, not re-keying.** AWS prompts, guardrails, action groups, AgentCore runtimes/browsers/code-interpreters/memories and IAM roles moved off `OTHER_AI_ARTIFACT` onto canonical types (`AI_PROMPT`, `AI_GUARDRAIL`, `AI_TOOL`, `AI_COMPONENT`, `SUPPORTING_RESOURCE`) while keeping their provider ARN as `provider_resource_id`, so artifact identity and history survive the change. Provider-native-kind scoping remains authoritative for policy applicability — canonical types were *not* bulk-added to AWS policy packages.
- **No compatibility edges or copied posture facts.** Knowledge bases and roles attach to the served version, and tool implementations attach through `IMPLEMENTED_BY`; agent-level copies and `INVOKES_LAMBDA` are not emitted.
- **No inferred AgentCore edges.** An AgentCore harness names its runtime, gateways, MCP servers, browser, code interpreter and memory, so those links are recorded. A code-defined runtime names none of its tools, and no control-plane field links a Bedrock agent to an AgentCore runtime, so no such edge is emitted. Unattached AgentCore resources are meant to surface as coverage/ownership work, not as a guessed relationship.
- **Per-role IAM isolation.** One malformed or unreadable role degrades that role only (`IAM_GLOBAL` → `PARTIAL`, diagnostic `IAM_ROLE_EVIDENCE_PARTIAL`, role ARN hashed); it does not void global IAM evidence.
- **Disabled ≠ empty.** A disabled connector or separately controlled integration emits `DISABLED`; an authoritatively empty list probe emits verified-empty evidence instead of permission remediation.

#### Runtime activity deferred

Collection of execution events, logs, and curated activity summaries is deferred. Activity producers and `activity.*` facts are rejected with `RUNTIME_OUT_OF_SCOPE`; historical activity evidence does not affect exposure priority or appear in customer detail. Static host-context evidence continues. Runtime exclusion detail doc is archived outside the repo.

### AI Grid Pipeline (per completed scope)

`AiGridPipelineService.processCompleteScope()` runs, in order:

1. **Snapshot** (`AiGridSnapshotService`) — commits an immutable, redacted, hash-deduped snapshot of discovered artifacts; derives versioned **facts** from it (the sole input to policy evaluation).
2. **Ownership** (`AiGridOwnershipService`) — resolves CONFIRMED / INFERRED / CANDIDATE (tag heuristic) / UNOWNED. Tags never get promoted to authoritative on their own.
3. **System grouping** (`AiGridSystemService`) — derives agent-rooted "AI systems" via bounded breadth-first search (depth 6, fan-out 100) over provider relationships; tracks revisions and split/merge/successor/retirement lineage across scans.
4. **Policy assessment** (`AiGridAssessmentService`) — evaluates each artifact against every live policy the tenant has not turned off (via `AiGridPredicateEngine`, a JSON predicate evaluator over facts, with per-tenant scope conditions/exceptions/parameters), producing PASS/FAIL/NO_DECISION/ERROR/NOT_APPLICABLE persistence decisions. Customer reporting derives four states from those values: PASS and FAIL are direct; OUT_OF_SCOPE, CAPABILITY_UNAVAILABLE, and NOT_APPLICABLE become NOT_ASSESSED; incomplete/stale evidence and collection errors become UNKNOWN. The derivation lives in `AiGridFindingService.AssessmentResult.deriveAssessmentState` and is reused by the latest per-policy state-summary API. Rule definitions may also use `requiredParameters` (no list means UNKNOWN), `onlyWithFact`, `passRequires`, `onlyWhenUsersReach`, `coveredBy` (another rule already reports the problem) and `listAgents`. A collector writes null for a setting it could not read, which clears the older value.
5. **Exposure correlation** (`AiGridExposureService`) — an R2-generation bounded graph-traversal engine running six correlation handlers (external sensitive-data access, excessive tool privilege, untrusted autonomous execution, external MCP sensitive access, MCP weak-auth execution, and sensitive retrieval control gap). Hypotheses are promoted to a **validated exposure** only when every supporting fact is exact, evidence-graded, and still fresh; `AiGridExposureFreshnessService` (60s cadence) demotes validated exposures whose supporting evidence has expired. Each traversal is limited to depth 6, 100 matching edges per node and 10,000 paths per system and handler; when the edge or path limit is reached, the stored path of every open exposure for that system and handler is checked directly, so a limit alone never closes or downgrades it. New evidence re-evaluates only the systems containing the changed artifact and leaves other systems' exposures unchanged.
6. **Coverage & setup** (`AiGridReconciliationService`, `AiGridCoverageService`, `AiGridReadinessService`) — surfaces coverage gaps (unknown technology, no policy coverage, missing assessment, unresolved owner), materializes a deletion-safe "current epoch" view of the latest complete scan per scope, and generates a prioritized tenant setup-action queue. Framework reporting distinguishes breadth from effective coverage and emits PARTIAL when only part of a control is decision-ready.
7. **Finding bridge** (`AiGridFindingService` / `AiGridExposureFindingService`) — promotes qualifying policy failures and validated exposures into the canonical `findings` table (`finding_kind = AI_POSTURE` / `AI_EXPOSURE`, `creation_source = AI_SECURITY`), reusing the same `FindingWorkflowService`, Risk and deadline (`FindingRiskService`, from the tenant's Findings Score configuration and the subject's AI context), and ServiceNow incident creation as CVE findings — there is no separate AI finding table.

Static host-context evidence (from external CIEM/DSPM/ASM tools, or analyst attestation; runtime/activity families remain rejected) can be ingested via `AiGridEvidenceIngestionController` (`ROLE_SERVICE_ACCOUNT` only) and is tracked with confidence/evidence-class rules in `AiGridHostContextService` — it can promote a fact to "validating" status only under those rules, never unconditionally.

### Governance & Release Certification (platform-scoped)

How a policy reaches tenants (December 28, 2026). The steps for authors are in `policy-packages/README.md`.

1. **Defined and tested in development.** A policy version is a package file in the repository, listed in `policy-packages/agcf/catalog.json` as `draft`, `released` or `retired`. Drafts run only where `APP_AI_GRID_INCLUDE_DRAFT_POLICIES` is on. The lab is the only environment today and runs drafts; Terraform refuses the setting for production.
2. **Released to every tenant.** A pull request that marks the version `released` and a deployment make it live for all tenants. The build refuses a release without test cases that fail, pass and leave the decision open. There is no approval screen, canary or per-tenant rollout.
3. **Checked automatically.** Within about a minute of the deployment each tenant's latest complete scan is checked with the new version and findings are created. A tenant without a scan is checked by its first one. A new version updates the same findings; it does not duplicate them.
4. **Versions kept.** A stored version never changes (a database trigger enforces it). The highest released version is live; earlier ones stay readable as `SUPERSEDED`.
5. **On by default; a tenant admin can turn it off.** Turning a policy off defers its open findings (`SUPPRESSED`, reason `POLICY_DISABLED`, no expiry) and stops its checks in that workspace, including for later versions. Turning it on restores exactly those findings and checks the latest scan, which closes the ones that are fixed. A finding a person deferred is never changed by the switch. The screen shows how many findings will be deferred before it asks for confirmation.
6. **Emergency stop.** A platform owner can pause one or more policies for every tenant, with a reason (Platform → Policy Distribution). It works like turning it off everywhere, and resume restores the findings except where the tenant itself turned the policy off. Retiring a policy closes its findings.

**Policies that start paused.** Platform V57 paused every policy that raised no findings before (unavailable, or off or preview-only by default). They stay paused until a platform owner resumes them.

**Portfolio** (`AiGridPolicyPortfolioService`) reads the registered OWASP GenAI LLM Top 10 2026 and OWASP Agentic Top 10 2026 control sets and computes tenant breadth and effective coverage for current or retained epochs. A mapping counts as effective only when its policy is live, on, applicable and decision-ready.

**Placeholder text.** Some policies still carry generated "why it matters" text. A package never changes, so better text needs a new version.

### Phase 1 Coverage Expansion Status

- A paused policy is breadth without effective coverage and carries `POLICY_PAUSED_PENDING_EVIDENCE` rather than a fictional per-subject assessment. Coverage returns mapping type, rationale, selection and readiness.
- New mappings use `DIRECT`, `PARTIAL`, or `SUPPORTING`; legacy `INFORMATIVE` values remain readable as supporting compatibility data but should not be authored into new package versions. Mapping-level version comparison—not package-level uniqueness—is the intended grandfathering boundary.
- Runtime predicates are allowed to reference only fields in `platform.ai_grid_runtime_field_definitions`; JSONB diagnostics/extensions are not predicate inputs.
- The tenant V1 baseline includes approved agent-version manifests and component allowlists. Approve/revoke writes and the bulk-enable operation are admin-only sensitive actions. Bulk enable changes only effective selections, audits once, and refreshes projections only when data changed.
- `scripts/compile-ai-policy-catalog.mjs` checks every package and builds the catalog the backend ships.

Program 1 exit also requires tenant schema rollout completion for Wave A tenants. This is separate from the Program 2 entry gate below.

### Hardening checks (platform V43)

Platform V43 rebuilds ten of the rules V42 deleted as seven paused rules on resource kinds the collectors create. Each is a VALIDATED 1.0.0 package owned by AI Grid Security Research: a paused draft that runs for no tenant until it is released and resumed. A setting that was not read is stored as null (Azure) or left out (AWS), gives no fact, and the rule decides nothing; a missing setting never passes and never closes a finding.

| Rule | Provider | Replaces | Fails when | Fact |
|---|---|---|---|---|
| AGCF-DAT-013 | MULTI_CLOUD | AGCF-AWS-047, AGCF-AZR-050 | The S3 bucket policy has no statement denying everyone `s3:*` on the objects when `aws:SecureTransport` is false, or the Azure Storage account allows HTTP or TLS older than 1.2 | `data.store_encrypted_transport_enforced` |
| AGCF-DAT-014 | MULTI_CLOUD | AGCF-AWS-044, AGCF-AWS-045, AGCF-AWS-049, AGCF-AZR-046, AGCF-AZR-051 | S3 default encryption names no customer-managed KMS key (no key, or `aws/s3`), the OpenSearch Serverless encryption policy uses an AWS owned key, the Storage account's `encryption.keySource` is `Microsoft.Storage`, or the Search service does not enforce customer-managed keys (`encryptionWithCmk` not Enabled, or NonCompliant) | `data.store_customer_managed_key_configured` |
| AGCF-DAT-015 | AWS | AGCF-AWS-050 | An OpenSearch Serverless data access policy covering the collection or its indexes grants another account, a wildcard, or a principal whose account cannot be read | `data.vector_store_principal_boundary_configured` |
| AGCF-MDL-005 | AWS | AGCF-AWS-066 | A SageMaker domain, notebook instance or endpoint configuration has no `KmsKeyId` (serverless variants and instance types with local NVMe storage, which cannot take a key, are not judged) | `model.sagemaker_storage_customer_managed_key` |
| AGCF-SVC-013 | AZURE | AGCF-AZR-064 | The Azure ML workspace's `managedNetwork.isolationMode` is Disabled | `model.azure_ml_managed_network_enabled` |
| AGCF-SVC-014 | AZURE | AGCF-AZR-065 | An online deployment can reach the internet: its workspace allows internet outbound, or, in a workspace without a managed network, `egressPublicNetworkAccess` is Enabled (approved-outbound-only workspaces pass; Kubernetes deployments are unknown) | `model.azure_ml_outbound_egress_restricted` |
| AGCF-SVC-015 | AZURE | AGCF-AZR-047 | The Search service has no approved shared private link (`sharedPrivateLinkResources`) | `search.outbound_shared_private_link_configured` |

AGCF-AWS-044 (no S3 default encryption) is folded into AGCF-DAT-014: S3 has encrypted every new object since January 2023, so only the key is in question; the collector still records `s3DefaultEncryptionConfigured`. The S3 and Azure Storage settings are read only for stores AI resources use (a knowledge-base data source, a Foundry, ML or Search link); OpenSearch Serverless collections only when a Bedrock knowledge base names them.

**Collectors.** `AwsS3ExposureReader` parses the bucket policy it already reads for the TLS deny and calls `GetBucketEncryption`; `AwsVectorStoreReader` also reads OpenSearch Serverless encryption policies (same permission as network policies) and data access policies; the SageMaker collector records `KmsKeyId` from `DescribeDomain`, `DescribeNotebookInstance` and `DescribeEndpointConfig`. The Azure collector reads `supportsHttpsTrafficOnly`, `minimumTlsVersion` and `encryption.keySource` (Storage), `encryptionWithCmk` and `sharedPrivateLinkResources` (Search, both in the service properties already fetched), `managedNetwork.isolationMode` (ML workspace) and `egressPublicNetworkAccess` (ML deployment, with its workspace found through endpoint and workspace parent IDs). No new Azure permission is needed (Reader covers these properties).

**New AWS permissions.** Two collector scopes report whether a permission the customer must grant was given: `S3_ENCRYPTION` (`s3:GetEncryptionConfiguration`, capability `AWS_S3_ENCRYPTION`) and `AWS_VECTOR_STORE_ACCESS` (`aoss:ListAccessPolicies`, `aoss:GetAccessPolicy`, capability `AWS_VECTOR_STORE_ACCESS`). They carry no resources; the settings ride on the S3 bucket and collection resources. When AWS refuses the read the scope is UNAUTHORIZED, the rule's result is `NO_DECISION`/`CAPABILITY_UNAVAILABLE` (shown as not assessed) and the coverage gap names the permission to add; it never passes or fails and never closes a finding. Both actions are in the read-only policy template (`scout-ai-inventory-readonly-v2.json`), the permission matrix and the preflight probes.

**Not rebuilt.** AGCF-AZR-069 (Foundry MCP private endpoint): an MCP server's own endpoint is not an Azure resource the collector reads, and the live AGCF-SVC-007 already judges the Foundry account's private endpoints.

**Leftover tenant rows (tenant V103).** Tenant V103 deletes the selections, parameters, scopes, per-resource overrides and stored assessments of the 174 rules V41 and V42 deleted or renamed (the same named list as tenant V102). An assessment a finding still points to is kept as that finding's evidence; selection history is kept.

**AGCF-AGT-010 (bot channels).** The rule never decided: Azure Bot resources are collected once per subscription (region GLOBAL), but the `BOT_CONFIGURATION` capability was registered per region, so it never completed. It is now registered once for the subscription (`AiGridCapabilityService`). The collector also records the channel type from `properties.channelName` (for example `DirectLineChannel`); the fact no longer falls back to the resource's `kind`, which describes the bot, not the channel. A channel whose name was not returned decides nothing. Version 2.0.0 approves `DirectLineChannel` and `WebChatChannel` by default, because Azure adds Web Chat to every new bot.

**Approved lists (AGCF-AGT-010, GRD-008 and MDL-003, version 2.0.0).** The policy page saves a list as one text value. These three policies compared lists with `in`, which accepts only an array, so saving any setting was refused; they now use `not_in_list`, and `AiPolicyCasesTest` fails the build if the newest version of any policy refuses a saved list. MDL-003 decides nothing until the approved model versions are set (version 1.0.0 failed every deployment). GRD-008 approves the modes `Default` and `Blocking` and the base policies `Microsoft.Default` and `Microsoft.DefaultV2`. A blank value from Azure never fails or passes GRD-008 or MDL-003 on its own.

**AGCF-SVC-009 (SageMaker domain network, version 2.0.0).** Version 1.0.0 failed only a domain without a VPC. A domain normally names a VPC even in internet mode (`PublicInternetOnly`, the AWS default), so open domains passed. The scan now also records the domain's network access type (`sagemaker:DescribeDomain`, no new permission; fact `network.app_access_type_configured`, platform V61). Version 2.0.0 fails `PublicInternetOnly`, passes `VpcOnly` and decides nothing for any other value. This is the condition AWS Config uses in `sagemaker-domain-in-vpc`. Whether the VPC itself allows internet access is not checked. A domain scanned before this change is not assessed until its next scan.

**AGCF-SVC-015 (Search private link, version 2.0.0).** Version 1.0.0 failed every Search service without a shared private link, also one that indexes nothing or only storage. Version 2.0.0 fails only when an enabled indexer reads Azure SQL, Cosmos DB or MySQL and the service has no approved link to that kind of database (`AzureAiDiscoveryService.databaseWithoutPrivateLink`, fact `search.database_source_without_private_link`, platform V62). Storage is left out: in the same region it needs no link, and AGCF-DAT-012 judges the networks a storage account accepts. Links are compared by kind of database, because Azure hides which server a data source uses. The data sources and indexers come from the Search definition scan, which is off by default (`APP_AI_SECURITY_AZURE_SEARCH_DATA_PLANE_ENABLED`); while it is off, or Azure refuses the read, the policy is not assessed.

### AgentCore coverage (platform V53)

AgentCore agents are an ordinary agent source beside Bedrock agents, Foundry agents and Copilot Studio.

- **What is an agent.** A **harness** is an agent AWS runs from a definition (model, instructions, tools). A **runtime** the customer deployed with their own code is also an agent. AWS creates a runtime for every harness; the harness names it, so it is stored with `managedByHarness=true` as that agent's component and is not counted again in agent totals, the roster, systems or "agents that use this". If AWS stops answering while harnesses are read, runtimes are left as last seen, because a harness's runtime could not be told from an agent. Without the harness permission, runtimes are still read and each counts as an agent.
- **Kinds.** `AWS_AGENTCORE_HARNESS` (`AI_AGENT`), `_HARNESS_VERSION`, `_HARNESS_ENDPOINT`, `_HARNESS_MCP_SERVER` (`MCP_SERVER`) and `_HARNESS_PROMPT` (digest only).
- **Code execution.** `codeExecutionEnabled` is true when the harness may use a code interpreter or its built-in shell. Every harness has the shell unless `allowedTools` leaves it out.
- **Guardrail.** Judged only for a Bedrock model called in the Converse format, the one AWS documents a guardrail for. Other formats and model providers leave it unstated.
- **MCP login.** `NONE` only when the harness sends no credential, no header and no query string. A header that names an AgentCore Identity API key is `API_KEY`; any other header or a query string is `UNKNOWN`, never a pass or a fail.
- **Gateway tools.** A Lambda function behind a gateway target is read like one behind a Bedrock agent action group, so AGCF-AGT-002 (open function URL) applies to it, and the role of a harness is judged by AGCF-AGT-005 like any agent role. Both are live rules.

**Versions.** AGCF-AGT-001 (tool without a login), 002 (text only), 003 (guardrail), 004 (approved model), 007 (runs code), AGCF-MCP-002 (approved tool server) and AGCF-SVC-001 (failed resource) each have a newer version that covers AgentCore. It is a draft: live in the lab, and live elsewhere once released.

**New AWS permissions.** `bedrock-agentcore:ListHarnesses`, `GetHarness`, `ListHarnessVersions` and `ListHarnessEndpoints` (capability `AGENTCORE_HARNESSES`). They are in the read-only policy template (`scout-ai-inventory-readonly-v2.json`), the permission matrix and the preflight probes; a role created before they were added keeps working and shows harness checks as not assessed.

### Missing connector evidence

Platform V42 deleted 65 rules that no collector could feed, so the catalog no longer suggests coverage it cannot give. Those still not rebuilt are listed here so the checks can be rebuilt once a connector reports the evidence (platform V43 rebuilt the storage, vector-store, SageMaker storage-key, Azure ML network and Search key and private-link checks; see Hardening checks above). Most judged `AWS_AI_LINKED_RESOURCE` or `AZURE_AI_LINKED_RESOURCE`, a resource kind no collector creates; a rebuilt rule should judge the resource kind the collector already reports (an S3 bucket, a Storage account, an IAM role) instead. For every fact below except those of AGCF-AZR-025 and the XSP rules, `AwsAiGridFactProducer` or `AzureAiGridFactProducer` already maps an attribute to the fact (for example `sagemakerStorageCustomerManagedKey` to `model.sagemaker_storage_customer_managed_key` and `azureMlManagedNetworkEnabled` to `model.azure_ml_managed_network_enabled`), but no collector sets that attribute; the collector is the missing part.

**Identity and effective access (CIEM).** The connector would compute effective permissions (policy evaluation across identity, resource, boundary, SCP and RBAC deny/conditions), not read policy documents.

| Rule | What it checked | Fact it needs |
|---|---|---|
| AGCF-AWS-039 | Agent's effective permissions exceed the approved action/resource matrix | `identity.effective_access_exceeds_approved_matrix` |
| AGCF-AWS-042 | Permission boundaries or organization controls do not restrict consequential actions | `identity.restriction_controls_incomplete` |
| AGCF-AZR-033 | AI principal's effective permissions exceed the approved matrix | `identity.effective_access_exceeds_approved_matrix` |
| AGCF-AZR-034 | AI principal reaches sensitive resources outside the approved scope | `identity.sensitive_access_outside_approved_scope` |
| AGCF-AZR-037 | Role assignment on an AI resource is older than the baseline | `identity.role_assignment_stale` |
| AGCF-AZR-038 | Required PIM activation is missing | `identity.pim_activation_required_missing` |
| AGCF-AZR-039 | Required access review is missing or stale | `identity.access_review_missing_or_stale` |
| AGCF-AZR-073 | Effective privileged RBAC reach outside the approved AI scope | `identity.effective_privileged_scope` |
| AGCF-AZR-074 | Effective role constraints (deny assignments, conditions, approved principals) | `identity.effective_role_constraints` |

**Cost and quota.** A connector would read AWS Budgets, Service Quotas and CloudWatch alarms, or Azure Cost Management budgets, quota alerts and metrics. Runtime usage metrics are outside the current static scope.

| Rule | What it checked | Fact it needs |
|---|---|---|
| AGCF-AWS-051 | No Bedrock consumption budget | `consumption.bedrock_budget_configured` |
| AGCF-AWS-052 | No Bedrock quota-utilization alarm | `consumption.bedrock_quota_alarm_configured` |
| AGCF-AWS-053 | Bedrock quota utilization above the threshold | `consumption.bedrock_quota_utilization_exceeds_threshold` |
| AGCF-AWS-054 | Bedrock throttling above the threshold without an effective alarm | `consumption.bedrock_throttling_alarm_effective` |
| AGCF-AWS-055 | Bedrock token or invocation use above the threshold | `consumption.bedrock_usage_exceeds_threshold` |
| AGCF-AZR-053 | No Azure AI consumption budget | `consumption.azure_budget_configured` |
| AGCF-AZR-054 | No quota-utilization alert | `consumption.azure_quota_alert_configured` |
| AGCF-AZR-055 | Quota utilization above the threshold | `consumption.azure_quota_utilization_exceeds_threshold` |
| AGCF-AZR-056 | Throttling or capacity saturation above the threshold | `consumption.azure_throttling_capacity_exceeds_threshold` |
| AGCF-AZR-057 | Token or request use above the threshold | `consumption.azure_usage_exceeds_threshold` |

**Model and dataset provenance.** A connector would read model registries, signing and attestation services, image scanners and dataset lineage (SageMaker Model Registry, ECR scans, Azure ML registries, MLflow), or match AI-BOM coverage.

| Rule | What it checked | Fact it needs |
|---|---|---|
| AGCF-AWS-056, AGCF-AZR-058 | Deployed model has no signature or attestation | `provenance.model_signature_attestation_present` |
| AGCF-AWS-057, AGCF-AZR-059 | Deployed model has no approved registry lineage | `provenance.model_approved_registry_lineage` |
| AGCF-AWS-058, AGCF-AZR-060 | Deployed model has no AI-BOM or SBOM coverage | `provenance.model_sbom_coverage_present` |
| AGCF-AWS-059 | Model-serving artifact has high or critical vulnerabilities | `provenance.model_vulnerability_baseline_pass` |
| AGCF-AZR-061 | Deployment image has high or critical vulnerabilities | `provenance.deployment_image_vulnerability_baseline_pass` |
| AGCF-AWS-060, AGCF-AZR-062 | Training or retrieval dataset version or checksum is not pinned | `provenance.dataset_version_checksum_pinned` |
| AGCF-AWS-061 | Dataset provenance or ingestion lineage is missing | `provenance.dataset_lineage_present` |
| AGCF-AZR-063 | MLflow or dataset lineage is missing | `provenance.mlflow_dataset_lineage_present` |
| AGCF-AWS-062 | Dataset changed after its approved ingestion | `provenance.dataset_changed_after_approval` |

**MCP and bot endpoints.** A connector would probe or read endpoint exposure, authentication strength and TLS settings.

| Rule | What it checked | Fact it needs |
|---|---|---|
| AGCF-AWS-063 | AgentCore or MCP endpoint is public without adequate authentication | `mcp.endpoint_public_without_adequate_auth` |
| AGCF-AWS-064 | MCP endpoint fails the TLS baseline | `mcp.endpoint_tls_baseline_pass` |
| AGCF-AZR-066 | Bot endpoint is public without strong authentication | `mcp.bot_public_without_strong_auth` |
| AGCF-AZR-068 | Bot endpoint fails the TLS baseline | `mcp.bot_tls_baseline_pass` |
| AGCF-AZR-069 | Foundry MCP has no required private endpoint (not rebuilt in V43: no Azure resource carries an MCP server's endpoint; live AGCF-SVC-007 judges the Foundry account) | `mcp.foundry_private_endpoint_configured` |

**SageMaker and Azure ML.** The SageMaker collector does not read image integrity or vulnerability results.

| Rule | What it checked | Fact it needs |
|---|---|---|
| AGCF-AWS-068 | SageMaker image integrity or vulnerability baseline fails | `model.sagemaker_image_baseline_pass` |
| AGCF-AZR-025 | Azure ML job or pipeline ended in a failed state | `resource.status_observed` on `AZURE_ML_JOBS` / `AZURE_ML_PIPELINES`; the rule named no resource kind, and discovery removes both families from every scan (`AzureAiDiscoveryService`, `AiSecurityAzureConnectorService`) |

**Azure AI Search authorization.** The Search collector reads services and data sources from the control plane; these need index definitions and connection settings.

| Rule | What it checked | Fact it needs |
|---|---|---|
| AGCF-AZR-041 | Search connection has no required customer-managed key | `search.connection_customer_managed_key` |
| AGCF-AZR-042 | Search index has no permission filtering | `search.permission_filtering_configured` |
| AGCF-AZR-043 | Search index has no document-level authorization | `search.document_authorization_configured` |
| AGCF-AZR-044 | Search index has no tenant partitioning | `search.tenant_partitioning_configured` |
| AGCF-AZR-045 | Search retrieval mode is outside the approved baseline | `search.retrieval_mode_approved` |

**Authoritative exposure and sensitivity (DSPM, ASM).** These needed a classification or exposure decision from an external tool, beyond the S3 and Azure settings the collectors read.

| Rule | What it checked | Fact it needs |
|---|---|---|
| AGCF-AWS-070 | Confirmed sensitive data plus authoritative effective public content access | `data.s3_effective_public_content_access` |
| AGCF-AZR-071 | Authoritative private-path requirement with effective private-endpoint evidence | `network.effective_private_endpoint_requirement` |
| AGCF-AZR-075 | Authoritative sensitivity state with explicit unknown, failed or stale handling | `data.authoritative_sensitivity_state` |

**Attack paths with no correlation handler.** These Phase 2 correlation rules named correlation IDs `XSP-007` to `XSP-012`, which `AiGridExposureService` does not handle; the live AGCF-XSP-001 to 006 handle the same paths with today's evidence.

| Rule | What it checked |
|---|---|
| AGCF-XSP-007 | Effective public entry point reaches an authoritatively confirmed sensitive store |
| AGCF-XSP-008 | Effective consequential tool permission reaches an authoritative sensitive-data path |
| AGCF-XSP-009 | Effective IAM or RBAC decision reaches a high-impact agent tool |
| AGCF-XSP-010 | Authoritatively unapproved or external MCP path reaches sensitive data through the agent |
| AGCF-XSP-011 | Secret-safe MCP authentication classification plus effective high-impact tool permissions |
| AGCF-XSP-012 | Search ACL, tenant isolation, retrieval mode and sensitive-data evidence validate the retrieval path |

### Operations: Budget, Cadence, and Retention

`AiGridBudgetService` enforces per-tenant daily scan/API-call/byte/processing-time budgets and scan-cadence throttling (new tenants start in an `OBSERVE`-only mode), raising `ai_grid_budget_alerts` on breach. `AiGridRetentionService` classifies evidence into HOT / ARCHIVE / RESTRICTED_EVIDENCE retention tiers, supports legal holds, and runs a purge sweep that leaves a durable audit trail (`ai_grid_retention_purge_audit`) even after the underlying snapshot bodies are deleted. Both are exposed to tenant admins via `AiGridOperationsGovernanceController` (`/api/ai-governance`).

Fresh disposable local fixtures contain no runtime history; preserve historical/shared evidence pending an authorized transition. The tenant V1 baseline carries no runtime execution data; `AiAgentExecutionRetentionService` keeps its `app.ai-security.runtime.retention-cron` trigger but returns immediately while `AiRuntimeScope` excludes runtime.

### Runtime detection deferred

Runtime collection, adapter admission, evaluation, readiness, execution APIs, graph overlays, and `AI_RUNTIME` findings are excluded from this release. All `AGCF-RT-*` distributions are unavailable/paused; tenant overrides are disabled. The tenant V1 baseline starts without runtime records; static policy definitions remain. The adapter scheduler performs no work. Details and rollout were in the runtime-exclusion doc, now archived outside the repo; external pilot shutdown is a separate operational runbook.

### Scheduled Jobs (AI Security / AI Grid)

| Cadence | Job |
|---|---|
| Every 3s (default) | `AiSecurityJobWorkerService` — poll `ingestion_jobs` for AWS, Azure, and Copilot Studio AI discovery jobs |
| Deferred | `AiGridRuntimeIngestionWorker` does not claim telemetry batches |
| Every 60s (default) | `AiGridExposureFreshnessService` — demote validated exposures with expired evidence |
| Daily 02:20 (default) | `AiSecurityAzureCredentialExpiryService` — sweep Azure AI credential profiles for expiry |
| Every 30s (default) | `AiGridPolicyRolloutJob` — check tenants with new or changed policy versions, defer paused and close retired policies' findings |

### Known Limitations (AI Security / AI Grid)

- All AI Grid/AI Security tables are accessed via `JdbcTemplate` directly — there are no JPA entities or Spring Data repositories for this module, unlike the rest of the backend.
- Azure discovery is newer and less battle-tested than AWS; a config-driven kill switch (`AiSecurityAzureKillSwitchService`) exists specifically to disable it per tenant/connector/resource-family/policy if needed.
- Macie and Purview integrations are strictly read-only against *existing* classification results — neither path ever triggers a new PII scan.
- Runtime telemetry and detection are deferred. Historical policy packages and certification records remain for audit, but collectors, adapter admission, evaluation, and customer runtime surfaces are blocked. Reintroducing runtime requires a separately approved scope and fresh evidence qualification.

## Audit Trail

`AuditEvent` records capture state-changing operations:

- Actual `audit_events` columns: `occurredAt`, `tenant`, `actorUser`/`actorSubject`/`actorRole`, `action`, `targetType`, `targetId`, `requestId`, `sourceIp`, `outcome` (default `SUCCESS`), `detailsJson`
- Stored per tenant (`audit_events` in the tenant schema baseline)
- `RequestCorrelationFilter` injects `requestId` (plus HTTP method/path, tenant ID, actor ID/roles) into MDC

---

## Known Limitations

- GHCR attestation ingestion does not perform cryptographic signature verification.
- SCCM JDBC remains unavailable, including stale queued/manual/test paths; historical sweep code does not authorize collection.
- AWS Discovery is scoped to EC2 instances via SSM only.
- Generic Azure remains unavailable independently of the retained static Azure AI connector.
- S.AI Risk Score and S.AI Priority are computed entirely in the browser — not stored in the database. A finding's Risk, by contrast, is stored with its reasons (see Risk and deadlines).
- ServiceNow integration is read-heavy (finding → incident creation, then status polling) but not event-driven.
- Multi-tenant schema-per-tenant isolation is implemented (`TenantAwareDataSource`, `TenantSchemaService`, `ProductionSafetyValidator`) and default-tenant fallback does not authorize customer operations. Row-level security policies are created on every provisioned tenant schema, but full RLS *enforcement* across existing production tenants remains gated behind `ProductionSafetyValidator.validateRuntimeRoleCannotBypassRls()` pending verification that the production/preprod database runtime role is non-superuser and lacks `BYPASSRLS`.
- AI Security / AI Grid (see above) — see its own "Known Limitations" subsection for module-specific caveats (JdbcTemplate-only data access, Azure kill switch, read-only Macie/Purview integration).
- `EntitlementShadowSweepService` computes comparison telemetry in SHADOW and ENFORCE; its existence does not establish the effective deployed mode. Deployed pilot startup requires ENFORCE plus an explicit cohort; corrected decisions use active override → plan → disabled default, with the same effective resolver in the UI snapshot. Outside the cohort legacy allow behavior remains. Wildcards are rejected.
- `FindingDeltaQueueService` has a second scheduled method (`recoverStaleProcessingEntriesOnSchedule`, 1 min by default) beyond the documented 2-second drain — it recovers queue entries stuck in `PROCESSING` after a worker dies mid-batch.

## Current workflow and qualification boundary

See [durable work and delivery](backend.md#durable-work-scheduling-and-delivery) for committed queue intent, attempt ownership/fencing, UTC role guards, bounded recovery and shutdown, and separate encrypted invitation/campaign outboxes. Automatic retry ends at the existing attempt/idempotency limits; UNKNOWN requires operator reconciliation. Provider acceptance is not inbox delivery. Fragment links/POST exchange, hashed invite storage, serialized rotation/acceptance and late-result checks retain current token/lifecycle authority.

Local archives remain unavailable before file access; canonical descriptions and raw payloads stay in PostgreSQL and historical files/references remain untouched. Bounded retention observes existing holds/references and progress/audit rules; no additional period or destructive tenant purge is authorized.

**P30 containment:** unsupported Patch Management cards, detail mounts and mock form modules have been retired, removing their input/credential logging. Old query IDs/direct paths cannot mount them. Fix Intelligence and the live patch connectors (`patch-sccm`, `patch-intune`, `patch-bigfix`, `patch-tanium`) replaced them on tenant V9; unfinished runtime paths retain their independent containment; tenant OSV correlation was released on December 12, 2026 (see Malicious packages below).

Packaged migration heads are platform V6 / tenant V5, with required tenant range V5–V5; next versions are platform V7 / tenant V6. Preserve every applied migration. The last observed deployed backend predates the reset baselines; actual deployed history and a data-preserving upgrade/rollback remain unverified. Release qualification requires exact candidate/environment/result/date/reviewer evidence; local tests and reconciled prose do not close the formal register.
