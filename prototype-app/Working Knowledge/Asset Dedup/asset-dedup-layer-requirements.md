# Asset Deduplication Layer — Requirements

**Status:** Built and closed December 12, 2026 (see `asset-dedup-implementation-plan.md` §7) · **Date:** December 10, 2026 · **Scope:** Tenant inventory (hosts first, then images and repositories)

When written, nothing in this document was built. It records the requirements, the design constraints that come from the current code, and the phased rollout. Section 13 lists the decisions the product owner must make before build starts.

---

## 1. Summary

ScoutGrid ingests hosts from ServiceNow CMDB, SCCM/MECM, AWS, GCP, Azure (contained) and four patch tools (SCCM, Intune, BigFix, Tanium). Each connector writes its own `assets` row keyed by that tool's native ID. The same physical or virtual machine therefore appears as several assets, and every downstream number — findings, affected-asset counts, SLA breaches, ownership coverage, campaign membership, tickets — is multiplied or split.

This document specifies a **linking layer**: per-source assets stay as they are (as evidence), and a new **canonical asset** groups the source assets that represent the same real-world thing. Customer-facing counts, finding grouping, ownership and ticket routing read the canonical asset. Links are made only on strong evidence, conflicts go to human review, and every link can be undone.

It is explicitly **not** a batch re-clustering pipeline that physically merges rows. See §4.3 for why.

---

## 2. Background: how identity works today

### 2.1 Asset identifiers per source

| Source | Asset `identifier` | Code |
|---|---|---|
| ServiceNow CMDB rows | `ci:<sys_id>`; without sys_id: alias lookup, then `<source>:<hostname>` | `CiResolutionService.resolve` (`:87`, `:261`) |
| CSV / generic CMDB rows | Same path as ServiceNow, usually via the hostname alias | `CmdbInventoryIngestionRunner` |
| SCCM/MECM | `ci:<ResourceID>` | `SccmQueryService.INSTALL_SQL` |
| AWS EC2 | Canonical ARN `arn:<p>:ec2:<region>:<acct>:instance/<id>` | `AwsResourceIngestionService.canonicalResourceIdentifier` (`:473`) |
| GCP VM | `//compute.googleapis.com/projects/<p>/zones/<z>/instances/<numericId>` | `GcpDiscoveryClient` (`:83`) |
| GCP other resources | Cloud Asset Inventory resource name | `GcpResourceIngestionService.upsertResource` |
| Azure | `resourceId` | `AzureDiscoveryIngestionService` (`:101`) |
| Patch tools | Matched to an existing host, else `patch-device:<provider>:<externalId>` | `PatchIngestionService` (`:152–232`) |
| GitHub repository | `github:<owner>/<repo>` (lowercased); override is only trimmed | `GithubSbomIngestionCoordinator` (`:566`, `:577`) |
| GHCR image | `<imageRepository>@<digest>` | `GithubSbomIngestionCoordinator` (`:174`) |
| BOM API | Request value, else `api:<bomType>:<identity>` | `BomApiIngestService` (`:113`, `:254`) |
| SBOM upload | Request value, exact match | `SbomUploadSupportService.resolveAsset` (`:117`) |

`assets` is unique on `(tenant_id, identifier)` (`uk_assets_tenant_identifier`). Findings are unique per `(component_id, vulnerability_id)` (`uk_findings_component_vulnerability`), and components belong to one asset — so **each duplicate asset produces its own copy of every finding**.

### 2.2 Cross-source matching that exists

1. **CMDB alias path** (`CiResolutionService.resolveByAlias`): only used when a row has no sys_id. Matches the lowercased hostname, then the text before the first dot, across all source systems. When several CIs match, it still returns one of them (marked `alias-ambiguous`).
2. **Patch device matching** (`PatchIngestionService.matchExisting`): tool device ID → serial number → short hostname. An ambiguous match is skipped. This is the only place that refuses to guess.

### 2.3 Known defects that this work must fix (Phase 0)

| # | Defect | Effect | Location |
|---|---|---|---|
| D1 | Short-host logic cuts at the first dot, so a bare IP `10.0.0.5` becomes `10`; the alias `10` is then stored | Any later `10.x.x.x` row without sys_id joins that CI (false merge); patch devices named by IP become ambiguous or falsely matched | `CiResolutionService.shortHost` (`:894`), `updateAlias` (`:665`); `PatchIngestionService.shortHostname` (`:387`) |
| D2 | Ambiguous alias match still returns a CI | Two different machines with the same short name are merged | `CiResolutionService.resolveByAlias` (`:346–415`) |
| D3 | Short host drops the domain for every name | `web-01.corp-a.com` and `web-01.corp-b.com` merge | same |
| D4 | No serial exclusion list | Devices reporting `To be filled by O.E.M.`, `Default string`, `0`, `None` merge | `PatchIngestionService.matchExisting` (`:197`) |
| D5 | No generic-hostname filter | `localhost`, `macbook-pro`, `k8s-w1`, `ip-10-…`, `ec2-…`, `i-…` used as match keys | both paths |
| D6 | `findHostsByShortName` uses an unescaped `LIKE` | `_` and `%` in a hostname act as wildcards | `AssetRepository` (`:56–61`) |
| D7 | Same repo through the GitHub connector and the BOM API gives two assets; overrides are not lowercased | Duplicate APPLICATION assets | §2.1 |
| D8 (to confirm) | SSM package rows go through `CiResolutionService.upsertCi`, which sets criticality to MEDIUM, state to ACTIVE and owner evidence fields to null on the EC2 asset | May undo AWS state/criticality set by discovery | `AwsResourceIngestionService.mergeSsmHost` → `CiResolutionService.upsertCiInCurrentTenantSchema` |

### 2.4 Signals the asset model cannot hold today

`Asset` has no hostname, FQDN, MAC, IP, serial or instance-ID columns. Only patch devices (`device_identity`) keep hostname and serial. Connectors discard identity signals that the sources already return (see §7).

---

## 3. Problem and customer value

### 3.1 Problem

A customer with a CMDB, one cloud account and one patch tool can see one server as three or four assets. For that server:

- each applicable CVE appears as three or four findings;
- "affected assets" counts on the CVE workbench, dashboards and campaigns are inflated;
- each duplicate gets its own SLA clock and, potentially, its own ticket;
- ownership resolves per asset, so duplicates can resolve to different teams or to Unowned;
- the context needed for prioritisation is split: the CMDB holds owner and criticality, the cloud holds exposure, the patch tool holds patch state.

### 3.2 Customer value

| Value | What the customer gets |
|---|---|
| Trustworthy numbers | "Hosts affected by this CVE" is a real count that can go to leadership and auditors |
| Less duplicate work | One finding group, one ticket and one SLA per real machine and problem |
| One view per machine | Owner, criticality, exposure and patch status on one record; S.AI scores use all signals |
| Correct ownership and SLA | One accountable team per real machine; breaches counted once |
| Coverage-gap insight | "In AWS but not in the CMDB", "in the CMDB with no patch agent", "seen by the scanner only" |
| Safety | Never hides a vulnerable machine behind another one through a wrong merge |

Value grows with the number of host sources a tenant connects. Phase 1 (§11) measures the real duplicate rate before larger investment.

---

## 4. Goals, non-goals and design decisions

### 4.1 Goals

- G1. Represent each real-world host (and, later, image and repository) as one canonical asset, linked to all source assets that describe it.
- G2. Link only on strong, explainable evidence; prefer a duplicate to a false merge.
- G3. Keep every link explainable (which rule, which values, when) and reversible.
- G4. Keep canonical IDs stable: a canonical asset ID never changes once issued, so findings, tickets and ownership never need to be re-pointed because of re-linking.
- G5. Switch customer-facing reads to the canonical asset without changing per-source ingestion.
- G6. Report coverage gaps per source.

### 4.2 Non-goals

- Physically merging or deleting `assets` rows.
- Changing how correlation creates findings (findings stay per component per asset).
- Label/tag deduplication (there is no label entity; cloud tags stay as JSON).
- Domain, scanned-URL and text-file asset types (they do not exist here).
- People deduplication (already handled by `DirectoryService` identity linking and review).
- Linking across tenants. All linking is inside one tenant schema under RLS.
- Probabilistic or ML-based matching in the first release.

### 4.3 Why a linking layer and not a batch dedup pipeline

The reference design (VIPR "Assets DD") rebuilds clusters in full from raw → normalized → deduplicated stores and derives the deduplicated ID from a hash of the matching criteria. That fits a batch data lake. Here:

- ingestion is transactional in PostgreSQL, per source run;
- `findings`, `inventory_components`, `cis`, ownership subjects, tickets, campaigns and events reference `assets.id`;
- a hash-derived ID changes whenever a cluster changes, which would orphan those references;
- physically merging rows makes a wrong merge very expensive to undo.

A link table with stable canonical IDs gives the same customer outcome with bounded, reversible changes.

---

## 5. Principles

1. **Under-link rather than mis-link.** When evidence is weak or conflicting, do not link.
2. **Deterministic.** The same observations always give the same links. No randomness, no ordering dependence.
3. **Explainable.** Every link records its rule, its matched values and its time.
4. **Human decisions win.** A manual link or unlink is never overridden by a rule.
5. **Source assets are evidence.** They are kept, still updated by their connectors, and still visible on the canonical asset's detail page.
6. **Stable identity.** A canonical asset keeps its ID for its whole life; splits create new canonical assets, and merges keep the older ID (§8.5).
7. **Tenant isolation.** All tables are tenant tables with `tenant_id`, FORCE RLS and `tenant_isolation`, created by a tenant migration.

---

## 6. Scope by asset type

| Type | In scope | Release | Linking keys |
|---|---|---|---|
| HOST | Yes | Phases 1–4 | §8.2 |
| CONTAINER_IMAGE | Yes | Phase 5 | Image digest (sha256) alone; repository and tag become attributes |
| APPLICATION (code repository) | Yes | Phase 5 | Normalized repository key `<host>/<owner>/<repo>` (lowercase, no scheme, no `.git`, no trailing `/`) |
| APPLICATION (other, uploaded BOM) | Key normalization only | Phase 0 | Trim and lowercase identifiers |
| CLOUD_RESOURCE | ID normalization only | Phase 0 | Provider ID, case-normalized; no linking |
| AI artifacts (`ai_security_artifacts`, `ai_bom_declared_resources`) | Grouping only (no merge) | Phase 7 | See §17 |

Cross-type relationships (image ↔ repository that built it, VM ↔ host record) are **out of scope** for this document and are a candidate for a later finding-consolidation feature.

---

## 7. Identity signals

### 7.1 Signal catalogue

| Signal | Strength | Notes |
|---|---|---|
| `cloud_instance_id` (EC2 `i-…`, GCP numeric ID, Azure `vmId`) | Strong, unique | Must be paired with provider |
| `cmdb_object_id` (ServiceNow `object_id` for cloud CIs) | Strong | Carries the cloud instance ID in the CMDB |
| `serial_number` | Strong if not excluded | Exclusion list required (§9.2) |
| `bios_uuid` / SMBIOS UUID | Strong if not excluded | VMware/Hyper-V copy risk on clones; exclusion list |
| `mac_addresses[]` | Medium | Exclude virtual, locally administered and known generic MACs |
| `private_ips[]` | Weak alone | Reused across VPCs and over time; scope by network where known |
| `public_ips[]` | Weak alone | Reused, shared by NAT |
| `fqdn` | Medium | Keep the domain; DNS names may be stale or point to load balancers |
| `short_hostname` | Weak alone | Only combined with another signal |
| `hostname_sourced_from_dns` | Metadata | Agent/device names are preferred for display |
| Provider device ID (patch tools, SCCM ResourceID, ServiceNow sys_id) | Strong, but only within one source | Used to recognise the same source asset over time |

### 7.2 Collection changes per source

Each connector must write one **identity observation** per source asset per run (§10.1). Signals the source returns but we do not collect today must be added:

| Source | Signals to collect | Change needed |
|---|---|---|
| ServiceNow CMDB | sys_id, name, fqdn, serial_number, mac_address, ip_address, object_id, host classification | Add fields to the CI lookup `sysparm_fields`; read `cmdb_ci_computer`/`cmdb_ci_server` fields |
| SCCM/MECM | ResourceID, Name0, Domain0, serial (`v_GS_PC_BIOS.SerialNumber0`), SMBIOS GUID, MACs (`v_RA_System_MACAddresses`), IPs (`v_RA_System_IPAddresses`) | New fixed SQL, kept within `SccmJdbcPolicy` |
| AWS EC2 | instance ID, private IP(s), private DNS, public IP, ENI MACs, Name tag | Extend `AwsResourceRecord` from DescribeInstances |
| GCP VM | numeric ID, name, `networkIP`, `natIP` | Extend `GcpInstanceRecord` |
| Azure VM | `vmId`, NIC private/public IPs, MAC | Only when generic Azure discovery is released |
| Patch tools | external ID, hostname, serial (already); add MAC/IP where the API returns them | Extend `PatchSnapshot.Device` |
| Intune | `serialNumber`, `azureADDeviceId`, `wiFiMacAddress`, `ethernetMacAddress` | Graph fields already reachable |

New collection must keep existing outbound host policies, page limits and credential rules.

---

## 8. Linking rules

### 8.1 Model

Rules produce **edges** between observations that share a key. Linked components of the graph become candidate groups. Constraints (§9) are then applied; a group that violates a constraint is not linked automatically and becomes a review item. All edges are binary (no graded confidence in Phase 2–3); each edge records its rule.

### 8.2 Host rules (in priority order)

| Rule | Key | Auto-link | Filters | Phase |
|---|---|---|---|---|
| H1 | `provider` + `cloud_instance_id` | Yes | — | 2 |
| H2 | `cmdb_object_id` = `cloud_instance_id` | Yes | — | 2 |
| H3 | `serial_number` | Yes | Serial not excluded; no conflicting instance ID | 2 |
| H4 | `bios_uuid` | Yes | Not excluded | 3 |
| H5 | `short_hostname` + at least one shared MAC | Yes | Hostname passes §9.1; MAC passes §9.3 | 3 |
| H6 | `fqdn` + private IP | Yes | FQDN passes §9.1; IP not bogon | 3 |
| H7 | `short_hostname` + private IP | Review only | Hostname and IP pass filters | 3 |
| H8 | MAC + private IP | Review only | Each value seen in at most one source asset per source system (uniqueness check) | 3 |
| H9 | `short_hostname` alone | **Never** | — | — |

Rules H7–H8 create suggestions in the review queue, not links, until Phase 1 data shows their precision (§12.2 target).

### 8.3 Image and repository rules

| Rule | Key | Auto-link |
|---|---|---|
| I1 | `sha256` image digest | Yes |
| R1 | Normalized repository key | Yes |

### 8.4 Manual decisions

- **Manual link**: an admin links two source assets (or a source asset to a canonical asset). Stored as a pinned edge.
- **Manual unlink**: an admin separates a source asset from its canonical asset. Stored as a "never link these two" pair that every rule respects.
- Manual decisions survive re-evaluation, source re-syncs and rule changes. They can themselves be reversed by an admin.

### 8.5 Canonical ID assignment

- A new group with no existing canonical asset gets a new canonical asset.
- When two groups merge, the canonical asset with the **earliest creation time** survives; the other is marked `MERGED_INTO` the survivor and kept for redirects and audit.
- When a group splits (unlink or new conflict), the part holding the oldest member keeps the canonical ID; each other part gets a new canonical asset.
- Each merge and split writes an event (§10.1) and queues downstream refresh (§10.3).

### 8.6 Evaluation triggers

- After each source run commits, for the observations that run changed (incremental).
- A periodic full reconcile per tenant (default daily), to pick up rule or exclusion-list changes.
- On manual link/unlink, immediately for the affected groups.

---

## 9. Safety rails

### 9.1 Hostname normalization and filters

One shared normalizer replaces `CiResolutionService.shortHost` and `PatchIngestionService.shortHostname`. In order:

1. Trim; lowercase; strip a leading `DOMAIN\`.
2. A bare IPv4/IPv6 address is **not** a hostname: store it as an IP signal, never as a hostname.
3. An EC2 instance ID (`i-[0-9a-f]{8,17}`) is stored as `cloud_instance_id`, not as a hostname.
4. Strip AWS suffixes: `.compute.amazonaws.com`, `.compute-1.amazonaws.com`, `.compute.internal`, `.ec2.internal`, `.amazonaws.com`.
5. Keep the FQDN as `fqdn`; derive `short_hostname` as the first label.
6. `short_hostname` is **not usable as a match key** when it is: in the generic-name list (`localhost`, `macbook-pro`, `macbook-air`, `desktop`, `laptop`, `ubuntu`, `windows`, `admin-pc`, …), matches `^k8s-\w\d*$`, starts with `ip-` or `ec2-`, looks like a MAC address, or is shorter than 3 characters.

The generic-name list is versioned data, editable by platform owners, with an audit trail.

### 9.2 Exclusion lists

Platform-maintained, versioned lists for: serial numbers (`to be filled by o.e.m.`, `default string`, `system serial number`, `0`, `none`, `n/a`, `123456789`, …), BIOS UUIDs (all zeros, all `f`), MAC addresses (all zeros, broadcast, known virtual vendor prefixes where configured, Docker/VPN defaults) and bogon IPs (`0.0.0.0`, `127.0.0.0/8`, `::1`, link-local, Docker bridge defaults). Tenants may add entries; they cannot remove platform entries.

### 9.3 Constraints after grouping

- **Unique properties.** A group may not contain two different non-null values of `cloud_instance_id` (per provider), `serial_number` or `bios_uuid`. A violating group is not linked; a review item records the conflicting values.
- **Group size.** A rule key shared by more than 50 source assets is not used for linking and is logged (a bad key, such as an unfiltered serial). A group with more than 20 source assets needs review. Both limits are configuration.
- **Per-source limit.** A canonical host normally has at most one source asset per source system and connector instance; a second one from the same source raises a review item instead of linking.
- **Array cap.** At most 30 values per array signal per observation.

### 9.4 Kill switch

A per-tenant and platform-wide switch pauses automatic linking (existing links stay, readers keep working). Mirrors the ownership source kill switches.

---

## 10. Data model and downstream behaviour

### 10.1 New tenant tables (tenant migration V98 or later)

| Table | Purpose | Key columns |
|---|---|---|
| `asset_identity_observation` | Latest signals per source asset | `asset_id` (unique), `source_system`, `connector_instance_id`, `cloud_provider`, `cloud_instance_id`, `cmdb_object_id`, `serial_number`, `bios_uuid`, `fqdn`, `short_hostname`, `hostname_sourced_from_dns`, `mac_addresses text[]`, `private_ips inet[]`, `public_ips inet[]`, `observed_at`, `observation_hash` |
| `canonical_asset` | One row per real-world entity | `id`, `asset_type`, `display_name`, `status` (`ACTIVE`, `MERGED_INTO`, `RETIRED`), `merged_into_id`, `created_at`, `updated_at` |
| `canonical_asset_member` | Source asset → canonical asset | `asset_id` (unique), `canonical_asset_id`, `linked_by` (`RULE`, `MANUAL`), `linked_at` |
| `asset_link_edge` | Why members are linked | `left_asset_id`, `right_asset_id`, `rule`, `matched_values jsonb`, `pinned`, `created_at` |
| `asset_link_block` | Manual "never link" pairs | `left_asset_id`, `right_asset_id`, `reason`, `actor`, `created_at` |
| `asset_link_review_item` | Conflicts and suggestions | `kind` (`CONFLICT`, `SUGGESTION`, `OVERSIZE`, `SAME_SOURCE`), `asset_ids`, `evidence jsonb`, `status`, `resolved_by`, `resolved_at` |
| `asset_link_event` | Append-only audit | `event_type` (`LINKED`, `UNLINKED`, `MERGED`, `SPLIT`, `MANUAL_LINK`, `MANUAL_UNLINK`, `REVIEW_RESOLVED`), `payload jsonb`, `actor`, `occurred_at` |

All tables carry `tenant_id` with FORCE RLS and the `tenant_isolation` policy. `asset_link_event` gets an append-only trigger. `device_identity` is retained and becomes one input to `asset_identity_observation`.

Every source asset gets a canonical asset (singleton groups included), so readers never need a fallback path.

### 10.2 Single writers

- `AssetIdentityObservationService`: the only writer of observations, called by connectors after their asset upsert.
- `AssetLinkingService`: the only writer of canonical assets, members, edges, blocks, review items and events.
- No other service writes these tables (enforced by a writer-control test, as `OwnershipWriterControlTest` does).
- Linking runs in the worker, iterating `tenantService.listActiveTenants()` with tenant context set before each transaction.

### 10.3 Downstream consumers

| Consumer | Required behaviour |
|---|---|
| Inventory host list | One row per canonical host; sources shown as badges; drill-down to source assets |
| Host detail | Canonical header; merged signals; per-source evidence panels; link history |
| Findings list | Default view groups by canonical asset + vulnerability: one row, with a count of source findings. The underlying findings stay per component |
| CVE workbench / affected assets | `matchedAssetCount` counts canonical assets |
| Dashboards and exposure | Counts use canonical assets |
| SLA | One SLA clock per canonical asset + vulnerability; earliest first-seen wins (decision D-2) |
| Ownership | Resolved per canonical asset (decision D-3) |
| Ticket routing | One ticket per canonical asset + vulnerability group; existing tickets keep their provider and are not duplicated |
| Campaigns | Membership counts and outcomes per canonical asset; owner-at-add snapshot unchanged |
| S.AI scores | Use the merged signals (criticality, exposure, EOL) of the canonical asset |
| Coverage-gap report | New: canonical assets missing a source class (CMDB, cloud, patch, scanner) |

Readers switch one at a time behind a per-tenant setting, recorded in the rollout plan; the per-source view stays available for comparison until the reader is qualified.

### 10.4 Canonical attribute selection

| Attribute | Rule |
|---|---|
| Display name | Most-seen non-DNS short hostname that passes §9.1; then FQDN; then cloud Name tag; then any identifier |
| Environment, criticality | CMDB value first, then cloud tags, then default |
| State | ACTIVE if any member is ACTIVE; INACTIVE when all members are inactive or stale |
| OS | Most recently observed agent value |
| Cloud attributes | From the cloud member |

---

## 11. API and UI

### 11.1 API (`/api/inventory/canonical-assets/**`)

| Method | Path | Role |
|---|---|---|
| GET | `/` (filters: type, source, state, has-gap) | Tenant readers |
| GET | `/{id}` (members, merged attributes) | Tenant readers |
| GET | `/{id}/link-history` | Tenant readers |
| POST | `/{id}/members` (manual link) | `TENANT_ADMIN`, `INVENTORY_ADMIN` |
| DELETE | `/{id}/members/{assetId}` (manual unlink) | `TENANT_ADMIN`, `INVENTORY_ADMIN` |
| GET | `/review-items` | `TENANT_ADMIN`, `INVENTORY_ADMIN` |
| POST | `/review-items/{id}/resolve` (link / keep separate) | `TENANT_ADMIN`, `INVENTORY_ADMIN` |
| GET | `/coverage-gaps` | Tenant readers |
| GET | `/link-preview` (impact of a manual change) | `TENANT_ADMIN`, `INVENTORY_ADMIN` |

Writes are audited and require a preview token, following the group-to-team mapping pattern. Each endpoint needs a controller IT with a happy path and an authorization case.

### 11.2 UI (UI 2.0 components only)

- Inventory host list: canonical rows; source badges; a "linked from N sources" indicator.
- Host detail: "Linked sources" panel with per-source evidence and an "Unlink" action; "Why linked" explanation per edge.
- Review queue under Inventory: conflict and suggestion items with side-by-side evidence and "Link" / "Keep separate".
- Coverage-gap view under Inventory.
- Findings: grouped-by-canonical-asset default, with a toggle to the per-source view during rollout.

---

## 12. Non-functional requirements

### 12.1 Performance

- Incremental linking for a 10,000-host source run completes within 2 minutes in the worker.
- Full reconcile for 100,000 source assets per tenant completes within 15 minutes.
- Host list and findings grouped view keep their current p95 latency targets; canonical counts read a maintained projection, not a live graph walk.
- Benchmarks run at 10k, 100k and 300k source assets on a disposable database before release.

### 12.2 Accuracy targets

Measured on a labelled sample from at least two test tenants with three or more host sources:

- False-merge rate of automatic links: < 0.5%.
- Recall (true duplicates linked automatically): ≥ 80% for hosts that share a cloud instance ID or valid serial.
- Suggestions (H7–H8) accepted by reviewers: ≥ 70% before any is promoted to auto-link.

### 12.3 Observability

- Metrics per tenant and rule: edges created, links made, links blocked by constraint, review items opened/resolved, oversize keys skipped.
- A daily log line per tenant: source assets, canonical assets, duplicate ratio.
- An alert when the duplicate ratio changes by more than 20% between runs (likely a bad key or connector change).

### 12.4 Security and tenancy

- No cross-tenant reads or writes; all access through tenant context and RLS.
- Identity signals (IPs, MACs, serials) are inventory data, not directory PII; they follow existing asset data handling. Hostnames that embed personal names (e.g. `john-laptop`) are shown only to roles that can already see assets.
- Exclusion and generic-name lists are platform data with audited changes.

---

## 13. Decisions required from the product owner

| # | Decision | Options | Recommendation |
|---|---|---|---|
| D-1 | Findings presentation | (a) group by canonical asset + vulnerability in the UI only; (b) also suppress duplicate findings from counts and tickets | (b), with the per-source view retained |
| D-2 | SLA start for a grouped finding | earliest first-seen across members, or latest | Earliest (most conservative) |
| D-3 | Ownership subject | per canonical asset, or keep per source asset with the canonical owner shown | Per canonical asset, through a new subject adapter |
| D-4 | Auto-link scope at launch | H1–H3 only, or H1–H6 | H1–H3, then H4–H6 after Phase 1 data |
| D-5 | Who may resolve review items | `TENANT_ADMIN` only, or also `INVENTORY_ADMIN` | Both |
| D-6 | Tenant-editable exclusion lists | yes / no | Yes, additive only |
| D-7 | Images: link across registries by digest | yes / no | Yes |
| D-8 | AI Grid policies on MCP servers | evaluate per agent-scoped row (today), per MCP endpoint, or both | Both: keep per-row checks (auth is per agent); add endpoint-level policies |
| D-9 | MCP endpoint key | host + port, or host + port + path | Host + port (matches the current hashed value); revisit if one host serves several MCP servers |

---

## 14. Rollout plan

| Phase | Content | Exit criteria |
|---|---|---|
| **0. Quick fixes** | Fix D1–D7; shared hostname normalizer; serial exclusion list; ambiguous alias → no match; escape `LIKE`; normalize repo/BOM identifiers; confirm or fix D8 | Regression test per defect, failing before and passing after |
| **1. Observe** | `asset_identity_observation` table; connectors write observations; dry-run linking that writes only metrics and a report | Duplicate-rate report on two test tenants; rule precision sampled |
| **2. Link (strong keys)** | Canonical tables; H1–H3; manual link/unlink; review queue; host detail "Linked sources" | Accuracy targets on H1–H3; IT coverage of constraints and manual overrides |
| **3. Link (medium keys)** | H4–H6 auto; H7–H8 suggestions | Suggestion acceptance ≥ 70% before any promotion |
| **4. Switch readers** | Inventory list, counts, CVE workbench, dashboards, findings grouping, SLA, ownership, tickets, campaigns — one at a time | Each reader compared against the per-source view on test tenants |
| **5. Images and repos** | I1, R1 | Duplicate images/repos linked on test data |
| **6. Coverage gaps** | Gap report and view | Report matches a hand count on a test tenant |
| **7. AI artifacts** | Azure ID casing (A0, may move to Phase 0 if confirmed); MCP endpoint grouping (A1); declared-resource grouping (A2); model roll-up (A3) | §17.7 |

Each phase is a separate PR with its own tests, following the root `CLAUDE.md` "done" definition.

---

## 15. Testing requirements

- **Unit:** hostname normalizer (every rule in §9.1, including IPs, instance IDs, AWS suffixes, generic names, MAC-like strings); exclusion lists; each rule; constraint checks; canonical ID assignment on merge and split; attribute selection.
- **Postgres integration:** end-to-end linking across ServiceNow, AWS, SCCM and patch fixtures; the PDF's "walrus-server" scenario (one EC2 instance from five sources) as a fixture; manual link/unlink persistence across re-syncs; RLS isolation between two tenants; append-only event trigger; migration state for the new tables.
- **Controller IT:** every endpoint in §11.1 with happy path and authorization failure.
- **Negative cases:** two machines with the same short hostname in different domains stay separate; two devices with an excluded serial stay separate; a group with conflicting instance IDs is not linked; a key shared by > 50 assets is skipped.
- **Frontend:** Vitest page tests for the review queue, linked-sources panel and grouped findings; journey and axe checks per the UI standard.
- **Performance:** §12.1 benchmarks.

---

## 16. Risks

| Risk | Mitigation |
|---|---|
| A false merge hides a vulnerable machine | Strong keys only at launch; constraints; review queue; unlink; per-source view retained |
| Bad source data (cloned VMs share serial/BIOS UUID) | Exclusion lists; unique-property constraint on instance ID; oversize-key skip |
| Reader switch changes customer numbers unexpectedly | Per-reader, per-tenant rollout with side-by-side comparison; release note explaining the change |
| Performance of grouped findings | Maintained projection keyed by canonical asset |
| Scope creep into finding consolidation across asset types | Explicitly out of scope (§6) |
| New collection fields break connector limits | Keep fixed SQL / allowlisted hosts; mocked-API tests per connector |

---

## 17. AI artifacts

### 17.1 Current identity

| Entity | Key | Code |
|---|---|---|
| Discovered AI artifact (agents, versions, knowledge bases, guardrails, MCP gateways/targets/servers, AgentCore runtimes, Foundry projects/deployments, Copilot Studio bots) | Unique `(tenant_id, provider, provider_resource_id)`; upserted with `on conflict` | `AiSecurityObservationService.upsertArtifact` (`:302`) |
| AWS AgentCore MCP server | `<gatewayTargetId>/mcp-server/<sha256(endpoint authority)[0:24]>` | `AwsBedrockDiscoveryService` (`:1386`) |
| Azure Foundry MCP server | `<agentId or parentId>/mcp-servers/<sha256(endpoint)[0:24]>` | `AzureAiDiscoveryService` (`:1105`) |
| Azure AI Search managed MCP | `<searchServiceId>/managed-mcp/<sha256(kb name)[0:24]>` | `AzureAiDiscoveryService` (`:1203`) |
| AI-BOM declared model/dataset | Unique `(tenant_id, source_id, identity_value)`; `identity_kind` = `DIGEST`, `VERSIONED_IDENTIFIER` or `SOURCE_SCOPED_REF` | tenant V1 `ai_bom_declared_resources` |
| Declared → deployed link | `linked_artifact_id` via `DIGEST_MATCH`, `VERSIONED_IDENTIFIER_MATCH` or `REVIEWED`; `AMBIGUOUS` state | AI-BOM deployment-mapping workflow |
| AI system grouping | `ai_grid_systems` + revisioned memberships + ACCEPT/REJECT overrides | AI Grid system service |

Each artifact comes from exactly one provider connector, so the host-style problem (one thing, many tools, different IDs) mostly does not apply. Existing linking (systems, declared→deployed mapping) already follows the principles in §5: reviewed, reversible, ambiguity not guessed.

### 17.2 Requirements

**A0. Azure resource ID casing (defect to confirm).**
- Azure resource IDs are case-insensitive and ARM can return different casing for the same resource. Discovery lowercases IDs for in-memory lookups (`AzureAiDiscoveryService` `:339`, `:493`, `:1095`), but `provider_resource_id` is stored and matched exactly.
- Requirement: add a Postgres IT that observes the same Azure resource with two casings. If it creates two artifacts, store Azure IDs in one consistent case for the `AZURE` provider and add a tenant migration that merges existing case-variant rows (findings, assessments, system memberships, ownership subjects and attribute ownership re-pointed to the surviving row, with an audit record). No customer data exists today, so the migration may be a cleanup rather than a preservation procedure.

**A1. MCP endpoint grouping.**
- Problem: the same external MCP endpoint used by N agents or gateway targets is N `MCP_SERVER` artifacts, split across AWS and Azure.
- Keep the per-agent rows: each carries that agent's auth type and connection, which policies evaluate.
- Add a canonical **MCP endpoint**: key = normalized `https://<lowercase host>[:port]` (decision D-9); members = all `MCP_SERVER` artifacts with that key, across providers.
- Inventory MCP view shows one row per endpoint with "used by N agents", providers, auth modes seen (for example "2 of 5 usages have no auth"), and exposure (external / private).
- Endpoint-level policies (decision D-8), such as "external MCP endpoint reached without authentication by any agent".
- Search-managed MCP (no provider endpoint stored) stays per knowledge base and is not grouped.

**A2. Declared-resource grouping.**
- Problem: the same model or dataset declared in several AI-BOM sources appears several times in the declared list and counts.
- Group declared resources by `(resource_kind, identity_kind, normalized identity_value)` for `DIGEST` and `VERSIONED_IDENTIFIER`. `SOURCE_SCOPED_REF` is never grouped across sources (by definition it is only unique inside its source).
- The list shows one row per group with its declaring sources; per-source rows remain for provenance and for the deployment-mapping workflow.
- If grouped declarations link to different deployed artifacts, show that as a conflict on the group, not an error.

**A3. Model roll-up ("where is model X used").**
- Deployments of the same foundation model in different regions, accounts or Azure deployments are different artifacts and stay separate for posture checks.
- Add a read-only roll-up by `(model provider, model ID)` with version kept as an attribute, listing every deployment and the agents that use it.
- Use cases: model deprecation, model-specific vulnerability or policy response.
- Model ID normalization rules (Bedrock IDs, inference-profile prefixes, Azure model name + version) are defined per provider in the design.

### 17.3 Not in scope

- Merging agents, agent versions, knowledge bases, guardrails, runtimes or Copilot Studio bots (single source, unique IDs).
- Linking AI artifacts to hosts (for example a runtime and the host it runs on) — a relationship, not a duplicate.
- Changing the declared→deployed mapping workflow.
- Runtime telemetry (deferred by `AiRuntimeScope`).

### 17.4 Data model

- New tenant tables, JdbcTemplate-only like the rest of `aisecurity`: `ai_artifact_group` (`id`, `group_kind` = `MCP_ENDPOINT` | `DECLARED_RESOURCE` | `MODEL`, `group_key`, `display_name`, timestamps; unique `(tenant_id, group_kind, group_key)`) and `ai_artifact_group_member` (`group_id`, `member_kind` = `ARTIFACT` | `DECLARED_RESOURCE`, `member_id`).
- Groups are derived deterministically from keys, so no review queue is needed for A1–A3. Group IDs are stable because the key is stable.
- Tables carry `tenant_id`, FORCE RLS and `tenant_isolation`.
- A single writer in `com.prototype.vulnwatch.aisecurity.service` maintains groups after each observation commit and in a periodic reconcile; no other code writes them.

### 17.5 Downstream behaviour

| Consumer | Behaviour |
|---|---|
| AI inventory MCP view | One row per MCP endpoint; drill-down to agent-scoped rows |
| AI-BOM declared resources | One row per group; per-source rows in detail |
| AI findings / policies | Per-artifact findings unchanged; endpoint-level policies add findings on the group (D-8) |
| AI exposure paths | Paths can name the endpoint group as the external node |
| Ownership | Unchanged: per artifact via AI Grid ownership producers; the group shows the owners of its members |
| Entitlement | All new views behind `ai.security`, like the existing AI routes |

### 17.6 Testing

- Postgres IT: two agents (one AWS, one Azure) using the same MCP endpoint → one group, two members; different hosts → two groups; casing/trailing-slash variants → one group.
- Postgres IT: the same digest declared in two BOM sources → one group; `SOURCE_SCOPED_REF` with equal value in two sources → two groups.
- A0 IT as described in §17.2.
- RLS isolation between two tenants for the new tables.
- Controller ITs for the new read endpoints (happy path and entitlement/authorization failure).
- Vitest page tests for the MCP endpoint and grouped declared-resource views.

### 17.7 Exit criteria

| Item | Exit criteria |
|---|---|
| A0 | IT proves single artifact under casing variation |
| A1 | MCP endpoint counts match a hand count on a test tenant with AWS and Azure agents |
| A2 | Declared-resource counts match distinct identities on a test tenant |
| A3 | Roll-up lists every deployment of a chosen model on a test tenant |

---

## Appendix A. Comparison with the reference design ("Assets DD", VIPR)

| Aspect | Reference | This design |
|---|---|---|
| Architecture | Batch layers (raw → normalized → deduped → UI-ready) | Linking layer over transactional per-source assets |
| Deduplicated ID | Hash of matching criteria | Stable canonical ID; merges keep the oldest |
| Host groupers | 12, all binary, transitive | 8 rules; strong keys auto-link, weak keys suggest only |
| Split constraints | instance_id, serial_number | instance ID, serial, BIOS UUID, same-source limit |
| Size limits | Skip groups ≥ 1000; split clusters > 1000 | Skip keys > 50; review groups > 20 (configurable) |
| Hostname handling | Lowercase, AWS suffix strip, tldextract, generic filters | Same intent; keeps FQDN separately; IPs and instance IDs routed to their own signals |
| Manual overrides | Users only | All asset types |
| Labels / users | Deduplicated | Out of scope (no label entity; directory already links people) |

Points in the reference that this design deliberately does not copy: graded "lowest-confidence edge" pruning (the reference states all edges are confidence 1.0, so pruning by confidence is undefined); matching instance IDs found in hostname arrays (the reference filters them only from the primary hostname); and the FQDN rule that keeps subdomains while its worked example strips the full domain.
