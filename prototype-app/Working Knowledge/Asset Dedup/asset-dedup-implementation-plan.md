# Asset Deduplication Layer — Implementation Plan (first PR)

**Status:** Closed December 12, 2026 (see §7) · **Date:** December 11, 2026 · **Input:** `asset-dedup-layer-requirements.md` · **Branch:** `feat/asset-linking-layer`

## 1. Scope decision

The requirements describe seven phases. Shipping all of them in one PR would take weeks and would change customer-facing
numbers (Phase 4) before there is any duplicate-rate data. This PR ships the part that is safe to merge quickly and gives
the data needed for the rest:

| Phase | In this PR | Notes |
|---|---|---|
| 0. Quick fixes D1–D8 | **Yes** | Each defect gets a regression test |
| 1. Observe | **Yes**, merged into Phase 2 | Linking runs but no reader uses it yet, so it is effectively a dry run for customer numbers. A daily log line reports the duplicate ratio per tenant |
| 2. Strong-key linking (H1–H3), manual link/unlink, review queue, API, "Linked sources" panel | **Yes** | |
| 3. H4–H6 auto, H7–H8 suggestions | No | Needs MAC/IP collection and Phase 1 precision data. BIOS UUID and serial are already collected where cheap |
| 4. Switch readers (counts, findings grouping, SLA, ownership, tickets, campaigns) | No | One reader per PR behind a per-tenant setting, as §10.3 requires |
| 5. Images and repositories (I1, R1) | No | Phase 0 normalizes repository identifiers (D7), which removes the main repo duplicate |
| 6. Coverage gaps | **API only** | Computed from member source classes; UI later |
| 7. AI artifacts | No | Separate module and tables |

## 2. Product-owner decisions taken (recommended options, §13)

- **D-4:** H1–H3 auto-link at launch.
- **D-5:** `TENANT_ADMIN` and `INVENTORY_ADMIN` resolve review items and make manual links.
- **D-6:** Exclusion and generic-name lists are platform constants in code for now; tenant-editable lists come later.
- **D-1, D-2, D-3:** Not exercised: no reader switches in this PR.

## 3. Design

### 3.1 Phase 0 fixes

- `HostIdentityNormalizer` (new, `service/assetidentity/`) implements §9.1: trim, lowercase, strip `DOMAIN\`,
  IPs and EC2 instance IDs routed away from hostnames, AWS suffix strip, FQDN kept, short hostname derived,
  `usableAsMatchKey` filter. `IdentityExclusions` holds the serial, BIOS UUID, MAC and bogon lists.
- D1/D3/D5 in `CiResolutionService`: no short alias is stored for an IP or unusable name; an FQDN never falls back to a
  short-name match; a bare short name falls back only when it is usable.
- D2: an alias lookup that finds more than one distinct CI returns no match.
- D4/D5 in `PatchIngestionService`: excluded serials and unusable short names are never match keys; IPs are not cut.
- D6: `AssetRepository.findHostsByShortName` escapes `\`, `_`, `%`.
- D7: `SbomUploadSupportService.resolveAsset` normalizes APPLICATION identifiers (trim, lowercase, GitHub URL forms
  → `github:<owner>/<repo>`), with a fallback to the exact legacy identifier so existing assets are still found;
  GitHub overrides go through the same path.
- D8 (confirmed): SSM package rows pass through `CiResolutionService.upsertCi`, which set the EC2 asset ACTIVE,
  criticality MEDIUM and the owner fields to null. A cloud-discovered asset now keeps its discovery-owned state,
  criticality, name and owner evidence.

### 3.2 Schema (tenant V98)

`asset_identity_observation`, `canonical_asset`, `canonical_asset_member`, `asset_link_edge`, `asset_link_block`,
`asset_link_review_item`, `asset_link_event` (append-only trigger), `asset_linking_setting` (per-tenant pause).
All with `tenant_id`, FORCE RLS and `tenant_isolation`. Source-asset references cascade on asset delete; events keep
plain IDs for audit.

### 3.3 Services (single writers)

- `AssetIdentityObservationService`: only writer of observations. Connectors call `observeHost(...)`
  (CMDB/ServiceNow/SCCM runner, patch ingestion); `deriveFromAssets()` fills cloud provider + instance ID from the
  asset's cloud columns (AWS ARN, GCP numeric ID, Azure ID) and creates an observation for every HOST asset.
- `AssetLinkingService`: only writer of the canonical tables. `reconcile()` per tenant is a full, deterministic
  evaluation: build H1–H3 edges (oversize keys skipped), add pinned manual edges, union-find, apply constraints
  (blocked pairs, conflicting unique values, same-source members, group size). A violating rule group falls back to its
  pinned-only parts and opens a review item. Then canonical IDs are assigned per §8.5 (earliest canonical survives a
  merge, the part with the oldest member keeps the ID on a split) and events are written.
- `AssetLinkingJob`: worker-only schedule (default every 10 minutes) over `listActiveTenants()` via
  `TenantWorkRunner`; a platform switch `app.asset-linking.enabled` and a per-tenant pause (§9.4); daily
  duplicate-ratio log line.
- Writer control: `AssetLinkingWriterControlTest` (same pattern as `OwnershipWriterControlTest`).

Full evaluation instead of incremental (§8.6) keeps the first version simple and deterministic; in-memory union-find over
100k observations is well within the 15-minute target. Incremental evaluation is a later optimization.

### 3.4 API — `/api/inventory/canonical-assets`

As §11.1: list, detail, link-history, manual link, manual unlink, review items, resolve, coverage-gaps, link-preview,
plus `GET/PUT /settings` for the pause. Writes need `TENANT_ADMIN`/`INVENTORY_ADMIN`, are audited, and need a
preview token. The token is a SHA-256 fingerprint of the affected groups' current membership, so any change between
preview and commit returns 409. It needs no tenant key.

### 3.5 UI

`LinkedSourcesPanel` on host detail: the canonical asset, each member with its source and "why linked", and Unlink
(preview → confirm) for admins. Review-queue and coverage-gap screens come with Phase 4/6.

## 4. Tests

- Unit: normalizer, exclusions, linking planner (rules, oversize, constraints, merge/split ID assignment),
  writer control, D1–D8 regressions.
- Postgres IT: end-to-end linking (ServiceNow + AWS + patch fixtures, "walrus-server"), manual link/unlink surviving
  re-evaluation, RLS isolation, append-only events, migration state.
- Controller IT: every endpoint, happy path + authorization failure.
- Vitest: `LinkedSourcesPanel`.

## 5. Follow-ups (separate PRs)

Phase 3 signal collection (AWS ENI MACs/IPs, GCP IPs, SCCM MAC/IP views, Intune MACs), Phase 4 reader switches one at a
time, review-queue and coverage-gap screens, tenant-editable lists, benchmarks at 10k/100k/300k, metrics and the
duplicate-ratio alert, Phases 5 and 7.

## 6. Second PR: the rest of the plan (December 12, 2026)

Branch `feat/asset-linking-phases-3-7`, stacked on `feat/asset-linking-layer`; tenant V99.

| Phase | Done | Notes |
|---|---|---|
| 3 | H4–H6 auto, H7–H8 suggestions; MAC/IP/FQDN collection from ServiceNow, SCCM, AWS ENIs, GCP NICs, Intune | `app.asset-linking.medium-key-rules=false` returns to H1–H3 if suggestion data argues against it |
| 4 | All seven readers behind per-tenant switches, off by default | Grouped/canonical reads are new views beside the per-source ones; per-finding ownership linkage and stored SLA dates are unchanged |
| 5 | I1 digest, R1 repository key | Same-source and unique-property constraints apply to hosts only |
| 6 | Coverage-gap and review-queue screens | Gap classes: CMDB, patch tool |
| 7 | A0 Azure casing, A1 MCP endpoints, A2 declared resources, A3 model roll-up | Endpoint-level AI Grid policies (D-8) not built: they need platform catalog rules, collectors and handlers |
| Other | Tenant exclusion lists (D-6 additive), metrics, ratio alert, benchmark | Platform-editable generic-name list not built (still code constants). Benchmark (first evaluation / steady): 10k 2.8 s / 0.15 s, 100k 88 s / 1.1 s, 300k 44 s / 3.9 s |

## 7. Plan closed (December 12, 2026)

The product owner closed this plan on December 12, 2026. Phases 0–7 are delivered in two PRs, both with every CI check
passing: #181 (phases 0–2, tenant V98) and #182 (phases 3–7, tenant V99, stacked on #181). The owner merges them.

The owner chose not to build the remaining gaps under this plan:

- Endpoint-level AI Grid policies (D-8).
- A platform-editable generic-hostname list (the built-in list stays in `IdentityExclusions`; tenants can only add).
- Rewriting each finding's owner link or stored due date from the OWNERSHIP and SLA readers (they change grouped views only).

Any of these needs a new plan.
