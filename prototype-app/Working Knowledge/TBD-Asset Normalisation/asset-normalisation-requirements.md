# Asset Normalisation — Requirements (parked)

**Status:** Parked for research · **Date:** December 11, 2026 · **Scope:** Host/asset attributes and software identity normalisation

Nothing in this document is built, and no decisions have been taken. It was split out of the asset deduplication requirements ([asset-dedup-layer-requirements.md](<../Asset Dedup/asset-dedup-layer-requirements.md>)) so that deduplication can proceed on its own. Section numbers written as "§N" for N below 18 (for example §2.3, §9.1, §10.1, §14) refer to that dedup document; sub-section numbers such as 18.3 keep their original numbering so references stay valid.

**Update (December 11, 2026) — item N16 confirmed by code read.** No production code sets `SoftwareIdentity.cpe23`; `platform.software_identities` is created empty in the platform V1 baseline; `SoftwareIdentityService.loadCpeCandidates` reads only that field; `SoftwareIdentityServiceTest` asserts an empty candidate set for ordinary host software, and the only place a CPE exists is a hand-written insert in `FirstCustomerInventoryQualificationIT`. Host software from SCCM, ServiceNow and CSV therefore gets no CPE mapping rows unless the catalog is loaded some other way. Not yet checked against a populated database. Option under consideration (not decided): a "CPE resolution" step after identity creation that matches normalised vendor/product against an index built from NVD CPE data already ingested, auto-assigns only exact or curated-alias matches, sends fuzzy matches to review, stores `cpe_source`/`cpe_confidence`, and keeps the version out of the stored CPE. Open questions: NVD-derived index versus tenant-curated mapping, auto-assign threshold, platform-shared versus per-tenant identities.

## 18. Asset normalisation

**Status:** Draft for review · Added December 11, 2026 · Based on a read of the current ingestion code. Nothing here is built.

### 18.1 Scope and boundary with deduplication

| | Normalisation (this section) | Deduplication (§1–§17) |
|---|---|---|
| Question answered | "What is this one source record, in clean, typed, comparable form?" | "Do these source records describe the same real-world thing?" |
| Input | One raw source row or API object | Normalised observations from many sources |
| Output | Clean attribute values and a quality flag per field (§18.4) | Canonical assets, links, review items |
| Failure mode | Missing or wrong attribute; record unusable for matching or correlation | False merge or missed merge |
| Owner of rules | Normalisation services, one writer per value (§18.5) | `AssetLinkingService` |

Rules for keeping the two apart:

- Normalisation never decides identity. It does not look at other assets, does not link, and does not read `canonical_asset*` tables.
- Deduplication never cleans values. It reads only the normalised outputs (§18.4) and the exclusion lists. If a dedup rule needs a value cleaned differently, the fix goes into normalisation.
- Items in §2.3 (D1, D3, D5, D6, D7), §9.1 (hostname normalizer), §9.2 (exclusion lists as data) and §17.2 A0 (Azure casing) are **normalisation work**. They are specified here as N-items (§18.3); the dedup phases only consume them. Phase 0 of §14 delivers them.
- Normalisation also matters when no dedup is configured: it drives CPE correlation, software identities, EOL matching and the host overview.

Normalisation here covers two families:

1. **Host and asset attributes:** identifiers, hostnames, OS, environment, criticality, state, cloud attributes.
2. **Software and component identity** on those assets: publisher, product, version, purl, CPE.

### 18.2 Current state (what the code does today)

| Area | Current behaviour | Code |
|---|---|---|
| Source header mapping | CSV/CMDB headers are snake-cased; each field is read from a fixed list of alias keys | `CmdbHostInventorySupportService.normalizeHeader`, `extractHostName` (7 keys) |
| Hostname for CMDB rows | Trim + lowercase for the alias; display name stays as the source sent it | `CiResolutionService.normalizeAlias`, `upsertCi…` (`asset.setName`) |
| Hostname for patch devices | Separate first-dot short-name logic | `PatchIngestionService.shortHostname` |
| Publisher | Slug, then a 10-entry alias map | `HostSoftwareNormalizationService.normalizeVendor`, `vendorAliases` |
| Product | Strip publisher prefix, parentheses, dotted numbers, arch words and stop words; slug | `HostSoftwareNormalizationService.normalizeProduct` |
| Version | First dotted-number match; `_` and `-` become `.`; 8-digit or `YYYY-MM-DD` dates become `YYYY.MM.DD` | `HostSoftwareNormalizationService.normalizeVersion` |
| Software identity key | `publisher:product`; purl `pkg:generic/<vendor>/<product>@<version>` | `HostSoftwareNormalizationService.normalize` |
| Preferred values | A source-supplied normalised value (ServiceNow discovery model) wins if it is not "unknown" | same, `hasMeaningfulNormalizedValue` |
| Package purl and coordinates | Lowercase; last path segment is the name, second-to-last the namespace; percent-decode | `PurlUtil.parse`, `IdentityUtil` |
| CPE | Lowercase, 11 attributes, `-` rewritten to `*` | `CpeUtil.normalizeCpe23` |
| Repository URL | Lowercase, strip `.git` and trailing `/` | `IdentityUtil.normalizeRepoUrl` |
| Business criticality | Exact enum name only; anything else becomes `MEDIUM` | `CmdbHostInventorySupportService.parseBusinessCriticality` |
| Host OS | Not stored. Derived at read time by substring-matching software names and publishers | `HostOverviewReadService` (SQL) |
| Quality reporting | Missing-version issue exists; no per-field normalisation rate | `NormalizationQualityIssueBuilder` |

### 18.3 Findings: where normalisation loses rate or accuracy

Each item says what happens, the effect, and the fix. "Rate" means more records reach a usable normalised form; "accuracy" means fewer wrong values.

**Hostnames and identifiers**

| # | Finding | Effect | Fix | Improves |
|---|---|---|---|---|
| N1 | Short-name logic cuts at the first dot, so `10.0.0.5` becomes `10`; the alias is then stored (`CiResolutionService.shortHost`, `PatchIngestionService.shortHostname`; same as D1) | Wrong hostname key; later IP-named rows attach to the wrong CI | One shared hostname normalizer per §9.1 steps 1–6: IPs, instance IDs, `DOMAIN\`, trailing dot, AWS suffixes (add `.compute-1.internal`, `.compute-1.ec2`), pseudo-TLDs (`.local .corp .lan .dmz .intra .private .pri`), embedded-IPv4 names, `first.last` pattern. It returns typed fields (fqdn, short name, IP, instance ID, flags) | Accuracy, rate |
| N2 | The same logic exists twice with different rules (CMDB and patch paths) | The same device normalises differently depending on which connector saw it | Delete both; call the shared normalizer | Accuracy |
| N3 | Display name `asset.name` is the raw source value and is overwritten by whichever source ran last | Name flips between `WEB-01` and `web-01.corp.com` | Keep raw per observation; compute the display name by the §10.4 ranking | Accuracy |
| N4 | Identifiers are only lowercased/trimmed. Azure resource IDs are case-insensitive but stored as received; repository keys keep scheme and host variants (`https://github.com/A/b`, `git@github.com:A/b`, `github.com/a/b` are different) | Duplicate APPLICATION and Azure rows (D7, A0) | Per-type identifier canonicalisers: Azure resource ID lowercased; repository key `<host>/<owner>/<repo>` from any URL form; ARN and GCP names as today | Accuracy |
| N5 | Serials, MACs, UUIDs and IPs have no normaliser | Case and punctuation differences (`I-0E94…` vs `i-0e94…`, `AA-BB-…` vs `aa:bb:…`) defeat equal comparison | Serial: trim, uppercase, remove whitespace; MAC: lowercase, colon-separated, six octets; UUID: lowercase, canonical dashes; IP: parse to canonical form, drop zone IDs | Rate |
| N6 | Exclusion lists for serials, UUIDs, MACs, generic hostnames, bogon IPs do not exist (D4, D5) | Placeholder values pass as real data | Add as versioned platform data (§9.2). Normalisation sets a `usable_for_matching=false` flag; dedup reads the flag | Accuracy |

**Host attributes**

| # | Finding | Effect | Fix | Improves |
|---|---|---|---|---|
| N7 | **OS is not a stored attribute.** `Asset` has no OS fields. SCCM already selects `Operating_System_Name_and0` as `os_name` and no code reads it. The host overview infers an OS by substring-matching all software names and publishers (`%red hat%` → RHEL, `%linux%`, `%windows%`) and picks one by name order | Hosts get the wrong OS (any "Red Hat …" package on an Ubuntu host labels it RHEL); no OS version or build, so OS-level CVEs, EOL and patch applicability rest on inference | Normalised OS record per observation: family, vendor, product, version, build, edition, architecture, `source`, `confidence`. Sources: SCCM `os_name` + build, AWS SSM instance information (platform name/version), GCP OS inventory, ServiceNow `os`/`os_version`, Intune `osVersion`. Stop inferring from software rows except as a labelled fallback | Rate, accuracy |
| N8 | Environment is stored as free text (64 chars), and `CiResolutionService.matchesEnvironment` uses it for alias matching | `prod`, `PRD`, `Production` are three values; alias matching and filters split | Controlled vocabulary (PRODUCTION, STAGING, TEST, DEV, DR, UNKNOWN) with a per-tenant synonym map; keep the raw value | Rate |
| N9 | Criticality accepts only exact enum names; blank or unparseable becomes `MEDIUM`; every CI upsert then writes that value over the stored one (same pattern as D8) | `1 - Critical`, `High`, `3` silently become `MEDIUM`; a good value is erased by a later row without one | Mapping table (ServiceNow numeric/label forms, common synonyms); unknown stays `NULL`/UNSET, never defaults; connectors must not overwrite a value with an absent one | Accuracy |
| N10 | Every CI upsert sets `state = ACTIVE` | A host a cloud source marked stopped or terminated is re-activated by a CMDB row | Normalise state per source to ACTIVE / STOPPED / TERMINATED / UNKNOWN, with `observed_at`; combine only in the canonical attribute rule (§10.4) | Accuracy |
| N11 | Field lookup uses fixed header aliases; a CSV or CMDB export with another column name loses the field | Whole rows or fields dropped with no signal | Per-source column mapping (default + tenant override), and a count of unmapped columns and rows missing the host key in the run summary | Rate |

**Software and components**

| # | Finding | Effect | Fix | Improves |
|---|---|---|---|---|
| N12 | Publisher normalisation is slug + 10 aliases. The suffix words (`corp`, `inc`, `llc`, `ltd`, `gmbh`, …) are stripped from products only, not from publishers | `Adobe Inc.` → `adobe_inc` vs `Adobe Systems Incorporated`; `Mozilla Corporation` vs `Mozilla Foundation`; the identity key `publisher:product` splits | Strip legal suffixes and punctuation from publishers; extend the alias map to a versioned data file (platform-owned, tenant additions) with at least the top publishers seen in test tenants; report unmapped publishers by frequency | Rate |
| N13 | Product normalisation removes all parenthesised text and every dotted number, and drops words such as `standard`, `enterprise`, `professional`, `community`, `edition`, `x64`, `x86` | Different products can collapse (`Python 3.11 (Tcl/Tk)` and `Python 3.11 (Documentation)`; `SQL Server Standard` and `Enterprise`; `Visual C++ 2015-2022` ranges), and edition information that CPE matching may need is lost | Keep edition and architecture as separate normalised attributes instead of deleting them; strip parentheses only when they contain a version, architecture or locale; keep a rule-trace for each product so reviewers see why | Accuracy |
| N14 | Version takes the first dotted number and rewrites `-`/`_` to `.`; suffixes are lost (`1.0.0-rc1` → `1.0.0`, `2.4.1p2` → `2.4.1`); `8u352` finds no match and becomes null; distro revisions merge into the version (`2.4.37-1ubuntu` → `2.4.37.1`) | Wrong version applicability (a pre-release treated as final), and null versions drop out of correlation | Parse into upstream version, pre-release tag, build/revision, epoch; keep the raw string; add ecosystem rules for Java `8u…`, Debian/RPM revisions, Windows builds; null only when nothing parseable exists | Accuracy, rate |
| N15 | Host software gets `pkg:generic/<vendor>/<product>` purls | Generic purls cannot match ecosystem-keyed intel (OSV, GHSA) | Where the installer type is known (MSI, deb, rpm, pip, npm), produce the real purl type; otherwise keep generic but mark `ecosystem_resolved=false` | Rate |
| N16 | **No main-code path populates `SoftwareIdentity.cpe23`** (only the setter and readers exist; `HostIdentityResolution` loads CPE candidates from that field). To confirm with a test before relying on this | Host software correlation may depend on CPEs that nothing assigns | Confirm the CPE source for host software; if there is none, add a normalisation step that proposes CPE candidates from vendor/product/version (CPE dictionary lookup) with a confidence and a review state | Rate |
| N17 | `CpeUtil.normalizeCpe23` rewrites `-` (not applicable) to `*` (any) and splits on `:` without handling escaped `\:` | A "no version/update" value becomes a wildcard, which can widen matches; CPEs with escaped colons are rejected or mis-parsed | Keep `-` and `*` distinct; parse CPE with escape handling; add round-trip tests | Accuracy |
| N18 | `PurlUtil.parse` keeps only the last two path segments, lowercases everything, and splits on the first `@` before percent-decoding | Go modules `github.com/a/b` and `gitlab.com/a/b` collide; Python names are not normalised per PEP 503 (`Zope.Interface` vs `zope-interface`); a purl with a raw `@` in an npm scope mis-parses | Parse per purl type: full namespace for golang/maven/composer; PEP 503 names for pypi; case rules per type; accept raw and encoded `@` | Accuracy |
| N19 | Source-supplied normalised values (ServiceNow discovery model) are trusted whenever they are not "unknown"; SCCM and CSV rows have none, so they always use the heuristics above | Same product normalises differently by connector | Record `normalisation_source` (SOURCE, RULE, OVERRIDE) per value; run the heuristic on both and log disagreements; existing manual overrides stay the highest authority | Accuracy |

### 18.4 Requirements

**NR-1 Typed normalised output.** Every connector produces, per source record, a normalised record with these groups. Each field carries `raw`, `normalised`, `rule` (which rule produced it), `source` and a `usable_for_matching` flag. The same record feeds `asset_identity_observation` (§10.1).

| Group | Fields |
|---|---|
| Identity | provider, instance ID, cmdb object ID, serial, BIOS UUID, MACs, IPs (private/public), FQDN, short hostname, hostname-from-DNS flag |
| Platform | OS family/vendor/product/version/build/edition/architecture |
| Context | environment, criticality, state, cloud account/region/zone/resource type |
| Software | publisher, product, edition, architecture, version (upstream/pre-release/revision), purl, CPE candidates |

**NR-2 One implementation per value type.** One hostname normalizer, one identifier canonicaliser per asset type, one version parser, one vendor/product mapper. No connector keeps its own copy.

**NR-3 Rules are data where they change.** Vendor aliases, generic names, serial/UUID/MAC exclusions, bogon ranges, environment synonyms and criticality mappings are versioned data with an audit trail, editable by platform owners, additive per tenant (decision N-D3).

**NR-4 Never default away information.** Unknown stays unknown. No connector writes a default (criticality `MEDIUM`, state `ACTIVE`) over a stored value, and no code fills an unknown with a guess without `confidence` and `normalisation_source`.

**NR-5 Explainable.** Every normalised value can show the raw value and the rule that produced it. The existing manual normalisation overrides and cluster overrides stay highest priority and survive re-runs.

**NR-6 Re-runnable.** Rule or data changes can re-normalise stored observations without re-fetching from the source. Raw values are retained on the observation for that purpose.

**NR-7 No new outbound calls.** Normalisation uses fields the sources already return plus local data. Where §7.2 adds fields to collect (SCCM OS, MAC, IP; Intune OS), they follow the existing connector policies.

### 18.5 Writers and boundaries

- A single `AssetNormalizationService` (and its helpers) is the only writer of normalised observation values. Connectors call it after fetching and before any upsert.
- Connectors keep writing their own `assets` rows as today; they no longer perform their own hostname, OS, environment or criticality cleaning.
- A writer-control test (like `OwnershipWriterControlTest`) fails the build if connector code parses hostnames, versions or vendors itself.
- Outputs are tenant tables with `tenant_id`, FORCE RLS and `tenant_isolation`, created by a tenant migration, like §10.1.

### 18.6 Measuring normalisation rate and accuracy

Add counters per tenant, source and field, computed after each run and shown on the existing Operations → Quality view (extending `NormalizationQualityIssueBuilder`):

| Metric | Definition |
|---|---|
| Hostname usable rate | Observations with a usable short hostname or FQDN ÷ host observations |
| Identity-signal coverage | Share of host observations with at least one strong signal (instance ID, serial, BIOS UUID, MAC) |
| OS recognised rate | Observations with OS family + version ÷ host observations |
| Environment mapped rate | Observations mapped to the vocabulary (not UNKNOWN) |
| Criticality explicit rate | Observations with an explicit source criticality |
| Publisher mapped rate | Software rows whose publisher is not `unknown` and is in the alias set or matched by suffix rules |
| Product resolved rate | Software rows with product not `unknown` |
| Version parsed rate | Software rows with a parsed version (existing missing-version issue feeds this) |
| Ecosystem/CPE resolved rate | Software rows with a real purl type or at least one CPE candidate |
| Override rate | Rows changed by manual override ÷ rows (a rising rate means rules are weak) |

Proposed targets, to be set from a baseline taken in Phase N0 (decision N-D1): publisher and product resolved ≥ 95% on a labelled sample of at least 1,000 software rows from two test tenants; version parsed ≥ 98% of rows that contain a version string; OS recognised ≥ 95% of hosts that report an OS; accuracy ≥ 99% on the labelled sample for publisher, product and version.

### 18.7 Rollout

| Phase | Content | Exit criteria |
|---|---|---|
| N0. Baseline | Add the §18.6 metrics (read-only) on the current code; label a sample | Baseline rates recorded per source; target values agreed |
| N1. Hostname and identifier | N1–N6: shared normalizer, canonicalisers, exclusion data; connectors switched; D1–D7 closed | Regression test per defect; hostname usable rate not lower than N0 |
| N2. Host attributes | N7–N11: OS record, environment and criticality mapping, no default overwrite, state, column mapping | OS recognised and environment mapped rates at target on test tenants |
| N3. Software | N12–N14, N19: publisher/product/version rules and data files, trace output | Labelled-sample accuracy and rates at target |
| N4. Ecosystem and CPE | N15–N18: purl types, CPE candidates, CPE and purl parser fixes | Round-trip tests; correlation counts compared before/after on test tenants |

Each phase is a separate PR with its own tests. Phase N1 should land before dedup Phase 1, because the observation table stores normalised values.

### 18.8 Testing

- **Unit:** one table-driven test per normaliser (hostnames incl. IPs, instance IDs, `DOMAIN\`, AWS suffixes, pseudo-TLDs; serial/MAC/UUID/IP canonical forms; environment and criticality mappings; versions incl. `1.0.0-rc1`, `2.4.1p2`, `8u352`, `2.4.37-1ubuntu1`; publisher suffixes; purl for golang, pypi and scoped npm with raw and encoded `@`; CPE with `-`, `*`, and escaped `\:`).
- **Regression:** each of N1–N19 gets a test that fails on the current code and passes after the fix (project rule for bug fixes).
- **Negative:** products that must stay distinct (`SQL Server Standard` vs `Enterprise`, `Python 3.11 Documentation` vs `Core Interpreter` if edition/component is retained) and values that must not be treated as hostnames (`10.0.0.5`, `i-0abc…`, `localhost`).
- **Connector fixtures:** one fixture per source (ServiceNow, SCCM, AWS, GCP, patch tools, CSV) that checks the full normalised record, using mocked APIs as the project requires.
- **Writer-control test:** no connector code parses hostnames, versions or vendors outside the normalisation services.
- **Metrics:** an IT that ingests a known fixture and asserts each §18.6 rate.

### 18.9 Decisions required

| # | Decision | Options | Recommendation |
|---|---|---|---|
| N-D1 | Accuracy and rate targets | Use §18.6 values, or set them after the N0 baseline | After N0 |
| N-D2 | Store OS on `assets` or only on the observation | (a) observation + canonical attribute; (b) also denormalised columns on `assets` | (a), with a read-model for the host list |
| N-D3 | Tenant-editable rule data (aliases, synonyms, mappings) | None / additive only | Additive only, like D-6 |
| N-D4 | Keep edition and architecture as part of the product identity or as separate attributes | Part of identity / separate attributes | Separate attributes; identity key stays `publisher:product` |
| N-D5 | Source of CPE candidates for host software (N16) | NVD CPE dictionary lookup, tenant-curated mappings, both | Both, with review for low confidence |
| N-D6 | Re-normalise stored data on rule change | Automatic nightly / on demand | On demand with a dry-run report first |

### 18.10 Not reviewed

This review did not cover: AWS, GCP and Azure cloud attribute normalisation (region, zone, account, tags) beyond the identifier forms in §2.1; SBOM/BOM parser normalisation (`SbomParserService`, `BomIngestionOrchestrator`); AI artifact attribute normalisation; and the Intune, BigFix and Tanium device mappers. They should be read before Phase N2.

