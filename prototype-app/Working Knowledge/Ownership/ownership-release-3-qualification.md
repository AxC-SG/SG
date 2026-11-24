# Ownership Release 3 qualification

D5 adds its own sections to this file. Each section is self-contained.

## AI Grid (E4)

Domain `AI_GRID` is switchable per tenant. A tenant stays LEGACY until an admin starts dark qualification and accepts
the report. Nothing here changes a tenant that has not been switched.

### Gates (each must read 0)

| Check | Meaning |
| --- | --- |
| `coreNotCanonical` | CORE is not yet CANONICAL. |
| `unregisteredAiSubjects` | Active AI artifacts and ACTIVE AI systems with no ownership subject. |
| `aiLinkBacklog` | AI_POSTURE and AI_EXPOSURE findings still waiting for a subject link. Findings whose targets resolve to different owners are conflicts, reported as evidence, not counted here. |
| `recentAiProducerAnomalyHolds` | PRODUCER_ANOMALY items for `AI_GRID` seen in the last 24 hours, open or closed. |
| generic gates | The same gates as CORE and CLOUD_BOM, including `openProducerAnomalies`. |

### Evidence (reported with the hash, not gates)

- `evidence.aiUnregisteredSubjects`, `evidence.aiLinkBacklogFindings`
- `evidence.aiCompareMismatches`: active artifacts whose legacy `owner_name` differs from the effective team name
  (alias-aware). The qualification comparison is this artifact comparison, not the asset one.
- `evidence.linkConflictFindings` (from E2): AI findings with several targets of different owners. Reported, does not
  block.

### OPEN items (cannot be measured locally)

- **AI_GRID canary tolerance for `evidence.aiCompareMismatches`: OPEN.** No number is set. The mismatch count is
  reported and gates nothing until the canary fixes a tolerance (phase-0C §2).
- **Live numbers: OPEN.** Backlog, mismatch and conflict counts on a real tenant are not measured yet.

- **Prerequisite (RESOLVED by F1): the AI read wave.** AI lists and details, the action queue, coverage OWNER, the system
  finding rows, the run metrics and the R2 `OWNER_AND_SLA_ROUTING` gate read the canonical team and status through
  `OwnershipReadAdapter` when `app.ownership.read-waves.ai` includes the tenant (or `*`) and AI_GRID is CANONICAL. With the
  wave empty, or the domain LEGACY or DARK, every reader keeps the legacy `owner_name` and `owner_group` text, so emptying
  the wave is the rollback. Enable the wave for a tenant together with go, because once the legacy writes stop
  `owner_name` freezes and new findings get a null `owner_group`. During the 24-hour wave observation watch the counter
  `ownership.ai.read.legacy_label_mismatch` (tag `tenant`): it counts artifact reads whose legacy owner label differs from
  the canonical team.

### Switch

DARK to CANONICAL needs the `reportHash` of a passing report. On go, the subjects holding `AI_GRID` claims are queued
for re-resolution, so claims published while dark start counting. After go the rollback window is closed.
