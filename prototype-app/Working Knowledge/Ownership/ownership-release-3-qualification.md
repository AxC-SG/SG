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

- **PREREQUISITE (OPEN): do not accept AI_GRID go on any tenant until F1 (AI read wave) lands; until then AI list, action
  queue, coverage and R2 certification read legacy owner columns.** Once the legacy writes stop, `owner_name` freezes,
  new artifacts read null and new findings get a null `owner_group`. F1 removes this item.

### Switch

DARK to CANONICAL needs the `reportHash` of a passing report. On go, the subjects holding `AI_GRID` claims are queued
for re-resolution, so claims published while dark start counting. After go the rollback window is closed.
