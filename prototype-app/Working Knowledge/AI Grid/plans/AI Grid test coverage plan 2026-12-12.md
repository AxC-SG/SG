# AI Grid test coverage plan (December 12, 2026)

A separate effort from PR #183. Measured on `feat/ai-vulnerability-osv-malicious` (unit tests only, `mvn clean verify`).

## Where coverage stands

| Area | Lines | Branches |
|---|---|---|
| Frontend AI Grid (`features/ai-security`, `pages/Ai*`, platform AI policy pages) | 79.9% | 71.6% |
| Whole frontend | 65.5% | 55.5% |
| Backend `aisecurity` (572 classes, about 15,700 lines) | 25.6% | 23.2% |
| Whole backend | 35.6% | 28.5% |

Backend by package: `service` 17.0%, `azure` 44.8%, `aws` 40.6%, `controller` 15.1%, `copilot` 21.9%, `policy` 66.5%.

Largest uncovered live classes (unit-only numbers):

| Class | Lines | Covered |
|---|---|---|
| `AiSecurityApiService` | 868 | 4% |
| `AiGridValidationGovernanceService` | 709 | 3% |
| `AiGridAssessmentService` | 606 | 6% |
| `AiGridExposureService` | 547 | 0% |
| `AiGridApiService` | 320 | 5% |
| `AiGridSystemService` | 232 | 0% |
| `AiSecurityObservationService` | 266 | 14% |
| `AiSecurityAzureCredentialService` | 195 | 0% |
| `AwsBedrockDiscoveryService` | 1,421 | 32% |
| `AzureAiDiscoveryService` | 950 | 42% |

Deferred runtime code with near-zero coverage: `AiGridRuntimeEvaluationService` (481 lines), `AiAgentExecutionIngestionService` (248), `AiGridRetentionService` (196).

## Why the backend number is not the real number

- The JaCoCo report counts Surefire only. AI Grid has 23 Postgres integration test suites (Failsafe) and most of the module is JdbcTemplate SQL, so its real behaviour is exercised there, uncounted.
- Part of the uncovered code is deliberately inert: runtime collection and evaluation are blocked by `AiRuntimeScope`.

## Plan

1. **Measure honestly.** Add a JaCoCo `report-aggregate`-style merge of the Surefire and Failsafe execution data for the `postgres-it` profile, and publish per-package numbers for `aisecurity`. No floor change yet. Done when one report shows unit + IT coverage per class.
2. **Decide the runtime scope.** Either exclude the deferred runtime classes from the AI Grid figure (documented, with the reason) or keep them in. Needs the owner's choice.
3. **Close the live gaps, highest risk first**, using whichever test level matches the code:
   - `AiGridExposureService`, `AiGridAssessmentService`, `AiGridSystemService`: Postgres ITs on fixture snapshots (exposure path admission and demotion, assessment state derivation, system grouping).
   - `AiSecurityApiService`, `AiGridApiService`: controller ITs for the read endpoints (happy path, entitlement-off, wrong role), per the repo rule for endpoints.
   - `AiGridValidationGovernanceService`: IT for the governance transitions.
   - `AiSecurityAzureCredentialService`, `AiSecurityObservationService`: unit tests for credential expiry and observation normalisation (the lowercase Azure resource ID rule).
   - Bedrock and Azure discovery: unit tests on recorded API responses for the uncovered branches (pagination, throttling, partial scopes).
4. **Ratchet.** Raise the backend JaCoCo floor (and an `aisecurity` package rule, if the merged report supports it) to the new measured values. Floors only move up.

## Done when

- Merged unit + IT coverage is reported for `aisecurity`.
- Every live class listed above reaches at least the backend average, or has a recorded reason.
- The floor is raised in the same PR.

## Out of scope

New AI Grid features, rule changes, runtime enablement.
