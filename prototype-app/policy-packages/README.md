# AI policy packages

Policy definitions are reviewed as versioned JSON packages and imported through the platform-only `POST /api/platform/ai-grid/policies/imports` endpoint. A package is never edited after import: create a new semantic version instead.

Required fields mirror the governed catalog: identity, severity/workflow, applicability, evidence contract, bounded predicate, remediation, framework mappings, and a Git source reference. High and Critical packages additionally require answer-key and precision-review evidence before publication.

CI performs structural validation and fails when `agcf/phase-1-manifest.json` or its backend copy differs from what `scripts/compile-ai-grid-phase1.mjs` compiles from the packages. Platform import performs authoritative fact-registry and predicate validation; publication performs answer-key, independent-approval, and precision gates.

## Catalog

Every rule is listed in `agcf/phase-1-manifest.json` (compiled by `scripts/compile-ai-grid-phase1.mjs`) and has one `1.0.0` package named by category (`AGCF-AGT`, `-DAT`, `-GRD`, `-MCP`, `-MDL`, `-SVC`, `-XSP`). Paused rules ship as `VALIDATED`, unapproved and unavailable, so they can be previewed on test tenants. A paused rule may move only through the validation-governance flow: answer-key evidence, passing precision review, independent mapping review, approval, and a canary rollout before general availability. Rules that no collector could feed were deleted in platform V42; `docs/business-logic-guide.md` ("Missing connector evidence") lists them with the evidence each needs.
