# CBOM and PQC Policies module — plan (draft, December 21, 2026)

Scratch plan. Not linked from product docs.

## Goal
Move the "CBOM governance" tab out of Connectors → BOM Management into its own sidebar module, **CBOM and PQC Policies**, placed directly below **Policies** in the Governance group. Mocks: `cbom-pqc-policies-mockups.html`.

## Today
- `BomManagementPage.tsx` renders section `cbom-governance` (tab "CBOM governance"): rule-package summary, `CbomSuppressionSettingsPanel`, `CbomRulesPanel`, `PolicyProfilePanel`, `LibraryOverridesPanel`, `CbomGatePoliciesPanel`. It also loads `cbomRuleConfigurationQuery`.
- The CI/CD tab has a hint pointing to "CBOM governance → CI gate policies".
- Sidebar: `App.tsx` ~L1161 `governance` group → `Policies` (`/policies`, AI policies). It only shows when `aiSecurityEnabled`, so the new item must not reuse that gate.
- Routes: `app/routes.ts` (AppTab union, `pathForTab`, `routeTitleForPath`, path→tab).

## Target
New tab `cbom-policies`, path `/cbom-policies`, title "CBOM and PQC Policies", sidebar item below Policies (icon: ShieldCheck variant / Lock), no children in the nav; sections are in-page tabs.

Page layout (see mocks): header, rule-package strip, then segmented sections:
1. **Rules & package**: rule package summary, `CbomRulesPanel`.
2. **PQC profile & libraries**: `PolicyProfilePanel` (NIST IR 8547 profile), `LibraryOverridesPanel`.
3. **CI gate policies**: `CbomGatePoliciesPanel`.
4. **Suppression & exceptions**: `CbomSuppressionSettingsPanel`.

The panels are moved unchanged. Only the host page is new, so no backend or API changes and no migration.

## Steps
1. `routes.ts`: add `'cbom-policies'` to AppTab, `pathForTab`, path→tab (`/cbom-policies`), title, plus tests in `routes.test.ts`.
2. New `pages/CbomPoliciesPage.tsx` (lazy-loaded in `App.tsx`) hosting the four sections, with the rule-package query moved from `BomManagementPage`.
3. `App.tsx`: route, `visiblePrimaryNavTabs` entry for tenant admins (and read-only for analysts/viewers), nav item below Policies, add to `tenantScopedTabs`.
4. `BomManagementPage.tsx`: remove the `cbom-governance` section, its tab, the query, and unused imports. Reword the CI/CD hint to "CBOM and PQC Policies → CI gate policies". Redirect nothing (no customers yet).
5. Tests: move the governance expectations from `BomManagementPage.test.tsx` into a new `CbomPoliciesPage.test.tsx`; nav test for the new item; e2e/doc grep for "CBOM governance".
6. Docs: `CLAUDE.md` / `frontend/CLAUDE.md` navigation mentions, if any.

## Decisions needed
1. **Who sees it?** Proposal: edit for `TENANT_ADMIN`; read-only for security analysts and viewers (panels already take `canManage`-style props or are admin-only; check each).
2. **Entitlement:** show whenever the tenant has CBOM data/entitlement, independent of `ai.security`. Confirm the entitlement key.
3. **Nav label:** "CBOM and PQC Policies" is long for the sidebar; fallback "CBOM & PQC Policies".
4. **Section split:** four tabs as mocked, or one scrolling page as today.

## Out of scope
Backend changes, new policy types, moving the Crypto remediation / Portfolio tabs.
