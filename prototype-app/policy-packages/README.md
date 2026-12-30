# AI policy packages

Every AI policy is a versioned JSON package in `agcf/<policy ID>/<version>.json`. `agcf/catalog.json` lists each version with its status, severity and reason code. The build turns both into `backend/src/main/resources/ai-grid/policy-catalog.json`, and the backend loads that file when a worker starts.

## The flow

1. **Write it.** Add the package file and a `catalog.json` entry with `"status": "draft"`, then run `node scripts/compile-ai-policy-catalog.mjs --write`. It records the file's digest and rebuilds the catalog.
2. **Test it.** Drafts run only where `APP_AI_GRID_INCLUDE_DRAFT_POLICIES` is on: today the lab. Add `<version>.cases.json` beside the package (below).
3. **Release it.** Change the status to `"released"` in a pull request, run the script again and deploy. The policy goes live for every tenant; the backend checks each tenant's latest scan with it and creates the findings.
4. **Change it.** A listed package never changes. Add a new version instead; the highest released version is live and the older ones stay in the version history. An optional `releaseNotes` text in the `catalog.json` entry is shown there.
5. **Withdraw it.** Change the status of its newest version to `"retired"`. The policy stops for every tenant and its findings close. To go back to earlier logic instead, add a new version that contains it.

A platform owner can pause a live policy for every tenant at once, without a deployment (Platform → Policy Distribution). A tenant admin can turn a policy off for their own workspace. Both defer its open findings, and turning it on again restores exactly those.

## Test cases

`<version>.cases.json` holds the facts of one resource and the decision the policy must make:

```json
{ "cases": [
  { "name": "Outbound access has no credentials", "facts": { "mcp.outbound_auth_configured": false }, "expect": "FAIL" },
  { "name": "Outbound access uses credentials", "facts": { "mcp.outbound_auth_configured": true }, "expect": "PASS" },
  { "name": "The setting was not collected", "facts": {}, "expect": "NO_DECISION" }
] }
```

A case may also set:

- `parameters`: the tenant's settings. Write a list the way the settings page saves it: `"one, two"`.
- `nativeKind`: the kind of resource. A policy that covers several kinds needs it when it has `coveredBy` or a per-kind `onlyWithFact`.
- `asOf`: the time of the check, for a policy that compares dates.

`expect` may also be `NOT_APPLICABLE`: the resource is outside the policy, or another policy already reports the problem (the runner assumes that policy is on). A fact the policy does not read, or a value of the wrong type, fails the test, so a misspelled name cannot pass as "not collected".

`AiPolicyCasesTest` runs every case through the real predicate engine, and the catalog check refuses to release a version without at least one `FAIL`, one `PASS` and one `NO_DECISION` case. The case runner covers policies that read one resource's own facts. A policy that follows relationships (attack paths, `requiredRelationships`, `onlyWhenUsersReach`) is refused by the runner, so it cannot be released until its cases can be run; test it with a Postgres integration test.

## What the build checks

`node scripts/compile-ai-policy-catalog.mjs` runs in CI and fails when a package is incomplete, changed after it was listed, missing from `catalog.json`, or when the generated catalog is stale. On a pull request it also fails when a version that `main` lists was removed or changed. When the backend loads the catalog it validates every predicate and fact, and refuses the whole file on any error, keeping the catalog it already has.

`AGCF-RT-*` packages describe runtime policies. Runtime evidence is out of scope, so they are not in the catalog. Policies no collector could feed were deleted in platform V42; `docs/business-logic-guide.md` ("Missing connector evidence") lists them.
