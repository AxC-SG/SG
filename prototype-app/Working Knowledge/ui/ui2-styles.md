# UI 2 styles and browser gates

Updated November 28, 2026. UI 2.0 is the only application presentation. New development follows [the UI development standard](ui-development-standard.md), including approval for changes to shared patterns. The UI 2.0 code migration is complete; its historical qualification records do not certify the current branch tip.

## Stylesheet ownership and order

`src/main.tsx` imports `src/styles/index.css` once. Pages and components do not import application CSS. The exact order is:

```text
styles/index.css
  existing public Google Fonts import
  public-tokens.css
  public-before.css
  public.css
  public-after.css
  ui2/index.css
    tokens.css
    app-base.css
    shell.css
    primitives.css
    experience-base.css
    inventory-base.css
    findings-base.css
    cve-base.css
    governance-base.css
    connect-base.css
    findings.css
    cve.css
    inventory.css
    governance.css
    connect.css
    experience.css
    fix-intelligence.css
    tables.css
    @xyflow/react/dist/style.css
```

| Owner | Responsibility and scope |
|---|---|
| `public-tokens.css`, `public-before.css`, `public-after.css` | Public defaults scoped outside `data-ui='2'`, retaining the shared defaults' original cascade positions. Public body/shell light palettes remain explicit even with a saved dark theme. |
| `public.css` | Public marketing/blog/demo markup, including markup reused by auth entry pages; it is not uniformly route-prefixed. Its shared auth defaults are adapted within the app scope in `ui2/app-base.css`. Do not treat it as a new app component library. |
| `ui2/tokens.css` | Canonical `--dp-*` light/dark tokens on `html[data-ui='2']`, including reduced-motion durations |
| `ui2/app-base.css` | Shared app layout/reset and controls behind zero-weight `:where(html[data-ui='2'])`; includes scoped auth-entry adaptations |
| `ui2/shell.css`, `primitives.css` | Shared shell, buttons, forms, cards, feedback, badges, overlays and keyboard focus behind the app boundary |
| `ui2/*-base.css` | Family-owned shared defaults behind the zero-weight app boundary, preserving existing specificity and cross-family consumers |
| `ui2/findings.css` | Vulnerability/AI Findings, detail and exposure presentation |
| `ui2/cve.css` | Intelligence, assessment/workbench, assets and software presentation |
| `ui2/inventory.css` | Inventory, lifecycle, quality, AI asset/declared-resource and relationship presentation |
| `ui2/governance.css` | Tenant/platform policies, administration and platform console presentation |
| `ui2/connect.css` | Connector catalog/forms, runs and configuration presentation |
| `ui2/experience.css` | Dashboards, campaigns, operations and auth-entry presentation |
| `ui2/fix-intelligence.css` | Fix Intelligence list/detail/forms and embedded Remediation options panels, anchored on `.ui2-fix-family` |
| `ui2/tables.css` | Eager shared table and column controls; follows family presentation |
| XYFlow vendor CSS | Unmodified package styles, explicitly imported last; preserve graph checks when changing precedence |

`ui2/scope.test.ts` checks application scoping, family ownership, eager imports, public token isolation, retired files/aliases, semantic colors and focus rules. It does not replace browser tests of the cascade.

## Route and theme boundary

`src/lib/presentationBoundary.ts` applies `data-ui="2"` outside `/demo` and its descendants on initial load. `src/app/PresentationBoundary.tsx` reapplies it before paint on client links and browser Back/Forward. Login, setup and invitation routes retain UI 2.0. This is a presentation boundary, not an authorization or feature flag.

`AppShell` in `App.tsx` owns the mounted app theme, persists `scoutai-theme` and defaults to dark without a valid preference. The initial boundary restores a saved light/dark choice without overwriting an existing root theme. Keep the public light canvas/local palette intentional; shared auth markup must remain readable in both app themes.

The version switch, `VITE_UI_VERSION`, `uiVersion.ts`, `legacy-bridge.css`, compatibility aliases and legacy page stylesheet imports are removed. Do not reintroduce them for new development.

## Tokens and fonts

Use canonical `--dp-*` tokens in new app rules and extend their definitions centrally when necessary. Colors, semantic tones, spacing, radius, shadows, typography, controls and durations should follow the shared scale. Existing inherited literal geometry and component-owned dynamic variables are not a second token API. No app compatibility aliases remain; public-scoped old variables still serve the public site.

The app declares Inter/system and JetBrains Mono/monospace stacks in `tokens.css`; those declarations do not bundle font files. The root entry retains the original public Google Fonts import for Space Grotesk/IBM Plex Sans. Fixture browser runs answer that request from pinned `@fontsource` dev packages. Production font availability depends on the deployed CSP, so do not add a remote app font dependency or assume fixture fonts prove production font delivery.

## Browser gates

Run commands from `prototype-app/frontend` after `npm ci`. All current candidate checks run UI 2 only; legacy baselines remain historical. Build the current source with `e2e:build` before journeys, visual, affected or sweep runs.

| Command | Purpose |
|---|---|
| `npm run lint`, `npm run typecheck`, `npm run build`, `npm run test:coverage` | Frontend quality gates; build includes the production credential/bundle guard |
| `npm run e2e:build` | Build `e2e/.artifacts/ui2` and verify direct/link/history/public-style presentation boundaries |
| `npm run e2e:journeys` | Six fixture-backed family journeys; any new failed check causes failure |
| `npm run e2e:visual` | Screenshots against `e2e/visual-baselines/ui2/` in both themes |
| `node e2e/select-affected.mjs --base <git-ref>` | Map presentation changes to routes; outputs a route list, `NONE`, or `FULL_SWEEP` |
| `npm run e2e:affected -- --routes /findings,/login` | Selected routes at 390/1280px, both themes, visual and axe comparison |
| `npm run e2e:sweep -- --widths 390,768,1280,1440` | Four-width route sweeps and representative axe audit/comparison in both themes |
| `npm run e2e:update` | Rewrites UI 2 visual, journey and axe baselines after producing visual differences; inspect all changed evidence before accepting |
| `npm run e2e:live -- --base <local-frontend-url> --out <scratch-dir>` | Real-backend journeys using `LIVE_CREDENTIALS` and optional `LIVE_PLATFORM_CREDENTIALS` JSON files outside the repo; approved disposable data required |

Visual/affected/update runs require `mcr.microsoft.com/playwright:v1.63.0-noble`, matching exact-pinned `@playwright/test` 1.63.0. `E2E_PLAYWRIGHT_IMAGE` must name the image and the runner checks `/ms-playwright`; setting the variable alone is insufficient. Keep screenshot tolerance (`maxDiffPixelRatio: 0.001`), assertions and coverage floors. No baseline refresh solely to turn an unexplained failure green.

Fixtures use fixed time, locale `en-US`, timezone `UTC`, reduced motion and blocked nonlocal requests; they reject unexpected API requests. Axe comparisons key violations by route/theme/rule/element. Existing baselines can contain known failures: a passing comparison means no new regression relative to that baseline, not zero accessibility defects. Missing data/accounts remain pending scenarios, never passes.

Accessible control names must include their visible text. The account menu includes the workspace and role, exposure funnel stages include the count and supporting metric, and policy links retain the visible “Open policy” wording before the policy name. Axe-core 4.14 checks these through `label-content-name-mismatch`; run `npm run e2e:sweep -- --checks accessibility --widths 390,768,1280,1440` to compare both themes against the reviewed baseline.

`.github/workflows/quality.yml` runs the quality gates and fixture journeys on PRs; `frontend-e2e-sweep.yml` runs the scheduled/on-demand full sweep and visual checks. Locally, unknown presentation files make `select-affected.mjs` return `FULL_SWEEP`, never zero routes. Add new routes and presentation ownership to `e2e/routes.mjs` and `affected-routes.json` with the screen. Live journeys are separate from default CI.

## UI 1 retirement

UI 1 is retired. Its frozen build, the previous-source archive, their manifests, the archive verifier and the rollback rehearsal tool were removed on November 28, 2026; git history keeps them. There is no UI 1 rollback path: do not rebuild UI 1 from history or reintroduce a version switch. To undo a UI 2 change, ship a fix or redeploy an earlier UI 2 frontend build under the normal release authorization.
