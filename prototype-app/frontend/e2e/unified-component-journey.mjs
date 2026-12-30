// Synthetic read-only checks; all API traffic is handled by fixtures.
import { chromium, expect } from '@playwright/test';
import { newContext } from './browser.mjs';
import { routeFixtures } from './fixtures.mjs';
const base = process.env.E2E_BASE_URL ?? 'http://127.0.0.1:5173';
function component(componentId, packageName, version, assetId, assetName, directDependencyKeys = []) {
  return { componentId, packageName, version, purl: `pkg:npm/${packageName}@${version}`, ecosystem: 'npm', license: 'MIT', assetId, assetName,
    bomTypes: ['SBOM'], bomEvidenceState: 'SUPPORTED', isEol: false, eolDate: null,
    criticalCveCount: 0, highCveCount: 0, mediumCveCount: 0, lowCveCount: 0, totalCveCount: 0, correlationState: 'NO_MATCH', riskLevel: 'NONE',
    findingCount: 0, criticalFindingCount: 0, highFindingCount: 0, directDependencyKeys,
    packageGroup: null, scope: null, normalizedName: null, eolSlug: null, eolCycle: null, eolSupportEndDate: null, supportPhase: null, eolCheckedAt: null,
    ingestedAt: '2026-12-01T00:00:00Z', lastObservedAt: '2026-12-01T00:00:00Z', assetIdentifier: assetId, assetType: 'APPLICATION', cves: [], eolReleases: [] };
}
const components = [component('acorn-a', 'acorn', '8.16.0', 'app-a', 'Kanra', ['pkg:npm/child@1']), component('acorn-b', 'acorn', '8.19.0', 'app-b', 'Scoutgrid'), component('child-a', 'child', '1', 'app-a', 'Kanra')];
const browser = await chromium.launch({ headless: true, channel: process.env.PLAYWRIGHT_CHANNEL });
try {
  const context = await newContext(browser, { viewport: { width: 1536, height: 1050 } });
  await routeFixtures(context);
  await context.route('**/api/bom/components**', route => {
    const path = new URL(route.request().url()).pathname;
    const data = path === '/api/bom/components' ? components : path.endsWith('/findings') ? [] : components.find(item => item.componentId === path.split('/')[4]) ?? {};
    return route.fulfill({ json: data });
  });
  await context.route('**/api/package-intelligence/**', route => {
    const id = new URL(route.request().url()).pathname.split('/').pop();
    const item = components.find(component => component.componentId === id);
    return route.fulfill({ json: item ? [{ componentId: id, purl: item.purl, state: 'PUBLISHED', reason: '', snapshotId: `snapshot-${id}`, checkedAt: null,
      evidence: { version: { advisoryKeys: [{ id: id === 'acorn-a' ? 'GHSA-aaaa-bbbb-cccc' : 'CVE-2026-1234' }], isDeprecated: id === 'acorn-a', deprecatedReason: 'Use a maintained release.', attestations: [{ type: 'build', verified: true }] },
        project: { projectKey: { id: 'github.com/example/acorn' }, scorecard: { date: '2026-12-01', checks: [{ name: 'Code-Review', score: 2 }] } },
        upgradeCandidates: [{ versionKey: { system: 'NPM', name: 'acorn', version: '9.0.0' } }] } }] : [] });
  });
  const findingRequests=[];
  const previewRequests=[];
  await context.route('**/api/bom/component-findings**', route => {
    const preview = route.request().url().endsWith('/preview');
    if (!preview) findingRequests.push(route.request().postDataJSON());
    else previewRequests.push(route.request().postDataJSON());
    const skipped={ applicationId:'app-b',applicationName:'Scoutgrid',observedVersions:['8.19.0'],affectedVersions:[],cves:[],exposureCount:0,existingFindingId:null,skippedReason:'No applicable vulnerability exposures' };
    return route.fulfill({ json: preview ? { packageName:'acorn',findingCount:1,exposureCount:1,applications:[{applicationId:'app-a',applicationName:'Kanra',observedVersions:['8.16.0'],affectedVersions:['8.16.0'],cves:['CVE-2026-1234'],exposureCount:1,existingFindingId:null,skippedReason:null},...(route.request().postDataJSON().componentIds.includes('acorn-b') ? [skipped] : [])] } : {createdCount:1,updatedCount:0,reopenedCount:0,findingIds:['group-1'],skippedApplications:[skipped]} });
  });
  const page = await context.newPage();
  const browserErrors = [];
  page.on('pageerror', error => browserErrors.push(error.message));
  page.on('console', message => { if (message.type() === 'error') browserErrors.push(message.text()); });
  await page.goto(`${base}/inventory/bom-components?tab=components`, { waitUntil: 'networkidle' });
  await page.getByRole('button', { name: 'acorn', exact: true }).click();
  await expect(page.getByRole('combobox', { name: 'Version filter', exact: true })).toHaveValue('');
  await expect(page.getByRole('region', { name: 'Component details', exact: true }).getByText('8.16.0, 8.19.0')).toBeVisible();
  await expect(page.getByRole('button', { name: 'Applications (2)' })).toBeVisible();
  await expect(page.getByRole('switch', { name: 'List view' })).toBeVisible();
  const attention = page.getByRole('region', { name: 'Needs Attention', exact: true });
  const remediation = page.getByRole('region', { name: 'Remediation recommendation', exact: true });
  await expect(attention.getByText('Repository security gaps', { exact: true })).toBeVisible();
  const advisories = attention.locator('.cvd2-wf-card').filter({ hasText: 'Review upstream advisories' });
  await expect(advisories).toHaveCount(1);
  await expect(advisories.getByRole('link')).toHaveCount(2);
  await expect(advisories.getByText(/Affected versions:/)).toHaveCount(0);
  await expect(remediation.getByRole('link', { name: 'Investigate acorn@9.0.0' })).toHaveCount(1);
  await expect(remediation.getByText(/Affected versions:/)).toHaveCount(0);
  await expect(attention.getByText(/Affected versions:/)).toHaveCount(0);
  await expect(page.getByRole('combobox', { name: 'Version evidence', exact: true })).toHaveCount(0);
  await page.getByText('Additional details', { exact: true }).click();
  const additional = page.getByLabel('Additional details', { exact: true });
  await expect(additional.getByText('snapshot-acorn-a', { exact: true })).toBeVisible();
  await expect(additional.getByText('snapshot-acorn-b', { exact: true })).toBeVisible();
  await expect(additional.getByText(/^Versions:/)).toHaveCount(0);
  const evidenceRecords = additional.locator('.cvd2-wf-card').filter({ has: page.getByText('Evidence records', { exact: true }) });
  await expect(evidenceRecords).toHaveCount(1);
  await expect(evidenceRecords.getByRole('row')).toHaveCount(3);
  const repositories = additional.locator('.cvd2-wf-card').filter({ has: page.getByText('Repository & assessment', { exact: true }) });
  const provenance = additional.locator('.cvd2-wf-card').filter({ has: page.getByText('Build provenance', { exact: true }) });
  await expect(repositories).toHaveCount(1);
  await expect(provenance).toHaveCount(1);
  await expect(repositories.getByRole('row')).toHaveCount(2);
  await expect(provenance.getByRole('row')).toHaveCount(2);
  await page.getByText('Evaluate this component', { exact: true }).click();
  await page.getByRole('combobox', { name: 'Evaluation version', exact: true }).selectOption('acorn-b');
  await expect(additional.getByText('snapshot-acorn-a', { exact: true })).toBeVisible();
  await expect(additional.getByText('snapshot-acorn-b', { exact: true })).toBeVisible();
  await expect(page.getByRole('region', { name: 'Needs Attention', exact: true }).getByText('Replace deprecated versions', { exact: true })).toBeVisible();
  await expect(page.getByRole('region', { name: 'Remediation recommendation', exact: true }).getByRole('link', { name: 'Investigate acorn@9.0.0' })).toHaveCount(1);
  await page.screenshot({ path: '/tmp/unified-component-overview.png', fullPage: true });
  await page.getByRole('switch', { name: 'List view' }).click();
  await page.getByRole('button', { name: 'pkg:npm/child@1 · Kanra', exact: true }).click();
  await expect(page.getByRole('heading', { name: 'child', exact: true })).toBeVisible();
  await page.getByRole('button', { name: '← Back to previous component' }).click();
  await expect(page.getByRole('combobox', { name: 'Version filter', exact: true })).toHaveValue('');
  await expect(page.getByRole('switch', { name: 'List view' })).toHaveAttribute('aria-checked', 'true');
  await page.getByRole('button', { name: 'Applications (2)' }).click();
  await expect(page.getByRole('cell', { name: '8.16.0', exact: true })).toBeVisible();
  await expect(page.getByRole('cell', { name: '8.19.0', exact: true })).toBeVisible();
  await page.getByRole('combobox', { name: 'Version filter', exact: true }).selectOption('8.19.0');
  await expect(page.getByRole('cell', { name: '8.16.0', exact: true })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Applications (1)' })).toBeVisible();
  await page.screenshot({ path: '/tmp/unified-component-applications.png', fullPage: true });
  await page.getByRole('combobox', { name: 'Version filter', exact: true }).selectOption('');
  await page.getByRole('checkbox', {name:'Select Kanra 8.16.0'}).check();
  await page.getByRole('button', {name:'Create Findings for 1 app'}).click();
  const selectedVersionDialog=page.getByRole('dialog',{name:'Create Findings'});
  await expect(selectedVersionDialog.getByText('8.16.0',{exact:true})).toBeVisible();
  await expect(selectedVersionDialog.getByText('8.19.0',{exact:true})).toHaveCount(0);
  expect(previewRequests.at(-1).componentIds).toEqual(['acorn-a']);
  await selectedVersionDialog.getByRole('button',{name:'Close',exact:true}).last().click();
  await page.getByRole('checkbox', { name:'Select all application versions' }).check();
  await page.getByRole('button', { name:'Create Findings for 2 apps' }).click();
  const creation=page.getByRole('dialog', {name:'Create Findings'});
  await expect(creation.getByText('Skipped — No applicable vulnerability exposures')).toBeVisible();
  await expect(creation.getByRole('button', {name:'Create / update findings (1)'})).toBeEnabled();
  await page.screenshot({path:'/tmp/grouped-finding-dialog.png',fullPage:true});
  await creation.getByRole('button', {name:'Create / update findings (1)'}).click();
  await expect(creation).toHaveCount(0);
  expect(findingRequests).toHaveLength(1);
  expect(findingRequests[0].applicationIds).toEqual(['app-a','app-b']);
  expect(findingRequests[0].componentIds).toEqual(['acorn-a','acorn-b']);
  expect(browserErrors).toEqual([]);
  console.log('Unified component journey passed: all-version details and summaries, application mappings, dependency navigation, Back and scoped evaluation selection.');
} finally { await browser.close(); }
