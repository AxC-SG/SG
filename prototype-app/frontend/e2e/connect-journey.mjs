#!/usr/bin/env node
// UI 2.0 P6 — Connectors and configuration browser journey (plan "Minimum critical browser
// journeys" 6: supported provider form → validation → test/save → sync/run failure/retry →
// existing risk/SLA/ownership/suppression settings), plus contained-connector and platform
// vulnerability-intelligence checks.
//
// Runs the same deterministic journey against any build (legacy or UI 2.0) so behaviour can be
// compared, records request URLs and bodies to verify serialisation, and saves screenshots.
// Fixture-backed only: this is NOT authenticated staging evidence, and no write is persisted.
//
// Usage:
//   [CHROMIUM_PATH=<chromium>] \
//   node connect-journey.mjs --base http://127.0.0.1:5175 --out <dir> --label ui2 [--themes dark,light]
import { chromium } from '@playwright/test';
import { mkdirSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { newContext } from './browser.mjs';
import { unexpectedFailures } from './known-failures.mjs';
import { actor, failOnUnexpectedApi, routeFixtures } from './fixtures.mjs';
import { platformActor } from './governance-fixtures.mjs';
import {
  AWS_TARGET_FAILURE_MESSAGE,
  IDENTITY_SOURCES,
  IDENTITY_SOURCE_IDS,
  CORRELATION_DISABLED_SOURCES,
  FAILING_AWS_TARGET_ID,
  SERVICENOW_INVALID_BASE_URL,
  SERVICENOW_VALIDATION_FIELD_MESSAGE,
  SUPPRESSION_RULE_IDS,
  savedIdentitySource,
} from './connect-fixtures.mjs';
import { describeViolations, dialogKeyboard, newAxeViolations } from './journey-a11y.mjs';

const args = Object.fromEntries(
  process.argv.slice(2).reduce((pairs, value, index, all) => {
    if (value.startsWith('--')) pairs.push([value.slice(2), all[index + 1]]);
    return pairs;
  }, [])
);

const base = args.base ?? 'http://127.0.0.1:5175';
const out = args.out ?? 'screenshots';
const label = args.label ?? 'journey';
const themes = (args.themes ?? 'dark,light').split(',');
mkdirSync(out, { recursive: true });

const results = [];
function check(name, ok, detail = '') {
  results.push({ name, ok: Boolean(ok), detail: typeof detail === 'string' ? detail : JSON.stringify(detail) });
}

const browser = await chromium.launch(process.env.CHROMIUM_PATH ? { executablePath: process.env.CHROMIUM_PATH } : {});

async function newPage(theme, width, actorOverride = actor) {
  const context = await newContext(browser, { viewport: { width, height: 1000 } });
  await context.addInitScript((value) => localStorage.setItem('scoutai-theme', value), theme);
  const requests = [];
  await routeFixtures(context, {
    actorOverride,
    onRequest: (request) => requests.push({ url: request.url(), method: request.method(), body: request.postData() }),
  });
  const page = await context.newPage();
  const errors = [];
  page.on('pageerror', (error) => errors.push(error.message));
  return { context, page, requests, errors };
}

const apiPath = (url) => new URL(url).pathname.replace(/^\/api/, '');
const calls = (requests, pathname, method = 'GET') => requests.filter((request) => apiPath(request.url) === pathname && request.method === method);
const body = (request) => { try { return JSON.parse(request?.body ?? 'null'); } catch { return null; } };
const shot = async (page, name) => {
  await page.waitForTimeout(400);
  await page.screenshot({ path: path.join(out, `${label}_${name}.png`), fullPage: true });
};
const overflow = (page) => page.evaluate(() => document.documentElement.scrollWidth > window.innerWidth + 1);
const settle = (page) => page.waitForTimeout(500);
const here = (page) => { const url = new URL(page.url()); return url.pathname + url.search; };
const card = (page, name) => page.locator('.connect-source-card', { has: page.locator('.connect-source-name', { hasText: new RegExp(`^${name}$`) }) });

for (const theme of themes) {
  const tag = (name) => `${name}_${theme}`;

  const unconfiguredAws = await newPage(theme, 1440);
  await unconfiguredAws.context.route((url) => url.pathname === '/api/connectors/ai-security/aws',
    (route) => route.fulfill({ status: 200, contentType: 'application/json', body: 'null' }));
  await unconfiguredAws.page.goto(`${base}/connect?connectSource=ai-security-aws`, { waitUntil: 'networkidle' });
  await unconfiguredAws.page.getByRole('button', { name: 'Save connection' }).waitFor();
  await unconfiguredAws.page.locator('.ai-security-hero.connector .status-pill').filter({ hasText: /^Not configured$/ }).waitFor();
  check(tag('unconfigured AWS AI connector shows initial setup'),
    await unconfiguredAws.page.getByRole('button', { name: 'Save connection' }).isVisible()
    && await unconfiguredAws.page.locator('.ai-security-hero.connector .status-pill').textContent() === 'Not configured');
  check(tag('unconfigured AWS AI connector does not show a load error'),
    await unconfiguredAws.page.getByRole('alert').count() === 0 && unconfiguredAws.errors.length === 0);
  await unconfiguredAws.context.close();

  // ── Catalog: sections, health dots, accordion ──────────────────────────
  const tenant = await newPage(theme, 1440);
  const { page, requests, errors } = tenant;
  await page.goto(`${base}/connect`, { waitUntil: 'networkidle' });
  await page.locator('.connect-source-card').first().waitFor();
  await settle(page);
  check(tag('catalog renders 16 connector cards'), (await page.locator('.connect-source-card').count()) === 16, String(await page.locator('.connect-source-card').count()));
  const sections = (await page.locator('.connect-source-section-head h4').allTextContents()).join('|');
  check(tag('inventory, BOM, ticketing then patch sections'), sections === 'Inventory|BOM Management|Incident & Ticketing Tools|Patch Management', sections);
  const dot = (name) => card(page, name).locator('.connect-source-dot');
  // Health is named in visible text; the dot is decorative.
  const statusText = async (name) => (await card(page, name).locator('.connect-source-status').textContent()) ?? '';
  check(tag('ServiceNow status reports last sync'), /^Last sync · /.test(await statusText('ServiceNow')), await statusText('ServiceNow'));
  check(tag('SCCM status reports failure'), /^Last sync failed/.test(await statusText('SCCM\\/MECM')), await statusText('SCCM\\/MECM'));
  check(tag('Azure status reports paused for the pilot'), (await statusText('Azure')) === 'Paused for the pilot — read-only', await statusText('Azure'));
  check(tag('dot classes carry health'), (await dot('SCCM\\/MECM').getAttribute('class')).includes('connect-source-dot--fail')
    && (await dot('ServiceNow').getAttribute('class')).includes('connect-source-dot--ok'));
  const patchCards = page.locator('.connect-source-section', { has: page.locator('h4', { hasText: 'Patch Management' }) }).locator('.connect-source-card');
  check(tag('four patch-management cards'), (await patchCards.count()) === 4, String(await patchCards.count()));
  check(tag('vulnerability intelligence accordion expanded'), (await page.locator('.config-accordion-toggle').getAttribute('aria-expanded')) === 'true');
  const sourceSwitches = page.getByRole('switch');
  check(tag('9 tenant source switches'), (await sourceSwitches.count()) === 9, String(await sourceSwitches.count()));
  const disabledSources = await page.locator('button[role="switch"][aria-checked="false"]').count();
  check(tag('correlation-disabled sources render Disabled'), disabledSources === CORRELATION_DISABLED_SOURCES.length, String(disabledSources));
  await shot(page, tag('catalog'));

  requests.length = 0;
  await page.getByRole('switch', { name: 'NVD source' }).click();
  await settle(page);
  const nvdSave = calls(requests, '/connectors/vulnerability-sources/nvd', 'PUT').at(-1);
  check(tag('NVD switch sends enabledForCorrelation false'), nvdSave && body(nvdSave).enabledForCorrelation === false, nvdSave?.body);

  await page.locator('.config-accordion-toggle').click();
  check(tag('accordion collapses'), (await page.locator('.config-accordion-toggle').getAttribute('aria-expanded')) === 'false'
    && (await page.getByRole('switch').count()) === 0);
  await page.locator('.config-accordion-toggle').click();

  // ── ServiceNow: validation failure retains values, then save payload ─────
  await card(page, 'ServiceNow').click();
  await page.getByRole('button', { name: 'Save Connector' }).waitFor();
  check(tag('card opens ?connectSource=servicenow-cmdb'), here(page) === '/connect?connectSource=servicenow-cmdb', here(page));
  await shot(page, tag('servicenow'));
  const baseUrl = page.getByLabel(/ServiceNow Base URL/);
  await baseUrl.fill(SERVICENOW_INVALID_BASE_URL);
  requests.length = 0;
  await page.getByRole('button', { name: 'Save Connector' }).click();
  await page.locator('.notice.error').first().waitFor();
  const invalidSave = calls(requests, '/connectors/servicenow-cmdb', 'PUT').at(-1);
  check(tag('invalid save sends the typed baseUrl'), invalidSave && body(invalidSave).baseUrl === SERVICENOW_INVALID_BASE_URL, invalidSave?.body);
  check(tag('validation message shown'), (await page.locator('.notice.error').first().textContent()).includes(SERVICENOW_VALIDATION_FIELD_MESSAGE), await page.locator('.notice.error').first().textContent());
  check(tag('form keeps the rejected value'), (await baseUrl.inputValue()) === SERVICENOW_INVALID_BASE_URL);
  check(tag('save payload carries no blank secret'), invalidSave && !('credentialSecret' in (body(invalidSave) ?? {})), invalidSave?.body);
  await shot(page, tag('servicenow-validation'));
  await baseUrl.fill('https://cmdb.example.test');
  requests.length = 0;
  await page.getByRole('button', { name: 'Save Connector' }).click();
  await settle(page);
  const validSave = calls(requests, '/connectors/servicenow-cmdb', 'PUT').at(-1);
  check(tag('valid save succeeds without error'), validSave && (await page.locator('.notice.error').count()) === 0, validSave?.body);
  requests.length = 0;
  await page.getByRole('button', { name: 'Test Connection' }).click();
  await settle(page);
  check(tag('test connection posts'), calls(requests, '/connectors/servicenow-cmdb/test', 'POST').length === 1);
  await page.keyboard.press('Escape');
  await settle(page);
  check(tag('Escape returns to catalog'), here(page) === '/connect' && (await page.locator('.connect-source-card').count()) === 16, here(page));

  // ── AWS: multi-account target test failure ──────────────────────────────
  await page.goto(`${base}/connect?connectSource=aws-discovery`, { waitUntil: 'networkidle' });
  await page.getByRole('button', { name: 'Multi-Account' }).click();
  await settle(page);
  const sandboxRow = page.locator('tr', { hasText: '444455556666' });
  requests.length = 0;
  await sandboxRow.getByRole('button', { name: 'Test' }).click();
  await settle(page);
  check(tag('target test posts for the sandbox target'), calls(requests, `/connectors/aws-discovery/targets/${FAILING_AWS_TARGET_ID}/test`, 'POST').length === 1);
  check(tag('target failure message shown'), (await page.getByText(AWS_TARGET_FAILURE_MESSAGE).count()) > 0);
  await shot(page, tag('aws-targets'));

  // ── Contained and platform-owned connectors ────────────────────────────
  await page.goto(`${base}/connect?connectSource=sccm-cmdb`, { waitUntil: 'networkidle' });
  await page.getByRole('button', { name: 'Save Connector' }).first().waitFor({ timeout: 10000 }).catch(() => null);
  check(tag('SCCM is a live connector form'), (await page.getByRole('button', { name: 'Save Connector' }).count()) > 0
    && (await page.getByText('SCCM live JDBC is disabled for the assisted pilot.', { exact: false }).count()) === 0);
  await page.goto(`${base}/connect?connectSource=patch-sccm`, { waitUntil: 'networkidle' });
  await settle(page);
  check(tag('patch SCCM card opens its connector form'), here(page) === '/connect?connectSource=patch-sccm' && (await page.locator('.notice.error').count()) === 0, here(page));
  await shot(page, tag('patch-sccm'));
  await page.goto(`${base}/connect?connectSource=azure-discovery`, { waitUntil: 'networkidle' });
  check(tag('Azure is contained read-only'), await page.getByText('Disabled for the pilot. Existing inventory and saved settings are retained.').isVisible()
    && (await page.locator('.connector-page-back-row ~ *').getByRole('button', { name: /Save|Test|Sync|Run/ }).count()) === 0);
  await page.goto(`${base}/connect?connectSource=nvd-api`, { waitUntil: 'networkidle' });
  check(tag('tenant NVD feed stays platform-owned'), await page.getByText(/Central vulnerability repository feeds are platform-owned/).isVisible());
  await page.goto(`${base}/connect?connectSource=sccm-patch&keep=1`, { waitUntil: 'networkidle' });
  await settle(page);
  check(tag('retired patch connector id is dropped'), here(page) === '/connect?keep=1', here(page));

  // ── Run history ─────────────────────────────────────────────────────────
  await page.goto(`${base}/connect`, { waitUntil: 'networkidle' });
  await page.locator('.connect-filter-btn', { hasText: 'Run History' }).click();
  await page.getByText('Inventory Run Queue').waitFor();
  await settle(page);
  check(tag('run history route'), here(page) === '/connect/run-history', here(page));
  const runRows = await page.locator('.table-scroll tbody tr').count();
  check(tag('run queue lists runs and jobs'), runRows >= 10, String(runRows));
  check(tag('failed run status visible'), (await page.locator('.status-pill', { hasText: 'FAILED' }).count()) >= 2);
  requests.length = 0;
  await page.getByRole('button', { name: 'Refresh Queue' }).click();
  await settle(page);
  check(tag('refresh refetches runs'), calls(requests, '/sync-runs').length >= 1);
  await shot(page, tag('run-history'));

  // ── Configurations ──────────────────────────────────────────────────────
  await page.goto(`${base}/configurations/sla`, { waitUntil: 'networkidle' });
  await page.getByRole('group', { name: 'Critical Risk' }).waitFor();
  check(tag('SLA renders thresholds'), await page.getByText('Score ≥ 9 → Critical').isVisible());
  const thresholdInput = page.locator('.config-content input').first();
  await thresholdInput.fill('8.5');
  requests.length = 0;
  await page.locator('.config-content').getByRole('button', { name: 'Save' }).click();
  await settle(page);
  const policySave = calls(requests, '/risk-policy', 'POST').at(-1);
  check(tag('SLA save sends criticalThreshold 8.5'), policySave && body(policySave).criticalThreshold === 8.5, policySave?.body ?? requests.map((r) => `${r.method} ${apiPath(r.url)}`));
  await shot(page, tag('sla'));
  await page.goto(`${base}/configurations/ownership`, { waitUntil: 'networkidle' });
  await page.getByRole('group', { name: 'Ownership & Directory views' }).waitFor();
  check(tag('ownership hub shows canonical coverage'), await page.getByText('1,284').isVisible());
  await shot(page, tag('ownership-overview'));
  await page.getByRole('group', { name: 'Ownership & Directory views' }).getByRole('button', { name: 'Teams' }).click();
  await page.getByText('SN-PAYMENTS').waitFor();
  check(tag('ownership teams list 2 teams'), (await page.locator('.ownership-panel tbody tr').count()) === 2);
  await page.goto(`${base}/configurations/ownership?view=legacy`, { waitUntil: 'networkidle' });
  await page.getByText('Payments services').waitFor();
  check(tag('legacy view lists 3 rules'), (await page.locator('.config-content tbody tr').count()) === 3);
  await page.goto(`${base}/configurations/suppress`, { waitUntil: 'networkidle' });
  await page.getByText('Low severity on development assets').waitFor();
  check(tag('suppression lists 3 rules'), (await page.locator('.config-content tbody tr').count()) === 3);
  requests.length = 0;
  await page.locator('tr', { hasText: 'Low severity on development assets' }).getByRole('button', { name: 'Execute Now' }).click();
  await settle(page);
  check(tag('execute posts the approved rule'), calls(requests, `/suppression-rules/${SUPPRESSION_RULE_IDS[0]}/execute`, 'POST').length === 1);
  check(tag('in-review rule cannot execute'), await page.locator('tr', { hasText: 'Vendor-disputed CVE' }).getByRole('button', { name: 'Execute Now' }).isDisabled());
  await shot(page, tag('suppress'));
  await page.goto(`${base}/configurations/triage`, { waitUntil: 'networkidle' });
  await settle(page);
  await shot(page, tag('triage'));
  check(tag('no page errors on tenant journey'), errors.length === 0, errors);
  await tenant.context.close();

  // ── Release 3: configure a Microsoft Entra ID identity source ───────────
  {
    const sources = await newPage(theme, 1440);
    const sp = sources.page;
    // The list includes the source once it is saved, as the server would return it: no secret, DISABLED.
    let created = null;
    let saved = null;
    await sources.context.route((url) => url.pathname === '/api/ownership/identity-sources', (route) => {
      const request = route.request();
      if (request.method() === 'POST') {
        saved = JSON.parse(request.postData() ?? '{}');
        created = savedIdentitySource(saved);
        return route.fulfill({ json: created });
      }
      return route.fulfill({ json: created ? [...IDENTITY_SOURCES, created] : IDENTITY_SOURCES });
    });
    const secret = 'fixture-client-secret-value-0001';
    const directoryTenantId = '5d3c2b1a-9e8f-4a7b-8c6d-0e1f2a3b4c5d';
    const clientId = '0a1b2c3d-4e5f-4a6b-9c8d-7e6f5a4b3c2d';
    await sp.goto(`${base}/configurations/ownership?view=sources`, { waitUntil: 'networkidle' });
    await sp.getByText('Corporate ServiceNow').waitFor();
    const sourcesAxe = await newAxeViolations(sp, { route: '/configurations/ownership?view=sources', theme, width: 1440, include: '.ownership-panel' });
    check(tag('ownership sources panel has no new axe violations'), sourcesAxe.length === 0, describeViolations(sourcesAxe));
    const addOpener = sp.locator('.ownership-toolbar').getByRole('button', { name: 'Add source' });
    await addOpener.click();
    const addDialog = sp.getByRole('dialog', { name: /^Add .* source$/ });
    await addDialog.waitFor();
    const addKeys = await dialogKeyboard(sp, addDialog, { reach: ['Source type', 'Name', 'Cancel'], escape: { opener: addOpener } });
    check(tag('add source dialog is keyboard reachable and closes on Escape'), addKeys.ok, JSON.stringify(addKeys));
    await addOpener.click();
    await addDialog.getByLabel('Source type').selectOption({ label: 'Microsoft Entra ID' });
    await sp.getByRole('dialog', { name: 'Add Microsoft Entra ID source' }).waitFor();
    check(tag('Entra form asks for the app registration permissions'), await addDialog.getByText(/User\.Read\.All, Group\.Read\.All and GroupMember\.Read\.All/).isVisible());
    await addDialog.getByLabel('Name').fill('Contoso Entra ID');
    await addDialog.getByLabel('Directory (tenant) ID or domain').fill(directoryTenantId);
    await addDialog.getByLabel('Application (client) ID').fill(clientId);
    const submit = addDialog.locator('button[type="submit"]');
    check(tag('Entra source needs a client secret before saving'), await submit.isDisabled());
    const secretInput = addDialog.getByLabel('Client secret');
    await secretInput.fill(secret);
    check(tag('Entra client secret is masked and not autocompleted'), (await secretInput.getAttribute('type')) === 'password' && (await secretInput.getAttribute('autocomplete')) === 'new-password'
      && !(await addDialog.innerText()).includes(secret));
    const entraKeys = await dialogKeyboard(sp, addDialog, { reach: ['Directory (tenant) ID or domain', 'Application (client) ID', 'Client secret', 'Group scope', 'Add source'] });
    check(tag('Entra form fields and save are keyboard reachable'), entraKeys.ok, JSON.stringify(entraKeys));
    const addAxe = await newAxeViolations(sp, { route: '/configurations/ownership?view=sources', theme, width: 1440, include: '.ownership-dialog' });
    check(tag('add Entra source dialog has no new axe violations'), addAxe.length === 0, describeViolations(addAxe));
    await shot(sp, tag('ownership-add-entra-source'));
    sources.requests.length = 0;
    await submit.click();
    await addDialog.waitFor({ state: 'detached' });
    check(tag('Entra save sends the app registration and secret once'), saved?.kind === 'ENTRA' && saved.displayName === 'Contoso Entra ID'
      && saved.directoryTenantId === directoryTenantId && saved.clientId === clientId && saved.clientSecret === secret
      && Array.isArray(saved.groupIds) && saved.groupIds.length === 0 && saved.schedule === 'PT24H' && !('secret' in saved), JSON.stringify(saved));
    await sp.getByText('Source Contoso Entra ID saved.').waitFor();
    const row = sp.locator('tr', { hasText: 'Contoso Entra ID' });
    await row.waitFor();
    const rowText = await row.innerText();
    check(tag('saved Entra source is listed disabled with its tenant'), rowText.includes(`Microsoft Entra ID · ${directoryTenantId}`) && /Disabled/i.test(rowText), rowText);
    check(tag('Entra secret is never shown after save'), !(await sp.locator('main').innerText()).includes(secret));

    sources.requests.length = 0;
    const testOpener = row.getByRole('button', { name: 'Test' });
    await testOpener.click();
    const testDialog = sp.getByRole('dialog', { name: 'Connection test: Contoso Entra ID' });
    await testDialog.getByText(/Connected to Microsoft Entra ID/).waitFor();
    const testText = await testDialog.innerText();
    check(tag('Entra test runs against the saved source'), calls(sources.requests, `/ownership/identity-sources/${IDENTITY_SOURCE_IDS.created}/test`, 'POST').length === 1);
    check(tag('Entra test reports readable users and groups'), /users\s*1,842/.test(testText) && /groups\s*126/.test(testText), testText);
    const testAxe = await newAxeViolations(sp, { route: '/configurations/ownership?view=sources', theme, width: 1440, include: '.ownership-dialog' });
    check(tag('Entra connection test dialog has no new axe violations'), testAxe.length === 0, describeViolations(testAxe));
    const testKeys = await dialogKeyboard(sp, testDialog, { reach: ['Close'], escape: { opener: testOpener } });
    check(tag('connection test dialog is keyboard reachable and closes on Escape'), testKeys.ok, JSON.stringify(testKeys));
    await shot(sp, tag('ownership-entra-source'));
    check(tag('no page errors on Entra source journey'), sources.errors.length === 0, sources.errors);
    await sources.context.close();
  }

  // ── Roles and entitlements ──────────────────────────────────────────────
  const auditor = await newPage(theme, 1440, { ...actor, roles: ['READ_ONLY_AUDITOR'] });
  await auditor.page.goto(`${base}/connect`, { waitUntil: 'networkidle' });
  await auditor.page.locator('.connect-source-card').first().waitFor();
  await settle(auditor.page);
  const switches = auditor.page.getByRole('switch');
  check(tag('auditor source switches are disabled'), (await switches.count()) === 0 || (await switches.evaluateAll((els) => els.every((el) => el.disabled))), String(await switches.count()));
  await auditor.page.goto(`${base}/connect?connectSource=aws-discovery`, { waitUntil: 'networkidle' });
  await auditor.page.getByRole('button', { name: 'Multi-Account' }).click();
  await settle(auditor.page);
  check(tag('auditor cannot test AWS targets'), await auditor.page.locator('tr', { hasText: '444455556666' }).getByRole('button', { name: 'Test' }).isDisabled());
  await auditor.context.close();

  const unentitled = await newPage(theme, 1440, { ...actor, entitlements: { 'ai.security': false } });
  await unentitled.page.goto(`${base}/connect`, { waitUntil: 'networkidle' });
  await unentitled.page.locator('.connect-source-card').first().waitFor();
  check(tag('AI connectors hidden without entitlement'), (await unentitled.page.locator('.connect-source-card').count()) === 13
    && (await card(unentitled.page, 'AWS Bedrock').count()) === 0);
  await unentitled.page.goto(`${base}/connect/copilot-studio`, { waitUntil: 'networkidle' });
  await settle(unentitled.page);
  check(tag('copilot route redirects without entitlement'), here(unentitled.page) === '/exposure', here(unentitled.page));
  await unentitled.context.close();

  // ── Copilot Studio standalone route ─────────────────────────────────────
  const copilot = await newPage(theme, 1440);
  await copilot.page.goto(`${base}/connect/copilot-studio`, { waitUntil: 'networkidle' });
  await copilot.page.getByRole('heading', { name: 'Configured organizations', exact: true }).waitFor();
  copilot.requests.length = 0;
  await copilot.page.getByRole('button', { name: 'Run discovery' }).click();
  await copilot.page.getByRole('status').filter({ hasText: /Discovery (already queued|queued)/ }).waitFor();
  check(tag('copilot run discovery posts and reports the job'), copilot.requests.some((r) => r.method === 'POST' && /copilot-studio\/[^/]+\/run$/.test(apiPath(r.url))));
  await shot(copilot.page, tag('copilot'));
  await copilot.context.close();

  // ── Platform owner: /connect redirects, vuln-intel feeds ────────────────
  const owner = await newPage(theme, 1440, platformActor);
  await owner.page.goto(`${base}/connect`, { waitUntil: 'networkidle' });
  await settle(owner.page);
  check(tag('platform owner /connect redirects to vuln-intel'), here(owner.page) === '/platform/vuln-intel', here(owner.page));
  await owner.page.getByText('NVD Vulnerability Feed').first().waitFor();
  await owner.page.locator('.platform-feed-card', { hasText: 'GitHub Advisory Database (GHSA)' }).getByText('Sync failed').waitFor();
  check(tag('feed catalog shows the GHSA failure'), await owner.page.locator('.platform-feed-card', { hasText: 'GitHub Advisory Database (GHSA)' }).getByText('Sync failed').isVisible());
  await shot(owner.page, tag('platform-feeds'));
  await owner.page.locator('.platform-feed-card', { hasText: 'NVD Vulnerability Feed' }).click();
  await settle(owner.page);
  check(tag('feed card opens the NVD detail'), /feed=/.test(here(owner.page)), here(owner.page));
  await shot(owner.page, tag('platform-feed-detail'));
  check(tag('no page errors on platform journey'), owner.errors.length === 0, owner.errors);
  await owner.context.close();

  // ── Narrow viewport ─────────────────────────────────────────────────────
  for (const [who, routes] of [[actor, ['/connect', '/connect?connectSource=aws-discovery', '/connect?connectSource=bom-management', '/connect/run-history', '/connect/copilot-studio',
    '/configurations/sla', '/configurations/triage', '/configurations/ownership', '/configurations/findings-score', '/configurations/suppress', '/configurations/auto-findings']],
  [platformActor, ['/platform/vuln-intel']]]) {
    const narrow = await newPage(theme, 390, who);
    for (const route of routes) {
      await narrow.page.goto(`${base}${route}`, { waitUntil: 'networkidle' });
      await settle(narrow.page);
      check(tag(`no page overflow at 390px ${route}`), !(await overflow(narrow.page)));
    }
    if (who === actor) await shot(narrow.page, tag('auto-findings_390'));
    await narrow.page.goto(`${base}${routes[0]}`, { waitUntil: 'networkidle' });
    await shot(narrow.page, tag(`${who === actor ? 'catalog' : 'platform-feeds'}_390`));
    await narrow.context.close();
  }
}

await browser.close();
writeFileSync(path.join(out, `${label}_journey.json`), JSON.stringify(results, null, 2));
const failed = results.filter((result) => !result.ok);
console.log(`${label}: ${results.length - failed.length}/${results.length} passed`);
for (const result of failed) console.log(`FAIL ${result.name} ${result.detail}`);
process.exitCode = unexpectedFailures(results).length ? 1 : 0;
failOnUnexpectedApi();
