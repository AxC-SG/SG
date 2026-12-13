// Read-only verification against the running local Kanra instance. Does not request enrichment.
const { chromium, expect } = require('@playwright/test');
const fs = require('node:fs');
const output = process.env.KANRA_PACKAGE_OUTPUT || '/tmp/kanra-package-intelligence';
fs.mkdirSync(output, { recursive: true });
(async () => {
  const browser = await chromium.launch({ headless: true, channel: 'chrome' });
  const context = await browser.newContext({ viewport: { width: 1600, height: 1100 } });
  if (process.env.KANRA_BROWSER_TOKEN_FILE) {
    const token = fs.readFileSync(process.env.KANRA_BROWSER_TOKEN_FILE, 'utf8').trim();
    await context.addInitScript(value => localStorage.setItem('vulnwatch.authToken', value), token);
  }
  const page = await context.newPage();
  const errors = [], outbound = [];
  page.on('pageerror', error => errors.push(error.message));
  page.on('request', request => { if (new URL(request.url()).hostname === 'api.deps.dev') outbound.push(request.url()); });
  try {
    await page.goto('http://127.0.0.1:5173/inventory/bom-components', { waitUntil: 'networkidle' });
    await expect(page.getByRole('checkbox', { name: 'Show package intelligence' })).toBeVisible({ timeout: 30000 });
    const statusResponse = page.waitForResponse(response => response.url().endsWith('/package-intelligence/components/statuses') && response.status() === 200);
    await page.getByRole('checkbox', { name: 'Show package intelligence' }).check();
    const statuses = await (await statusResponse).json();
    if (!statuses.some(row => ['ENRICHED', 'PARTIAL'].includes(row.state))) throw Error('No published grid evidence');
    let kanraStates = null;
    if (process.env.KANRA_COMPONENT_IDS_FILE) {
      const ids = JSON.parse(fs.readFileSync(process.env.KANRA_COMPONENT_IDS_FILE, 'utf8'));
      if (ids.length !== 687 || new Set(ids).size !== 687) throw Error('Expected exact Kanra membership');
      const rows = await page.evaluate(async ids => {
        const rows = [];
        for (let offset = 0; offset < ids.length; offset += 200) {
          const response = await fetch('/api/package-intelligence/components/statuses', {
            method: 'POST', headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${localStorage.getItem('vulnwatch.authToken')}` },
            body: JSON.stringify(ids.slice(offset, offset + 200)),
          });
          if (!response.ok) throw Error(`Kanra status API ${response.status}`);
          rows.push(...await response.json());
        }
        return rows;
      }, ids);
      if (rows.length !== 687 || new Set(rows.map(row => row.componentId)).size !== 687 || rows.some(row => !['ENRICHED', 'PARTIAL'].includes(row.state))) throw Error('Kanra grid coverage incomplete');
      kanraStates = rows.reduce((counts, row) => ({ ...counts, [row.state]: (counts[row.state] || 0) + 1 }), {});
    }
    await page.getByRole('combobox', { name: 'Package enrichment status' }).selectOption('ENRICHED');
    const row = page.getByRole('row').filter({ has: page.getByRole('button', { name: 'enriched', exact: true }) }).first();
    await expect(row).toBeVisible();
    await page.screenshot({ path: `${output}/bom-grid.png`, fullPage: false });
    await row.getByRole('button', { name: 'enriched', exact: true }).click();
    await page.getByText('Package intelligence', { exact: true }).click();
    const evidence = page.locator('section[aria-label^="Package evidence pkg:"]').first();
    await expect(evidence.locator('.status-pill')).toHaveText(/enriched|partial/i, { timeout: 20000 });
    await expect(evidence.getByRole('link', { name: 'View source response' })).toHaveAttribute('href', /^https:\/\/api\.deps\.dev\/v3\//);
    await page.screenshot({ path: `${output}/component-evidence.png`, fullPage: true });
    if (errors.length || outbound.length) throw Error(JSON.stringify({ errors, directProviderRequests: outbound.length }));
    fs.writeFileSync(`${output}/result.json`, JSON.stringify({ status: 'PASS', firstBatchPublishedGridRows: statuses.filter(row => ['ENRICHED', 'PARTIAL'].includes(row.state)).length, kanraStates, componentEvidence: 'visible', directProviderRequests: 0 }, null, 2));
    console.log(fs.readFileSync(`${output}/result.json`, 'utf8'));
  } catch (error) {
    await page.screenshot({ path: `${output}/failure.png`, fullPage: true }).catch(() => {});
    console.error(String(error)); process.exitCode = 1;
  } finally { await browser.close(); }
})();
