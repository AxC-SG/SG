// Accessibility checks the fixture journeys run on the screens and dialogs they open (Release 3 F7).
//
// newAxeViolations runs axe-core on the current page, optionally limited to one element, and returns the violations
// that the reviewed axe baseline (axe-baseline/<version>.json) does not list for the same route, theme and width, keyed
// by rule and element exactly like axe-compare.mjs. A route the baseline does not audit has no known violations, so
// every violation there is new. dialogKeyboard checks that an open modal took focus, keeps Tab inside itself, reaches
// the named controls by keyboard alone and, when asked, closes on Escape and gives focus back to its opener.
import { createRequire } from 'node:module';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const axeSource = readFileSync(createRequire(import.meta.url).resolve('axe-core/axe.min.js'), 'utf8');

function baselineFor(version) {
  const file = path.join(here, 'axe-baseline', `${version}.json`);
  return existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : [];
}

/**
 * Violations on the page (or inside `include`, a CSS selector) that the baseline does not list for `route` (the path
 * the route sweep audits), `theme` and `width`. Each entry is `{ rule, impact, target }`.
 */
export async function newAxeViolations(page, { route, theme, width, include, version = 'ui2' }) {
  await page.evaluate(axeSource);
  const result = await page.evaluate((selector) => window.axe.run(selector ? { include: [selector] } : document, { resultTypes: ['violations'] }), include ?? null);
  const known = new Set(baselineFor(version)
    .filter((entry) => entry.route === route && entry.theme === theme && entry.width === width)
    .map((entry) => `${entry.rule} | ${entry.target}`));
  return result.violations.flatMap((violation) => violation.nodes.map((node) => ({ rule: violation.id, impact: violation.impact, target: node.target.join(' ') })))
    .filter((entry) => !known.has(`${entry.rule} | ${entry.target}`));
}

/** One line per violation for a check's detail. */
export const describeViolations = (violations) => violations.map((v) => `${v.impact} ${v.rule} ${v.target}`).join(' | ');

const focusInside = (dialog) => dialog.evaluate((node) => node.contains(document.activeElement));
const focusedName = (page) => page.evaluate(() => {
  const node = document.activeElement;
  if (!node) return '';
  // The label's own text, without the text of the control it wraps (a select's options); textContent, not innerText,
  // so a CSS text-transform does not change the name compared.
  const labelText = (label) => {
    if (!label) return '';
    const copy = label.cloneNode(true);
    copy.querySelectorAll('select, textarea, input, button').forEach((control) => control.remove());
    return copy.textContent ?? '';
  };
  const labelled = node.getAttribute('aria-label') ?? labelText(node.labels?.[0]);
  return (labelled || node.textContent || node.getAttribute('placeholder') || node.tagName).replace(/\s+/g, ' ').trim();
});

/**
 * Keyboard reachability of an open dialog. Starting from the control the dialog focused, presses Tab until focus comes
 * back to that control (at most `maxTabs`; a date input takes one stop per field) and reports whether focus started
 * and stayed inside, whether Tab wrapped, which `reach` names (strings or RegExps matched against the focused control's
 * label) were focused and, with `escape: { opener }`, whether Escape closed the dialog and returned focus to the opener.
 */
export async function dialogKeyboard(page, dialog, { reach = [], maxTabs = 40, escape } = {}) {
  const focusOnOpen = await focusInside(dialog);
  // A dialog that focused itself (its controls were busy when it opened) starts from its first control.
  if (await page.evaluate(() => document.activeElement?.tagName === 'DIALOG')) await page.keyboard.press('Tab');
  await page.evaluate(() => document.activeElement?.setAttribute('data-e2e-focus-start', ''));
  const seen = [await focusedName(page)];
  let trapped = true;
  let wrapped = false;
  for (let index = 0; index < maxTabs && !wrapped; index += 1) {
    await page.keyboard.press('Tab');
    if (!(await focusInside(dialog))) trapped = false;
    wrapped = await page.evaluate(() => document.activeElement?.hasAttribute('data-e2e-focus-start') ?? false);
    if (!wrapped) seen.push(await focusedName(page));
  }
  await page.evaluate(() => document.querySelector('[data-e2e-focus-start]')?.removeAttribute('data-e2e-focus-start'));
  const missing = reach.filter((name) => !seen.some((label) => (name instanceof RegExp ? name.test(label) : label === name)));
  let closedByEscape = null;
  let focusReturned = null;
  if (escape) {
    await page.keyboard.press('Escape');
    closedByEscape = await dialog.waitFor({ state: 'detached', timeout: 3000 }).then(() => true, () => false);
    focusReturned = await escape.opener.evaluate((node) => node === document.activeElement).catch(() => false);
  }
  const ok = focusOnOpen && trapped && wrapped && missing.length === 0 && closedByEscape !== false && focusReturned !== false;
  return { ok, focusOnOpen, trapped, wrapped, missing, seen, closedByEscape, focusReturned };
}
