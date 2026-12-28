// Builds the AI policy catalog that ships inside the backend from the reviewed packages in policy-packages/agcf.
//
//   node scripts/compile-ai-policy-catalog.mjs           check: fails when anything is inconsistent or the bundle is stale
//   node scripts/compile-ai-policy-catalog.mjs --write   records digests of new package files and writes the bundle
//
// catalog.json is the hand-edited index: one entry per policy version with its status (draft, released or retired),
// severity, reason code and optional release notes. A package file never changes once it is listed: add a new version instead.
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(process.env.AI_POLICY_ROOT ?? join(dirname(fileURLToPath(import.meta.url)), '..'));
const write = process.argv.includes('--write');
const packages = join(root, 'policy-packages/agcf');
const indexFile = join(packages, 'catalog.json');
const bundleFile = join(root, 'backend/src/main/resources/ai-grid/policy-catalog.json');
const failures = [];
const fail = (message) => failures.push(message);
const readJson = (file) => JSON.parse(readFileSync(file, 'utf8'));
const sha256 = (file) => createHash('sha256').update(readFileSync(file)).digest('hex');

const FRAMEWORK_CONTROLS = {
  OWASP_GENAI_LLM_TOP_10: /^LLM(0[1-9]|10)$/,
  OWASP_AGENTIC_TOP_10: /^ASI(0[1-9]|10)$/,
};
const REQUIRED_TEXT = ['name', 'description', 'securityIntent', 'remediationIntent', 'owner', 'controlObjectiveId',
  'provider', 'evaluationMode', 'workflowClass', 'releaseFamily', 'wave'];
const REQUIRED_LISTS = ['artifactTypes', 'nativeKinds', 'requiredCapabilities', 'requiredRelationships',
  'requiredFacts', 'frameworkMappings', 'baseEvidenceTiers', 'conditionalCapabilities'];

function checkPackage(label, entry, policy) {
  if (policy.policyId !== entry.policyId || policy.version !== entry.version) fail(`${label}: package names another policy or version`);
  for (const field of REQUIRED_TEXT) if (!policy[field]?.trim?.()) fail(`${label}: ${field} is missing`);
  for (const field of REQUIRED_LISTS) if (!Array.isArray(policy[field])) fail(`${label}: ${field} must be a list`);
  if (policy.requiredResourceFamilies?.length) fail(`${label}: requiredResourceFamilies must be empty; name requiredCapabilities instead`);
  if (!policy.requiredCapabilities?.length) fail(`${label}: names no collector capability`);
  if (policy.evaluationMode === 'CORRELATION_PATH') {
    if (!policy.evaluationDefinition?.correlationPath?.correlationId) fail(`${label}: has no correlation ID`);
    if (policy.requiredFacts?.length) fail(`${label}: an attack-path policy names no facts`);
  } else if (policy.evaluationMode === 'ARTIFACT_FACTS') {
    if (!policy.evaluationDefinition?.artifactFacts?.predicate) fail(`${label}: has no predicate`);
    if (!policy.requiredFacts?.length) fail(`${label}: names no facts`);
  } else {
    fail(`${label}: evaluation mode ${policy.evaluationMode} cannot ship`);
  }
  for (const mapping of policy.frameworkMappings ?? []) {
    if (mapping.frameworkVersion !== '2026' || !FRAMEWORK_CONTROLS[mapping.framework]?.test(mapping.controlId)
        || !mapping.rationale || !['DIRECT', 'PARTIAL', 'SUPPORTING'].includes(mapping.mappingType)) {
      fail(`${label}: invalid framework mapping ${mapping.framework} ${mapping.controlId}`);
    }
  }
}

/** A version may only be released when its test cases show it failing, passing and refusing to decide without evidence. */
function checkReleased(label, entry) {
  const file = join(packages, entry.policyId, `${entry.version}.cases.json`);
  if (!existsSync(file)) return fail(`${label}: released without test cases (${entry.version}.cases.json)`);
  const expected = new Set(readJson(file).cases.map((testCase) => testCase.expect));
  for (const decision of ['FAIL', 'PASS', 'NO_DECISION']) {
    if (!expected.has(decision)) fail(`${label}: released without a ${decision} test case`);
  }
}

const index = readJson(indexFile);
const listed = new Set();
const bundled = [];
for (const entry of index.policies) {
  const label = `${entry.policyId} ${entry.version}`;
  if (listed.has(label)) fail(`${label}: listed twice`);
  listed.add(label);
  if (!/^\d+\.\d+\.\d+$/.test(entry.version)) fail(`${label}: version must be MAJOR.MINOR.PATCH`);
  if (!['draft', 'released', 'retired'].includes(entry.status)) fail(`${label}: status must be draft, released or retired`);
  if (!['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(entry.severity)) fail(`${label}: invalid severity`);
  if (!entry.reasonCode) fail(`${label}: reasonCode is missing`);
  const file = join(packages, entry.policyId, `${entry.version}.json`);
  if (!existsSync(file)) { fail(`${label}: package file is missing`); continue; }
  const digest = sha256(file);
  if (!entry.digest && write) entry.digest = digest;
  if (entry.digest !== digest) fail(`${label}: the package file changed; add a new version instead of editing one`);
  const policy = readJson(file);
  checkPackage(label, entry, policy);
  if (entry.status === 'released') checkReleased(label, entry);
  bundled.push({ policyId: entry.policyId, version: entry.version, digest, status: entry.status.toUpperCase(),
    severity: entry.severity, reasonCode: entry.reasonCode, releaseNotes: entry.releaseNotes, package: policy });
}
for (const directory of readdirSync(packages, { withFileTypes: true })) {
  // Runtime policies (AGCF-RT) are out of scope for this release and stay out of the catalog.
  if (!directory.isDirectory() || directory.name.startsWith('AGCF-RT-')) continue;
  for (const name of readdirSync(join(packages, directory.name))) {
    const version = name.match(/^(\d+\.\d+\.\d+)\.json$/)?.[1];
    if (version && !listed.has(`${directory.name} ${version}`)) fail(`${directory.name} ${version}: not listed in catalog.json`);
  }
}

// On a pull request, a version that main already lists must keep its digest and stay listed.
const base = process.env.POLICY_BASE_SHA;
if (base) {
  let before = null;
  try {
    before = JSON.parse(execFileSync('git', ['show', `${base}:prototype-app/policy-packages/agcf/catalog.json`],
      { cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 64 * 1024 * 1024 }));
  } catch { /* the base has no catalog yet */ }
  const now = new Map(index.policies.map((entry) => [`${entry.policyId} ${entry.version}`, entry.digest]));
  for (const entry of before?.policies ?? []) {
    const label = `${entry.policyId} ${entry.version}`;
    if (!now.has(label)) fail(`${label}: removed from the catalog; set its status to retired instead`);
    else if (now.get(label) !== entry.digest) fail(`${label}: the shipped package changed; add a new version instead`);
  }
}

const bundle = `${JSON.stringify({ policies: bundled })}\n`;
if (!failures.length && write) {
  writeFileSync(indexFile, `{\n  "policies": [\n${index.policies.map((entry) => `    ${JSON.stringify(entry)}`).join(',\n')}\n  ]\n}\n`);
  writeFileSync(bundleFile, bundle);
} else if (!failures.length && (!existsSync(bundleFile) || readFileSync(bundleFile, 'utf8') !== bundle)) {
  fail('backend/src/main/resources/ai-grid/policy-catalog.json is stale; run node scripts/compile-ai-policy-catalog.mjs --write');
}
if (failures.length) {
  console.error(failures.join('\n'));
  process.exit(1);
}
console.log(`AI policy catalog ${write ? 'written' : 'is current'}: ${bundled.length} versions, `
  + `${bundled.filter((entry) => entry.status === 'RELEASED').length} released.`);
