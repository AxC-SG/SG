import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';

const args = new Map();
for (let index = 2; index < process.argv.length; index += 1) {
  const key = process.argv[index];
  const next = process.argv[index + 1];
  args.set(key, next && !next.startsWith('--') ? next : true);
  if (next && !next.startsWith('--')) index += 1;
}
const required = (key) => {
  const value = args.get(key);
  if (!value) throw new Error(`${key} is required`);
  return resolve(value);
};
const readJson = (file) => JSON.parse(readFileSync(file, 'utf8'));
const sha256 = (file) => createHash('sha256').update(readFileSync(file)).digest('hex');
const writableMappingTypes = new Set(['DIRECT', 'PARTIAL', 'SUPPORTING']);
const frameworkVersions = new Map([
  ['OWASP_GENAI_LLM_TOP_10', '2026'],
  ['OWASP_AGENTIC_TOP_10', '2026'],
]);

const manifestFile = required('--manifest');
const packageRoot = required('--package-root');
const output = args.get('--output') ? resolve(args.get('--output')) : null;
const source = readJson(manifestFile);
const expected = source.policies.map((policy) => policy.policyId).sort();

const compiled = expected.map((id) => {
  const file = resolve(packageRoot, id, '1.0.0.json');
  if (!existsSync(file)) throw new Error(`Missing package: ${file}`);
  const policy = readJson(file);
  if (policy.policyId !== id || policy.version !== '1.0.0') throw new Error(`Package identity mismatch: ${file}`);
  if (!policy.controlObjectiveId || !policy.provider || !policy.evaluationMode || !policy.evaluationDefinition) {
    throw new Error(`Package is missing executable policy metadata: ${id}`);
  }
  if (!Array.isArray(policy.requiredCapabilities) || policy.requiredCapabilities.length === 0) {
    throw new Error(`Package has no required capability: ${id}`);
  }
  if (!Array.isArray(policy.requiredFacts) || (policy.evaluationMode === 'CORRELATION_PATH' && policy.requiredFacts.length !== 0)) {
    throw new Error(`Package has an invalid fact contract: ${id}`);
  }
  if (policy.evaluationMode === 'CORRELATION_PATH' && !policy.evaluationDefinition.correlationPath) {
    throw new Error(`Correlation package has no correlation contract: ${id}`);
  }
  const runtimeMode = ['RUNTIME_FACTS', 'RUNTIME_SEQUENCE', 'RUNTIME_AGGREGATE', 'RUNTIME_COVERAGE']
    .includes(policy.evaluationMode);
  if (policy.evaluationMode !== 'CORRELATION_PATH' && !runtimeMode
      && !policy.evaluationDefinition.artifactFacts?.predicate) {
    throw new Error(`Posture package has no bounded predicate: ${id}`);
  }
  if (runtimeMode && policy.evaluationDefinition.mode !== policy.evaluationMode) {
    throw new Error(`Runtime package has no matching evaluation contract: ${id}`);
  }
  if (!Array.isArray(policy.frameworkMappings)) {
    throw new Error(`Package has no framework mapping list: ${id}`);
  }
  for (const mapping of policy.frameworkMappings) {
    if (frameworkVersions.get(mapping.framework) !== mapping.frameworkVersion
        || !mapping.controlId || !mapping.rationale || !writableMappingTypes.has(mapping.mappingType)) {
      throw new Error(`Package has an invalid framework mapping: ${id}`);
    }
    if (mapping.framework === 'OWASP_GENAI_LLM_TOP_10' && !/^LLM(0[1-9]|10)$/.test(mapping.controlId)) {
      throw new Error(`Package has an invalid OWASP LLM control: ${id}`);
    }
    if (mapping.framework === 'OWASP_AGENTIC_TOP_10' && !/^ASI(0[1-9]|10)$/.test(mapping.controlId)) {
      throw new Error(`Package has an invalid OWASP Agentic control: ${id}`);
    }
  }
  return {
    policyId: id,
    version: '1.0.0',
    digest: sha256(file),
    provider: policy.provider,
    controlObjectiveId: policy.controlObjectiveId,
    evaluationMode: policy.evaluationMode,
    defaultSelection: policy.defaultSelection,
    releaseFamily: policy.releaseFamily,
    wave: policy.wave,
    packageSourceRef: `policy-packages/agcf/${id}/1.0.0.json`
  };
});

const result = { release: source.release, policies: compiled };
if (source.policies.length !== compiled.length) throw new Error('Manifest policy count changed during compilation');
if (!output) {
  console.log(JSON.stringify(result, null, 2));
} else {
  writeFileSync(output, `${JSON.stringify(result, null, 2)}\n`);
  console.log(`Compiled ${compiled.length} packages to ${output}`);
}
