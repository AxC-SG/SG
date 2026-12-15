import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, resolve } from 'node:path';

// With --output, writes the compiled manifest. Without it (as CI runs it), compiles the packages and fails when the
// committed manifest or its backend copy differs, so a package changed without regenerating the manifest is caught.
const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, '..');
const manifest = resolve(root, 'policy-packages/agcf/phase-1-manifest.json');
const compile = (extra, stdio) => spawnSync(process.execPath, [resolve(here, 'compile-ai-grid-release.mjs'),
  '--manifest', manifest, '--package-root', resolve(root, 'policy-packages/agcf'), ...extra], { stdio, encoding: 'utf8' });

if (process.argv.slice(2).length > 0) {
  process.exit(compile(process.argv.slice(2), 'inherit').status ?? 1);
}
const result = compile([], ['inherit', 'pipe', 'inherit']);
if (result.status !== 0) process.exit(result.status ?? 1);
const compiled = JSON.parse(result.stdout);
const committed = [manifest, resolve(root, 'backend/src/main/resources/ai-grid/phase-1-manifest.json')];
const drifted = committed.filter((file) => JSON.stringify(JSON.parse(readFileSync(file, 'utf8'))) !== JSON.stringify(compiled));
if (drifted.length > 0) {
  console.error(`AI Grid manifest drift: ${drifted.join(', ')} differ from the compiled packages. `
    + 'Run node scripts/compile-ai-grid-phase1.mjs --output policy-packages/agcf/phase-1-manifest.json and copy it to '
    + 'backend/src/main/resources/ai-grid/phase-1-manifest.json.');
  process.exit(1);
}
console.log(`AI Grid manifest matches its ${compiled.policies.length} packages (both copies).`);
