import { describe, expect, it } from 'vitest';
import type { BomComponentSummaryItem } from '../../api/client';
import { componentIdentity } from './componentIdentity';
const item = (purl: string | null, componentId = 'one') => ({ purl, componentId, ecosystem: 'npm', packageName: 'same' } as BomComponentSummaryItem);
describe('package family identity', () => {
  it('combines versions without combining namespaces, ecosystems or distributions', () => {
    expect(componentIdentity(item('pkg:npm/acorn@8.16.0'))).toBe(componentIdentity(item('pkg:npm/acorn@8.19.0')));
    expect(componentIdentity(item('pkg:npm/%40scope/acorn@8.16.0'))).not.toBe(componentIdentity(item('pkg:npm/acorn@8.16.0')));
    expect(componentIdentity(item('pkg:maven/one/acorn@1?classifier=linux&type=jar'))).not.toBe(componentIdentity(item('pkg:maven/two/acorn@1?classifier=linux&type=jar')));
    expect(componentIdentity(item('pkg:maven/one/acorn@1?classifier=linux&type=jar'))).not.toBe(componentIdentity(item('pkg:maven/one/acorn@1?classifier=windows&type=jar')));
    expect(componentIdentity(item('pkg:npm/acorn@1'))).not.toBe(componentIdentity(item('pkg:pypi/acorn@1')));
  });
  it('does not merge unresolved declarations just because their display names match', () => {
    expect(componentIdentity(item(null, 'one'))).not.toBe(componentIdentity(item(null, 'two')));
  });
});
