import { useQuery } from '@tanstack/react-query';
import { api, type PlatformCbomRule } from '../../api/client';
import { PauseCatalog } from '../platform-policies/PauseCatalog';
import type { Pausable } from '../platform-policies/usePauseForAllTenants';
import { titleCase } from './labels';

const CRYPTO_RULE_PAUSE: Pausable<PlatformCbomRule> = {
  noun: ['rule', 'rules'],
  queryKey: 'platform-cbom-rules',
  describe: (rule) => ({ id: rule.id, name: rule.title, severity: rule.severity }),
  save: (ids, paused, reason) => api.setPlatformCbomRulesPaused(ids, paused, reason),
  effect: (rules, paused) => {
    const subject = rules.length > 1 ? 'They' : 'It';
    return paused
      ? `${subject} will not check CBOMs in any tenant. Open findings are deferred, not marked as fixed.`
      : `${subject} will check active CBOMs again and the findings that still apply are restored, except where a tenant switched the rule off.`;
  },
};

/** Platform owners pause crypto rules for every tenant, for example when one raises wrong findings, and resume them later. */
export function PlatformCbomRulesPanel() {
  const query = useQuery({ queryKey: [CRYPTO_RULE_PAUSE.queryKey], queryFn: api.listPlatformCbomRules });
  const categories = Array.from(new Set((query.data ?? []).map((rule) => rule.category))).sort();
  return (
    <PauseCatalog
      label="Crypto Rules"
      caption="The rules that check CBOMs. A release changes them; here you can only pause and resume them."
      searchPlaceholder="Name, ID or category"
      query={query}
      pausable={CRYPTO_RULE_PAUSE}
      statuses={['LIVE', 'PAUSED']}
      row={(rule) => ({
        paused: rule.paused,
        statuses: [rule.paused ? 'PAUSED' : 'LIVE'],
        lastChange: rule.lastChange && { paused: rule.lastChange.paused, by: rule.lastChange.changedBy, at: rule.lastChange.changedAt, reason: rule.lastChange.reason },
        caption: rule.id,
        searchText: titleCase(rule.category),
      })}
      filters={[{
        key: 'category', label: 'Category', all: 'All categories',
        options: categories.map((value) => ({ value, label: titleCase(value) })), matches: (rule, value) => rule.category === value,
      }]}
      columns={[{ header: 'Category', cell: (rule) => titleCase(rule.category) }]}
    />
  );
}
