const FRAMEWORK_NAMES: Record<string, string> = {
  OWASP_GENAI_LLM_TOP_10: 'OWASP GenAI LLM Top 10',
  OWASP_AGENTIC_TOP_10: 'OWASP Top 10 for Agentic Applications',
  OWASP_LLM_TOP_10: 'OWASP LLM Top 10',
};

export type PolicyFramework = { key: string; name: string; controls: string[] };

export function frameworkName(key: string): string {
  return FRAMEWORK_NAMES[key] ?? key.replace(/_/g, ' ');
}

/** One entry per framework. Older policies store {framework: [controls]} instead of a list. */
export function policyFrameworks(json?: string): PolicyFramework[] {
  const found = new Map<string, PolicyFramework>();
  const add = (key: unknown, version: unknown, control: unknown) => {
    if (typeof key !== 'string' || !key) return;
    const id = [key, version].filter(Boolean).join(' ');
    const entry = found.get(id) ?? { key, name: [frameworkName(key), version].filter(Boolean).join(' '), controls: [] };
    if (typeof control === 'string' && !entry.controls.includes(control)) entry.controls.push(control);
    found.set(id, entry);
  };
  try {
    const value: unknown = JSON.parse(json || '[]');
    if (Array.isArray(value)) {
      value.forEach((item: { framework?: unknown; frameworkVersion?: unknown; controlId?: unknown } | string | null) => {
        if (typeof item === 'string') add(item, null, null);
        else if (item) add(item.framework, item.frameworkVersion, item.controlId);
      });
    } else if (value && typeof value === 'object') {
      Object.entries(value).forEach(([key, controls]) => {
        (Array.isArray(controls) && controls.length > 0 ? controls : [null]).forEach((control) => add(key, null, control));
      });
    }
  } catch { return []; }
  return Array.from(found.values());
}
