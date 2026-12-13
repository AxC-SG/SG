import { Link } from 'react-router-dom';
import { pathForAiEndpointTools } from '../../app/routes';
import { useActor } from '../auth/context';
import { canUseEntitlement } from '../auth/entitlements';

const CLASS_LABELS: Record<string, string> = {
  AI_GATEWAY: 'AI gateway or low-code builder',
  MODEL_SERVING: 'Model serving or ML platform',
  AI_FRAMEWORK: 'AI framework or SDK',
  VECTOR_DATABASE: 'Vector database',
  MCP: 'MCP server or client',
  CODING_AGENT: 'Coding agent or AI desktop app',
};

/**
 * "AI" label for AI software listed in regular inventory. Its home is AI Inventory: a catalogued host application
 * links to its "AI tools on endpoints" entry when the workspace has AI Security. Reuses the source-badge style, so
 * it carries a word and a title rather than colour alone.
 */
export function AiSoftwareBadge({ aiSoftwareClass, toolKey }: { aiSoftwareClass?: string | null; toolKey?: string | null }) {
  const actor = useActor();
  if (!aiSoftwareClass) return null;
  const label = CLASS_LABELS[aiSoftwareClass] ?? 'AI software';
  const entitled = canUseEntitlement(actor, 'ai.security') && actor?.platformScope !== true;
  if (entitled && toolKey) {
    return (
      <Link
        className="cve-source-badge csaf cve-source-badge-link"
        to={pathForAiEndpointTools(toolKey)}
        title={`AI software: ${label}. Open it in AI Inventory.`}
        onClick={(event) => event.stopPropagation()}
      >
        AI
      </Link>
    );
  }
  return <span className="cve-source-badge csaf" title={`AI software: ${label}`}>AI</span>;
}
