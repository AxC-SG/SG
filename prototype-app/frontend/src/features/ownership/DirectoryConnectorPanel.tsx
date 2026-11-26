import { useActor } from '../auth/context';
import { canConfigureIdentitySource, canPauseIdentitySource } from './permissions';
import { SourcesPanel } from './SourcesPanel';
import type { DirectoryProviderKind } from './types';

/**
 * A directory connector on the Connect page (ServiceNow, Entra ID or Okta): the identity Sources panel scoped to one kind,
 * so every kind shares the same form, connection test, preview-and-enable and lifecycle actions.
 */
export function DirectoryConnectorPanel({ kind }: { kind: DirectoryProviderKind }) {
  const actor = useActor();
  return (
    <section className="panel">
      <SourcesPanel connectorKind={kind} canConfigure={canConfigureIdentitySource(actor)} canPause={canPauseIdentitySource(actor)} />
    </section>
  );
}
