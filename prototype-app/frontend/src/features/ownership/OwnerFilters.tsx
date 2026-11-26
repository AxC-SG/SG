import { EMPTY_OWNER_FILTER, type OwnerFilterValue, type OwnerStatus } from './ownerFilterValue';
import { useOwnershipTeamsQuery } from './queries';


/** Owner team and status filters for occurrence, inventory and AI lists (Phase 0B §3.7). */
export function OwnerFilters({ value, onChange }: { value: OwnerFilterValue; onChange: (next: OwnerFilterValue) => void }) {
  const active = value.ownerTeamId !== '' || value.ownershipStatus !== '';
  const teams = useOwnershipTeamsQuery('', 'ACTIVE', true);
  return (
    <div className="inventory-filter-row" role="group" aria-label="Owner filters">
      <div className="inventory-filter-field">
        <label className="panel-caption" htmlFor="owner-filter-team">Owner team</label>
        <select id="owner-filter-team" value={value.ownerTeamId} onChange={(event) => onChange({ ...value, ownerTeamId: event.target.value })}>
          <option value="">Any team</option>
          {(teams.data ?? []).map((team) => <option key={team.id} value={team.id}>{team.name}</option>)}
        </select>
      </div>
      <div className="inventory-filter-field">
        <label className="panel-caption" htmlFor="owner-filter-status">Ownership status</label>
        <select id="owner-filter-status" value={value.ownershipStatus} onChange={(event) => onChange({ ...value, ownershipStatus: event.target.value as OwnerStatus })}>
          <option value="">Any status</option>
          <option value="OWNED">Owned</option>
          <option value="UNOWNED">Unowned</option>
          <option value="CONFLICT">Conflict</option>
        </select>
      </div>
      {active && (
        <div className="inventory-filter-field inventory-filter-clear">
          <button type="button" className="btn btn-secondary btn-sm" onClick={() => onChange(EMPTY_OWNER_FILTER)}>Clear owner filters</button>
        </div>
      )}
    </div>
  );
}
