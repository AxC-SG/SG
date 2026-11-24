-- Rendered by render_coverage_sql.sh from OwnershipReadAdapter.coverageSql(true, true) at 9859852a (working tree). Do not edit.
WITH fx AS (
    SELECT f.status, f.closed_reason, f.exception_type, f.owner_group, f.asset_id, f.component_id, f.ownership_subject_id AS sid
      FROM findings f
      JOIN vulnerabilities v ON v.id = f.vulnerability_id
     WHERE v.external_id = ? AND f.finding_kind = 'VULNERABILITY'
), eff AS (
    SELECT s.sid, c.ownership_status, c.owner_team_id, false AS stale,
           (c.subject_id IS NULL OR c.invalidated_at IS NOT NULL) AS refreshing
      FROM (SELECT DISTINCT sid FROM fx WHERE sid IS NOT NULL) s
      LEFT JOIN ownership_effective_cache c ON c.subject_id = s.sid AND c.role = 'TECHNICAL_OWNER'
), classified AS (
    SELECT CASE WHEN eff.refreshing THEN 'REFRESHING'
                WHEN eff.ownership_status = 'OWNED' AND eff.owner_team_id IS NOT NULL THEN 'TEAM'
                WHEN eff.ownership_status = 'CONFLICT' THEN 'CONFLICT'
                ELSE 'UNOWNED' END AS bucket,
           CASE WHEN NOT COALESCE(eff.refreshing, false) AND eff.ownership_status = 'OWNED' THEN eff.owner_team_id END AS team_id,
           NULL::text AS label, COALESCE(eff.stale, false) OR COALESCE(eff.refreshing, false) AS stale,
           fx.status, fx.asset_id, fx.component_id, (CASE WHEN status = 'SUPPRESSED' AND exception_type = 'FALSE_POSITIVE' THEN 'FALSE_POSITIVE' WHEN status = 'SUPPRESSED' AND exception_type = 'ACCEPTED_RISK' THEN 'ACCEPTED_RISK' WHEN status = 'SUPPRESSED' OR (status <> 'OPEN' AND closed_reason = 'AUTO_SUPPRESSED_BY_RULE') THEN 'SUPPRESSED' WHEN status <> 'OPEN' AND closed_reason = 'MANUAL_FALSE_POSITIVE' THEN 'FALSE_POSITIVE' WHEN status <> 'OPEN' AND closed_reason = 'MANUAL_ACCEPTED_RISK' THEN 'ACCEPTED_RISK' WHEN status <> 'OPEN' AND closed_reason IN ('AUTO_COMPONENT_REMOVED','AUTO_NOT_OBSERVED','MANUAL_FIXED','SUPERSEDED_BY_REPLACEMENT','VERIFIED_REMEDIATION') THEN 'REMEDIATED' WHEN status <> 'OPEN' THEN 'CLOSED_OTHER' WHEN false THEN 'CAMPAIGN_EXCEPTED' WHEN false THEN 'REOPENED' ELSE 'OPEN' END) AS outcome
      FROM fx LEFT JOIN eff ON eff.sid = fx.sid
)
SELECT bucket, team_id, label, outcome, GROUPING(outcome) AS outcome_grouped, count(DISTINCT asset_id) AS assets,
       count(DISTINCT component_id) AS occurrences, count(*) FILTER (WHERE status = 'OPEN') AS open_findings,
       count(*) AS findings, count(*) FILTER (WHERE stale) AS stale
  FROM classified
 GROUP BY GROUPING SETS ((bucket, team_id, label), (bucket, team_id, label, outcome))

