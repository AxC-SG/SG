-- migration-guard: platform-only
-- Completed source rows are already immutable and retained by this foreign key.
-- Reference them instead of copying large JSON payloads into each review candidate.
ALTER TABLE platform.intelligence_candidate_records
    ADD COLUMN payload_is_reference boolean NOT NULL DEFAULT false;

CREATE VIEW platform.intelligence_candidate_evidence AS
SELECT c.id,c.candidate_id,c.staged_record_id,c.sync_run_id,c.kind,c.external_id,
       c.canonical_id,c.source_system,
       CASE WHEN c.payload_is_reference THEN s.payload ELSE c.payload END AS payload,
       c.validation,c.payload_is_reference
FROM platform.intelligence_candidate_records c
LEFT JOIN platform.intelligence_staged_records s
  ON c.payload_is_reference AND s.id=c.staged_record_id;
