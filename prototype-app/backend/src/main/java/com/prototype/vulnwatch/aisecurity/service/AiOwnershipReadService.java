package com.prototype.vulnwatch.aisecurity.service;

import com.prototype.vulnwatch.aisecurity.service.AiSecurityApiService.OwnershipEnvelope;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.stereotype.Component;

/**
 * Single entry point for AI Grid ownership reads (Ownership Release 3, F1), through {@link OwnershipReadAdapter}.
 * Owner names are joined from {@code team} at read time and never copied into AI rows.
 */
@Component
public class AiOwnershipReadService {

    /** Why a declared AI-BOM resource without a linked artifact has no owner (decision D5). */
    public static final String NOT_LINKED_REASON = "not linked to an AI artifact";

    private final OwnershipReadAdapter adapter;

    public AiOwnershipReadService(OwnershipReadAdapter adapter) {
        this.adapter = adapter;
    }

    /**
     * The owner label of an AI artifact for SQL readers: the effective team's name, CONFLICT, or UNOWNED. Requires
     * {@link #join(String)} on the same alias.
     */
    public String labelSql(String artifactAlias) {
        return "case when " + artifactAlias + "_oe.ownership_status = 'OWNED' and " + artifactAlias + "_ot.name is not null then "
                + artifactAlias + "_ot.name when " + artifactAlias + "_oe.ownership_status = 'CONFLICT' then 'CONFLICT' else 'UNOWNED' end";
    }

    /** The joins {@link #labelSql} needs. */
    public String join(String artifactAlias) {
        return " left join ownership_effective_assignment " + artifactAlias + "_oe on " + artifactAlias + "_oe.subject_id = "
                + artifactAlias + ".ownership_subject_id left join team " + artifactAlias + "_ot on " + artifactAlias
                + "_ot.id = " + artifactAlias + "_oe.owner_team_id";
    }

    /** Envelopes of the given artifacts. */
    public Map<UUID, OwnershipEnvelope> envelopes(List<UUID> artifactIds) {
        Map<UUID, OwnershipEnvelope> out = new LinkedHashMap<>();
        for (int from = 0; from < artifactIds.size(); from += OwnershipReadAdapter.MAX_IDS) {
            adapter.forAiArtifacts(artifactIds.subList(from, Math.min(artifactIds.size(), from + OwnershipReadAdapter.MAX_IDS)))
                    .forEach((id, summary) -> out.put(id, new OwnershipEnvelope(summary.ownershipStatus(), summary.ownerTeamId(),
                            summary.ownerTeamName(), summary.sourceKind(), summary.inheritanceDepth(), summary.originSubjectId(), null)));
        }
        return out;
    }

    /** Owner labels of AI findings: the finding's effective team name, CONFLICT or UNOWNED. */
    public Map<UUID, String> findingOwnerLabels(List<UUID> findingIds) {
        if (findingIds.isEmpty()) return Map.of();
        Map<UUID, String> out = new LinkedHashMap<>();
        for (int from = 0; from < findingIds.size(); from += OwnershipReadAdapter.MAX_IDS) {
            List<UUID> batch = findingIds.subList(from, Math.min(findingIds.size(), from + OwnershipReadAdapter.MAX_IDS));
            for (var summary : adapter.forFindings(batch)) {
                String label = "OWNED".equals(summary.ownershipStatus()) && summary.ownerTeamName() != null ? summary.ownerTeamName()
                        : "CONFLICT".equals(summary.ownershipStatus()) ? "CONFLICT" : "UNOWNED";
                out.put(summary.objectId(), label);
            }
        }
        return out;
    }

    /** The AI inventory owner filter predicate; 400 for an unknown status. */
    public String filterPredicate(String alias, UUID teamId, String status) {
        return adapter.aiFilterPredicate(alias, teamId, status);
    }

    /** Envelope for a declared AI-BOM resource: its linked artifact's ownership, or Unowned with the D5 reason. */
    public OwnershipEnvelope forDeclaredResource(UUID linkedArtifactId) {
        if (linkedArtifactId == null) {
            return new OwnershipEnvelope("UNOWNED", null, null, null, null, null, NOT_LINKED_REASON);
        }
        return envelopes(List.of(linkedArtifactId)).get(linkedArtifactId);
    }
}
