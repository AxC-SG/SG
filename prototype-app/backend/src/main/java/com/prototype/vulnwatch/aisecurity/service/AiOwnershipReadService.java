package com.prototype.vulnwatch.aisecurity.service;

import com.prototype.vulnwatch.aisecurity.service.AiSecurityApiService.OwnershipEnvelope;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter.AiArtifactOwnership;
import io.micrometer.core.instrument.MeterRegistry;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Component;

/**
 * Single entry point for AI Grid ownership reads (Ownership Release 3, F1). Everything is gated on the AI read wave
 * ({@code app.ownership.read-waves.ai}) and AI_GRID authority through {@link OwnershipReadAdapter}: when either is off
 * the envelope is LEGACY_PENDING_MIGRATION and every SQL reader keeps its legacy {@code owner_name} text, unchanged.
 * Owner names are joined from {@code team} at read time and never copied into AI rows.
 */
@Component
public class AiOwnershipReadService {

    /** Why a declared AI-BOM resource without a linked artifact has no owner (decision D5). */
    public static final String NOT_LINKED_REASON = "not linked to an AI artifact";

    static final String MISMATCH_METRIC = "ownership.ai.read.legacy_label_mismatch";

    private final OwnershipReadAdapter adapter;
    private final ObjectProvider<MeterRegistry> meters;

    public AiOwnershipReadService(OwnershipReadAdapter adapter, ObjectProvider<MeterRegistry> meters) {
        this.adapter = adapter;
        this.meters = meters;
    }

    /** True when AI readers use canonical ownership for the current tenant. Must run in a tenant context. */
    public boolean canonical() {
        return adapter.aiCanonical();
    }

    /**
     * The owner label of an AI artifact for SQL readers. Legacy: {@code coalesce(<a>.owner_name, 'UNOWNED')} as before.
     * Canonical: the effective team's name, CONFLICT, or UNOWNED. Requires {@link #join(String)} on the same alias.
     */
    public String labelSql(String artifactAlias, boolean canonical) {
        if (!canonical) return "coalesce(" + artifactAlias + ".owner_name,'UNOWNED')";
        return "case when " + artifactAlias + "_oe.ownership_status = 'OWNED' and " + artifactAlias + "_ot.name is not null then "
                + artifactAlias + "_ot.name when " + artifactAlias + "_oe.ownership_status = 'CONFLICT' then 'CONFLICT' else 'UNOWNED' end";
    }

    /** The joins {@link #labelSql} needs; empty while legacy. */
    public String join(String artifactAlias, boolean canonical) {
        if (!canonical) return "";
        return " left join ownership_effective_assignment " + artifactAlias + "_oe on " + artifactAlias + "_oe.subject_id = "
                + artifactAlias + ".ownership_subject_id left join team " + artifactAlias + "_ot on " + artifactAlias
                + "_ot.id = " + artifactAlias + "_oe.owner_team_id";
    }

    /** Envelopes of the given artifacts; every row is LEGACY_PENDING_MIGRATION while the wave or domain is off. */
    public Map<UUID, OwnershipEnvelope> envelopes(List<UUID> artifactIds) {
        Map<UUID, AiArtifactOwnership> rows = new LinkedHashMap<>();
        for (int from = 0; from < artifactIds.size(); from += OwnershipReadAdapter.MAX_IDS) {
            rows.putAll(adapter.forAiArtifacts(artifactIds.subList(from, Math.min(artifactIds.size(), from + OwnershipReadAdapter.MAX_IDS))));
        }
        Map<UUID, OwnershipEnvelope> out = new LinkedHashMap<>();
        long mismatches = 0;
        for (Map.Entry<UUID, AiArtifactOwnership> entry : rows.entrySet()) {
            var summary = entry.getValue().summary();
            if (!"CANONICAL".equals(summary.authorityState())) {
                out.put(entry.getKey(), new OwnershipEnvelope("LEGACY_PENDING_MIGRATION", "AI_GRID", null, null, null));
                continue;
            }
            out.put(entry.getKey(), new OwnershipEnvelope("CANONICAL", "AI_GRID", summary.ownershipStatus(), summary.ownerTeamId(),
                    summary.ownerTeamName(), summary.sourceKind(), summary.inheritanceDepth(), summary.originSubjectId(), null));
            if (mismatch(entry.getValue().legacyOwnerLabel(), summary.ownerTeamName())) mismatches++;
        }
        if (mismatches > 0) recordMismatches(mismatches);
        return out;
    }

    /**
     * Owner labels of AI findings under the AI wave: the finding's effective team name, CONFLICT or UNOWNED. Empty while
     * the wave or AI_GRID authority is off, so callers keep the legacy {@code owner_group}.
     */
    public Map<UUID, String> findingOwnerLabels(List<UUID> findingIds) {
        if (findingIds.isEmpty() || !canonical()) return Map.of();
        Map<UUID, String> out = new LinkedHashMap<>();
        for (int from = 0; from < findingIds.size(); from += OwnershipReadAdapter.MAX_IDS) {
            List<UUID> batch = findingIds.subList(from, Math.min(findingIds.size(), from + OwnershipReadAdapter.MAX_IDS));
            for (var summary : adapter.forFindings(OwnershipReadAdapter.Consumer.AI, batch)) {
                String label = !"CANONICAL".equals(summary.authorityState()) ? summary.legacyOwnerLabel()
                        : "OWNED".equals(summary.ownershipStatus()) && summary.ownerTeamName() != null ? summary.ownerTeamName()
                        : "CONFLICT".equals(summary.ownershipStatus()) ? "CONFLICT" : "UNOWNED";
                out.put(summary.objectId(), label);
            }
        }
        return out;
    }

    /** The AI inventory owner filter predicate; 409 until the wave is canonical, 400 for an unknown status. */
    public String filterPredicate(String alias, UUID teamId, String status) {
        return adapter.aiFilterPredicate(alias, teamId, status);
    }

    /** Envelope for a declared AI-BOM resource: its linked artifact's ownership, or Unowned with the D5 reason. */
    public OwnershipEnvelope forDeclaredResource(UUID linkedArtifactId) {
        if (!canonical()) return null;
        if (linkedArtifactId == null) {
            return new OwnershipEnvelope("CANONICAL", "AI_GRID", "UNOWNED", null, null, null, null, null, NOT_LINKED_REASON);
        }
        return envelopes(List.of(linkedArtifactId)).get(linkedArtifactId);
    }

    /** A canonical team that differs from the legacy label, ignoring case. A missing label is not a mismatch. */
    static boolean mismatch(String legacyLabel, String canonicalTeam) {
        if (legacyLabel == null || legacyLabel.isBlank()) return false;
        return canonicalTeam == null || !legacyLabel.strip().equalsIgnoreCase(canonicalTeam.strip());
    }

    private void recordMismatches(long count) {
        MeterRegistry registry = meters.getIfAvailable();
        UUID tenant = TenantContext.getCurrentTenantId();
        if (registry == null || tenant == null) return;
        registry.counter(MISMATCH_METRIC, "tenant", tenant.toString()).increment(count);
    }
}
