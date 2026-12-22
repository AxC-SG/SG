package com.prototype.vulnwatch.service.cbom;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.CbomCryptoFunctionClass;
import com.prototype.vulnwatch.domain.Tenant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * The migration view of one CBOM finding (plan F8): the profile's dates for its function, the stamped due date and
 * replacement, the application's HNDL urgency and library blockers, and the campaigns the canonical finding is in.
 */
@Service
public class CbomMigrationService {

    public record Campaign(UUID id, String name, String status) { }

    public record Migration(UUID cbomFindingId, String ruleId, String functionClass, String profileId, String profileName,
                            LocalDate dueDate, LocalDate deprecateAfter, LocalDate disallowAfter, String recommendedReplacement,
                            UUID assetId, String applicationState, boolean hndlExposed, List<String> libraryBlockers,
                            List<Campaign> campaigns) { }

    private final JdbcTemplate jdbc;
    private final ObjectMapper mapper;
    private final PqcPolicyProfileService profiles;

    public CbomMigrationService(JdbcTemplate jdbc, ObjectMapper mapper, PqcPolicyProfileService profiles) {
        this.jdbc = jdbc;
        this.mapper = mapper;
        this.profiles = profiles;
    }

    @Transactional(readOnly = true)
    public Optional<Migration> migration(Tenant tenant, UUID cbomFindingId, UUID canonicalFindingId) {
        List<Map<String, Object>> rows = jdbc.queryForList("""
                select r.rule_id, r.due_date, r.profile_id, r.recommended_replacement, c.crypto_function_class, c.asset_id
                  from cbom_risk_findings r join cbom_components c on c.id = r.cbom_component_id and c.tenant_id = r.tenant_id
                 where r.tenant_id = ? and r.id = ?
                """, tenant.getId(), cbomFindingId);
        if (rows.isEmpty()) return Optional.empty();
        Map<String, Object> row = rows.get(0);
        String function = (String) row.get("crypto_function_class");
        PqcPolicyProfileService.Profile profile = profiles.selection(tenant).effective();
        // Signatures keep their own dates; every other function follows key establishment, as the deadline stamp does.
        CbomCryptoFunctionClass dated = CbomCryptoFunctionClass.SIGNATURE.name().equals(function)
                ? CbomCryptoFunctionClass.SIGNATURE : CbomCryptoFunctionClass.KEY_ESTABLISHMENT;
        PqcPolicyProfileService.Deadline deadline = profile.deadlines().get(dated);
        UUID assetId = (UUID) row.get("asset_id");
        String state = null;
        boolean hndl = false;
        List<String> libraryBlockers = new ArrayList<>();
        if (assetId != null) {
            List<Map<String, Object>> readiness = jdbc.queryForList(
                    "select state, hndl_exposed, blockers::text blockers from cbom_application_readiness where tenant_id = ? and asset_id = ?",
                    tenant.getId(), assetId);
            if (!readiness.isEmpty()) {
                state = (String) readiness.get(0).get("state");
                hndl = Boolean.TRUE.equals(readiness.get(0).get("hndl_exposed"));
                for (JsonNode blocker : read((String) readiness.get(0).get("blockers"))) {
                    if (blocker.path("kind").asText().startsWith("LIBRARY_")) libraryBlockers.add(blocker.path("detail").asText());
                }
            }
        }
        List<Campaign> campaigns = canonicalFindingId == null ? List.of() : jdbc.query("""
                select c.id, c.name, c.status from campaign_findings f join campaigns c on c.id = f.campaign_id and c.tenant_id = f.tenant_id
                 where f.tenant_id = ? and f.finding_id = ? order by c.name
                """, (rs, n) -> new Campaign(rs.getObject("id", UUID.class), rs.getString("name"), rs.getString("status")),
                tenant.getId(), canonicalFindingId);
        java.sql.Date due = (java.sql.Date) row.get("due_date");
        return Optional.of(new Migration(cbomFindingId, (String) row.get("rule_id"), function,
                row.get("profile_id") == null ? profile.id() : (String) row.get("profile_id"), profile.name(),
                due == null ? null : due.toLocalDate(), deadline == null ? null : deadline.deprecateAfter(),
                deadline == null ? null : deadline.disallowAfter(), (String) row.get("recommended_replacement"), assetId, state, hndl,
                List.copyOf(libraryBlockers), campaigns));
    }

    private JsonNode read(String json) {
        try {
            return json == null ? mapper.createArrayNode() : mapper.readTree(json);
        } catch (java.io.IOException e) {
            return mapper.createArrayNode();
        }
    }
}
