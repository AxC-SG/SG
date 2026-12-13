package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.dto.EcosystemMatchRateResponse;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Measures, per ecosystem and summed over the active tenants, how components identified by package URL and version
 * meet advisory package targets (`matched_by` {@code advisory-pkg-*}) and how the resulting findings fare. Each tenant
 * is read in its own context and read-only transaction with a statement timeout; a tenant that fails is counted and
 * skipped. Only counts leave a tenant.
 */
@Service
public class EcosystemMatchRateService {

    private static final Logger LOG = LoggerFactory.getLogger(EcosystemMatchRateService.class);
    static final String STATEMENT_TIMEOUT = "20s";

    /** Per-ecosystem component counts over active, identified components. */
    static final String COMPONENTS_SQL = """
            WITH identified AS (
                SELECT c.id, lower(c.ecosystem) AS ecosystem
                  FROM inventory_components c
                 WHERE c.component_status = 'ACTIVE' AND c.purl <> '' AND coalesce(c.version, '') <> ''
            ), advisory AS (
                SELECT s.component_id,
                       bool_or(s.applicability_state = 'APPLICABLE') AS applicable,
                       bool_or(EXISTS (SELECT 1 FROM findings f
                                        WHERE f.component_id = s.component_id
                                          AND f.vulnerability_id = s.vulnerability_id)) AS has_finding
                  FROM component_vulnerability_states s
                  JOIN identified i ON i.id = s.component_id
                 WHERE s.matched_by LIKE 'advisory-pkg-%'
                 GROUP BY s.component_id
            )
            SELECT i.ecosystem,
                   count(*) AS identified,
                   count(a.component_id) AS matched,
                   count(*) FILTER (WHERE a.applicable) AS applicable,
                   count(*) FILTER (WHERE a.has_finding) AS with_findings
              FROM identified i
              LEFT JOIN advisory a ON a.component_id = i.id
             GROUP BY i.ecosystem
            """;

    /** Findings on advisory package matches, and how many were closed or excepted as false positives. */
    static final String FINDINGS_SQL = """
            SELECT lower(c.ecosystem) AS ecosystem,
                   count(*) AS findings,
                   count(*) FILTER (WHERE f.closed_reason = 'MANUAL_FALSE_POSITIVE'
                                       OR f.exception_type = 'FALSE_POSITIVE') AS false_positives
              FROM findings f
              JOIN component_vulnerability_states s
                ON s.component_id = f.component_id AND s.vulnerability_id = f.vulnerability_id
               AND s.matched_by LIKE 'advisory-pkg-%'
              JOIN inventory_components c ON c.id = f.component_id
             GROUP BY lower(c.ecosystem)
            """;

    private final TenantService tenants;
    private final TenantSchemaExecutionService scoped;
    private final JdbcTemplate jdbc;
    private final TransactionTemplate readOnly;

    public EcosystemMatchRateService(TenantService tenants, TenantSchemaExecutionService scoped, JdbcTemplate jdbc,
                                     PlatformTransactionManager transactions) {
        this.tenants = tenants;
        this.scoped = scoped;
        this.jdbc = jdbc;
        this.readOnly = new TransactionTemplate(transactions);
        this.readOnly.setReadOnly(true);
    }

    public EcosystemMatchRateResponse measure() {
        Map<String, long[]> totals = new TreeMap<>();
        int measured = 0;
        int failed = 0;
        for (Tenant tenant : TenantContext.runAsPlatform(tenants::listActiveTenants)) {
            try {
                Map<String, long[]> counts = scoped.run(tenant, () -> readOnly.execute(status -> measureCurrentTenant()));
                counts.forEach((ecosystem, values) -> {
                    long[] sum = totals.computeIfAbsent(ecosystem, ignored -> new long[6]);
                    for (int i = 0; i < sum.length; i++) sum[i] += values[i];
                });
                measured++;
            } catch (RuntimeException ex) {
                failed++;
                LOG.warn("Ecosystem match rate could not be measured for tenant {}: {}", tenant.getId(), ex.getMessage());
            }
        }
        List<EcosystemMatchRateResponse.Ecosystem> rows = new ArrayList<>();
        totals.forEach((ecosystem, v) -> rows.add(new EcosystemMatchRateResponse.Ecosystem(ecosystem,
                v[0], v[1], v[2], v[3], v[4], v[5], percent(v[1], v[0]), percent(v[5], v[4]))));
        rows.sort(Comparator.comparingLong(EcosystemMatchRateResponse.Ecosystem::identifiedComponents).reversed()
                .thenComparing(EcosystemMatchRateResponse.Ecosystem::ecosystem));
        return new EcosystemMatchRateResponse(Instant.now(), measured, failed, rows);
    }

    /** Counts per ecosystem in the current tenant: identified, matched, applicable, with findings, findings, false positives. */
    Map<String, long[]> measureCurrentTenant() {
        jdbc.execute("SET LOCAL statement_timeout = '" + STATEMENT_TIMEOUT + "'");
        Map<String, long[]> counts = new TreeMap<>();
        jdbc.query(COMPONENTS_SQL, rs -> {
            long[] v = counts.computeIfAbsent(rs.getString("ecosystem"), ignored -> new long[6]);
            v[0] = rs.getLong("identified");
            v[1] = rs.getLong("matched");
            v[2] = rs.getLong("applicable");
            v[3] = rs.getLong("with_findings");
        });
        jdbc.query(FINDINGS_SQL, rs -> {
            long[] v = counts.computeIfAbsent(rs.getString("ecosystem"), ignored -> new long[6]);
            v[4] = rs.getLong("findings");
            v[5] = rs.getLong("false_positives");
        });
        return counts;
    }

    private static double percent(long part, long whole) {
        return whole == 0 ? 0.0 : Math.round(part * 1000.0 / whole) / 10.0;
    }
}
