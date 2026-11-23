package com.prototype.vulnwatch.controller;

import static com.prototype.vulnwatch.support.AuthRequest.authedGet;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.Asset;
import com.prototype.vulnwatch.domain.AssetType;
import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.FindingExceptionType;
import com.prototype.vulnwatch.domain.FindingStatus;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.domain.VulnerabilitySource;
import com.prototype.vulnwatch.repo.AssetRepository;
import com.prototype.vulnwatch.repo.FindingRepository;
import com.prototype.vulnwatch.repo.VulnerabilityRepository;
import com.prototype.vulnwatch.service.FindingListProjectionService;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresControllerIntegrationTest;
import com.prototype.vulnwatch.support.PostgresITSupport;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/**
 * The exception filters (Ownership Release 3, B7) select findings by exception type, state, suppression rule and
 * expiring-soon window. The offset list path (JPA specifications) and the cursor and summary path (projection SQL) are
 * two hand-written predicate builders, so every case runs through both and must agree.
 */
@PostgresControllerIntegrationTest
class FindingExceptionFiltersPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("finding_exception_filters");
    private static final AtomicLong SEQUENCE = new AtomicLong();

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @Autowired private MockMvc mvc;
    @Autowired private ObjectMapper json;
    @Autowired private TenantService tenantService;
    @Autowired private AssetRepository assets;
    @Autowired private FindingRepository findings;
    @Autowired private VulnerabilityRepository vulnerabilities;
    @Autowired private FindingListProjectionService projection;

    private record Seed(Asset asset, Finding open, Finding deferredSoon, Finding deferredLater, Finding falsePositive,
                        Finding acceptedRiskSoon, Finding expired, Finding legacyUntyped, Finding ruleSuppressed, UUID ruleId) { }

    @Test
    void expiringSoonFilterReturnsOnlyWithinWindow() throws Exception {
        Seed seed = seed();

        // Default window is 14 days: the 5-day and 10-day expiries, not the 40-day, expired, no-expiry or open ones.
        assertThat(ids(seed, "expiringSoon", "true")).containsExactlyInAnyOrder(
                seed.deferredSoon().getId(), seed.acceptedRiskSoon().getId());
        // A 3-day window keeps neither the 5-day nor the 10-day expiry.
        assertThat(ids(seed, "expiringSoon", "true", "expiringSoonDays", "3")).isEmpty();
        // A 45-day window adds the 40-day deferral, still not the expired one.
        assertThat(ids(seed, "expiringSoon", "true", "expiringSoonDays", "45")).contains(seed.deferredLater().getId())
                .doesNotContain(seed.expired().getId(), seed.falsePositive().getId(), seed.open().getId());
        // Without the flag the days alone select nothing extra.
        assertThat(ids(seed, "expiringSoonDays", "3")).hasSize(8);
    }

    @Test
    void exceptionTypeFilterSelectsSuppressedFindingsByType() throws Exception {
        Seed seed = seed();

        assertThat(ids(seed, "exceptionType", "FALSE_POSITIVE")).containsExactly(seed.falsePositive().getId());
        assertThat(ids(seed, "exceptionType", "ACCEPTED_RISK")).containsExactly(seed.acceptedRiskSoon().getId());
        // A stored type of DEFERRED and a row with no stored type both read as DEFERRED.
        assertThat(ids(seed, "exceptionType", "DEFERRED")).containsExactlyInAnyOrder(
                seed.deferredSoon().getId(), seed.deferredLater().getId(), seed.expired().getId(),
                seed.legacyUntyped().getId(), seed.ruleSuppressed().getId());
        assertThat(ids(seed, "exceptionType", "FALSE_POSITIVE", "exceptionType", "ACCEPTED_RISK")).containsExactlyInAnyOrder(
                seed.falsePositive().getId(), seed.acceptedRiskSoon().getId());
        assertThat(ids(seed, "exceptionType", "NOT_A_TYPE")).isEmpty();
    }

    @Test
    void exceptionStateFilterSeparatesActiveFromExpired() throws Exception {
        Seed seed = seed();

        assertThat(ids(seed, "exceptionState", "EXPIRED")).containsExactly(seed.expired().getId());
        assertThat(ids(seed, "exceptionState", "ACTIVE")).doesNotContain(seed.expired().getId(), seed.open().getId())
                .contains(seed.falsePositive().getId(), seed.deferredSoon().getId());
        assertThat(ids(seed, "exceptionState", "REQUESTED")).isEmpty();
    }

    @Test
    void suppressionRuleFilterSelectsOnlyRuleSuppressedFindings() throws Exception {
        Seed seed = seed();

        assertThat(ids(seed, "suppressionRuleId", seed.ruleId().toString())).containsExactly(seed.ruleSuppressed().getId());
        assertThat(ids(seed, "suppressionRuleId", UUID.randomUUID().toString())).isEmpty();
    }

    private Seed seed() {
        Tenant tenant = tenantService.getDefaultTenant();
        String suffix = "exc-" + SEQUENCE.incrementAndGet() + "-" + UUID.randomUUID().toString().substring(0, 6);
        Asset asset = new Asset();
        asset.setTenant(tenant);
        asset.setType(AssetType.APPLICATION);
        asset.setName("exception-filter-" + suffix);
        asset.setIdentifier("exception-filter-" + suffix);
        asset = assets.save(asset);
        UUID ruleId = UUID.randomUUID();
        Instant now = Instant.now();
        Seed seed = new Seed(asset,
                finding(tenant, asset, FindingStatus.OPEN, null, null, null),
                finding(tenant, asset, FindingStatus.SUPPRESSED, FindingExceptionType.DEFERRED, now.plus(5, ChronoUnit.DAYS), null),
                finding(tenant, asset, FindingStatus.SUPPRESSED, FindingExceptionType.DEFERRED, now.plus(40, ChronoUnit.DAYS), null),
                finding(tenant, asset, FindingStatus.SUPPRESSED, FindingExceptionType.FALSE_POSITIVE, null, null),
                finding(tenant, asset, FindingStatus.SUPPRESSED, FindingExceptionType.ACCEPTED_RISK, now.plus(10, ChronoUnit.DAYS), null),
                finding(tenant, asset, FindingStatus.SUPPRESSED, FindingExceptionType.DEFERRED, now.minus(2, ChronoUnit.DAYS), null),
                finding(tenant, asset, FindingStatus.SUPPRESSED, null, null, null),
                finding(tenant, asset, FindingStatus.SUPPRESSED, null, now.plus(60, ChronoUnit.DAYS), ruleId),
                ruleId);
        projection.refreshTenant(tenant);
        return seed;
    }

    private Finding finding(Tenant tenant, Asset asset, FindingStatus status, FindingExceptionType type, Instant until, UUID ruleId) {
        Vulnerability vulnerability = new Vulnerability();
        vulnerability.setExternalId("CVE-2099-" + UUID.randomUUID().toString().substring(0, 8));
        vulnerability.setSource(VulnerabilitySource.NVD);
        vulnerability.setTitle("Exception filter test CVE");
        vulnerability.setSeverity("HIGH");
        vulnerability.setCvssScore(8.0);
        vulnerability.setLastModifiedAt(Instant.now());
        Finding finding = new Finding();
        finding.setTenant(tenant);
        finding.setAsset(asset);
        finding.setVulnerability(vulnerabilities.save(vulnerability));
        finding.setStatus(status);
        finding.setRiskScore(5.0);
        finding.setMatchedBy("exception-filter-it");
        if (status == FindingStatus.SUPPRESSED) {
            finding.setExceptionType(type);
            finding.setSuppressionReason("reason");
            finding.setSuppressedUntil(until);
            finding.setSuppressedByRuleId(ruleId);
        }
        return findings.save(finding);
    }

    /** The ids both list paths return for this seed's asset plus the extra params; they must agree, and so must the summary. */
    private List<UUID> ids(Seed seed, String... params) throws Exception {
        List<UUID> offset = idsFrom(seed, "size", "50", params);
        List<UUID> cursor = idsFrom(seed, "limit", "50", params);
        assertThat(cursor).as("cursor path agrees with the offset path for %s", List.of(params))
                .containsExactlyInAnyOrderElementsOf(offset);
        MockHttpServletRequestBuilder summary = authedGet("/api/findings/summary").param("assetName", seed.asset().getName());
        addParams(summary, params);
        JsonNode counts = json.readTree(mvc.perform(summary).andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        assertThat(counts.path("openCount").asInt()).as("summary agrees on the open count for %s", List.of(params))
                .isEqualTo(offset.contains(seed.open().getId()) ? 1 : 0);
        return offset;
    }

    private List<UUID> idsFrom(Seed seed, String pagingParam, String pagingValue, String[] params) throws Exception {
        MockHttpServletRequestBuilder request = authedGet("/api/findings").param("assetName", seed.asset().getName())
                .param(pagingParam, pagingValue);
        addParams(request, params);
        JsonNode body = json.readTree(mvc.perform(request).andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        List<UUID> result = new ArrayList<>();
        body.path("items").forEach(item -> result.add(UUID.fromString(item.path("id").asText())));
        return result;
    }

    private static void addParams(MockHttpServletRequestBuilder request, String[] params) {
        for (int i = 0; i < params.length; i += 2) {
            request.param(params[i], params[i + 1]);
        }
    }
}
