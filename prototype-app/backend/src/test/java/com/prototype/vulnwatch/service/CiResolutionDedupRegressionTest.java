package com.prototype.vulnwatch.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.client.http.OutboundHttpClient;
import com.prototype.vulnwatch.client.http.OutboundPolicyDefaults;
import com.prototype.vulnwatch.client.http.OutboundPolicyFactory;
import com.prototype.vulnwatch.domain.Asset;
import com.prototype.vulnwatch.domain.AssetState;
import com.prototype.vulnwatch.domain.AssetType;
import com.prototype.vulnwatch.domain.BusinessCriticality;
import com.prototype.vulnwatch.domain.Ci;
import com.prototype.vulnwatch.domain.CiAlias;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.repo.AssetRepository;
import com.prototype.vulnwatch.repo.CiAliasRepository;
import com.prototype.vulnwatch.repo.CiRepository;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.client.RestTemplate;

/**
 * Regression tests for the asset dedup Phase 0 defects in {@link CiResolutionService}: each failed before the fix.
 * D1 (IP cut to "10"), D2 (ambiguous alias still matched), D3 (FQDN matched another domain through its short name),
 * D5 (generic names used as match keys) and D8 (SSM package rows reset the EC2 asset).
 */
class CiResolutionDedupRegressionTest {

    private Tenant tenant;
    private CiResolutionService service;
    private Map<String, List<CiAlias>> aliasesByName;
    private Map<String, Ci> ciBySysId;
    private Map<String, Asset> assetsByIdentifier;

    @BeforeEach
    void setUp() {
        tenant = new Tenant();
        tenant.setId(UUID.randomUUID());
        tenant.setName("Dedup");
        AssetRepository assetRepository = mock(AssetRepository.class);
        CiRepository ciRepository = mock(CiRepository.class);
        CiAliasRepository ciAliasRepository = mock(CiAliasRepository.class);
        TenantSchemaExecutionService schemas = mock(TenantSchemaExecutionService.class);
        when(assetRepository.save(any(Asset.class))).thenAnswer(invocation -> invocation.getArgument(0));
        when(ciRepository.save(any(Ci.class))).thenAnswer(invocation -> invocation.getArgument(0));
        when(ciAliasRepository.save(any(CiAlias.class))).thenAnswer(invocation -> invocation.getArgument(0));
        doAnswer(invocation -> invocation.<java.util.function.Supplier<?>>getArgument(1).get())
                .when(schemas).run(any(Tenant.class), any(java.util.function.Supplier.class));
        service = new CiResolutionService(ciRepository, ciAliasRepository, assetRepository,
                new OutboundHttpClient(new RestTemplate()),
                new OutboundPolicyFactory(new OutboundPolicyDefaults(0L, 1, 1L, 60_000L, true, true)),
                new ObjectMapper(), mock(ServiceNowCmdbConfigService.class), schemas);
        aliasesByName = new LinkedHashMap<>();
        ciBySysId = new LinkedHashMap<>();
        assetsByIdentifier = new LinkedHashMap<>();
    }

    private CiResolutionService.BatchResolutionContext context() {
        return new CiResolutionService.BatchResolutionContext(tenant, "csv", ciBySysId, assetsByIdentifier, new LinkedHashMap<>(),
                aliasesByName);
    }

    private Ci existingCi(String sysId, String alias, String sourceSystem) {
        Asset asset = new Asset();
        asset.setTenant(tenant);
        asset.setType(AssetType.HOST);
        asset.setIdentifier("ci:" + sysId);
        asset.setName(alias);
        Ci ci = new Ci();
        ci.setTenant(tenant);
        ci.setSysId(sysId);
        ci.setAsset(asset);
        ReflectionTestUtils.setField(ci, "id", UUID.randomUUID());
        CiAlias row = new CiAlias();
        row.setTenant(tenant);
        row.setCi(ci);
        row.setNormalizedAliasName(alias);
        row.setSourceSystem(sourceSystem);
        row.setConfidence(1.0);
        aliasesByName.computeIfAbsent(alias, k -> new ArrayList<>()).add(row);
        return ci;
    }

    private CiResolutionService.Resolution resolve(String hostName) {
        return service.resolve(context(), tenant, null, hostName, null, CiResolutionService.OwnershipDetails.empty(),
                BusinessCriticality.MEDIUM, "csv");
    }

    @Test
    void d1IpAddressDoesNotMatchTheCiThatOwnsTheAliasTen() {
        Ci tenCi = existingCi("sn-10", "10", "servicenow");
        CiResolutionService.Resolution resolution = resolve("10.0.0.7");
        assertThat(resolution.ci()).isNotSameAs(tenCi);
        assertThat(resolution.resolutionMethod()).isEqualTo("fallback-alias");
        assertThat(CiResolutionService.shortAlias("10.0.0.5")).isNull();
    }

    @Test
    void d2AmbiguousAliasMatchesNothing() {
        Ci first = existingCi("sn-a", "web-01", "servicenow");
        Ci second = existingCi("sn-b", "web-01", "sccm");
        CiResolutionService.Resolution resolution = resolve("web-01");
        assertThat(resolution.ci()).isNotSameAs(first).isNotSameAs(second);
        assertThat(resolution.ci().getSysId()).isEqualTo("csv:web-01");
    }

    @Test
    void unambiguousAliasStillMatches() {
        Ci only = existingCi("sn-a", "walrus-server", "servicenow");
        assertThat(resolve("walrus-server").ci()).isSameAs(only);
    }

    @Test
    void d3FqdnDoesNotMatchTheSameShortNameInAnotherDomain() {
        Ci corpB = existingCi("sn-b", "web-01", "servicenow");
        existingCi("sn-b", "web-01.corp-b.com", "servicenow");
        CiResolutionService.Resolution resolution = resolve("web-01.corp-a.com");
        assertThat(resolution.ci()).isNotSameAs(corpB);
    }

    @Test
    void d5GenericNamesAreNotMatchKeys() {
        Ci localhost = existingCi("sn-l", "localhost", "servicenow");
        assertThat(resolve("localhost").ci()).isNotSameAs(localhost);
        assertThat(CiResolutionService.shortAlias("localhost.localdomain")).isNull();
        assertThat(CiResolutionService.shortAlias("web-01.corp-a.com")).isEqualTo("web-01");
    }

    @Test
    void d8PackageRowsKeepTheStateCriticalityAndOwnersOfACloudHost() {
        String sysId = "arn:aws:ec2:us-east-1:123456789012:instance/i-0abc123def4567890";
        Asset ec2 = new Asset();
        ec2.setTenant(tenant);
        ec2.setType(AssetType.HOST);
        ec2.setIdentifier(sysId);
        ec2.setName("walrus-server");
        ec2.setCloudProvider("aws");
        ec2.setState(AssetState.INACTIVE);
        ec2.setBusinessCriticality(BusinessCriticality.CRITICAL);
        ec2.setOwnerEmail("owner@example.com");
        ReflectionTestUtils.setField(ec2, "id", UUID.randomUUID());
        Ci ci = new Ci();
        ci.setTenant(tenant);
        ci.setSysId(sysId);
        ci.setAsset(ec2);
        ciBySysId.put(sysId, ci);

        CiResolutionService.Resolution resolution = service.resolve(context(), tenant, sysId, "ip-10-0-0-5", null,
                CiResolutionService.OwnershipDetails.empty(), BusinessCriticality.MEDIUM, "aws");

        Asset after = resolution.ci().getAsset();
        assertThat(after.getState()).isEqualTo(AssetState.INACTIVE);
        assertThat(after.getBusinessCriticality()).isEqualTo(BusinessCriticality.CRITICAL);
        assertThat(after.getOwnerEmail()).isEqualTo("owner@example.com");
        assertThat(after.getName()).isEqualTo("walrus-server");
        assertThat(after.getLastCmdbSyncAt()).isNotNull();
    }
}
