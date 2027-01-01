package com.prototype.vulnwatch.service.cbom;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.CbomComponent;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.dto.CbomGovernanceDtos.RuleConfigurationRequest;
import com.prototype.vulnwatch.repo.*;
import com.prototype.vulnwatch.service.*;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.test.util.ReflectionTestUtils;

@ExtendWith(MockitoExtension.class)
class CbomGovernanceServiceTest {
    @Mock CbomRuleConfigurationRepository configs; @Mock CbomComponentRepository components;
    @Mock CbomRiskFindingRepository findings; @Mock CbomAssessmentService assessments;
    @Mock RequestActorService actors; @Mock AuditEventService audit; @Mock CbomRuleLifecycleStore lifecycle;
    Tenant tenant; CbomGovernanceService service;

    @BeforeEach void setUp(){
        tenant=new Tenant();tenant.setId(UUID.randomUUID());
        service=new CbomGovernanceService(configs,components,findings,assessments,actors,audit,new ObjectMapper());
        var registry=new CbomRulePackageRegistry(new ObjectMapper(),"classpath:cbom-rules/index.json");
        service.setRulePackages(registry,new CbomRulePackageService(configs,registry),lifecycle);
    }

    @Test void previewsChangesWithinSafetyBoundsWithoutPersisting(){
        CbomComponent weak=component("RSA",1024);CbomComponent strong=component("RSA",4096);
        when(components.findByTenant_IdAndActiveTrueOrderByNameAsc(tenant.getId())).thenReturn(List.of(weak,strong));
        var preview=service.preview(tenant,new RuleConfigurationRequest(
                Map.of("minimumRsaBits",3072),List.of(),"raise baseline"));
        assertThat(preview.projectedWeakKeyFindings()).isEqualTo(1);
        assertThat(preview.currentWeakKeyFindings()).isEqualTo(1);
        assertThat(preview.safetyBounds()).isNotEmpty();
    }

    @Test void rejectsParametersOutsideApplicationSafetyBounds(){
        assertThatThrownBy(()->service.preview(tenant,new RuleConfigurationRequest(
                Map.of("minimumRsaBits",512),List.of(),"unsafe"))).isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("safety bounds");
    }

    @Test void onlyDirectTenantAdministratorCanActivateConfiguration(){
        when(actors.currentActor()).thenReturn(new RequestActor("support",false,tenant.getId(),"Tenant",
                Set.of("PLATFORM_OWNER"),TenantAccessMode.SUPPORT_WRITE_ENABLED,UUID.randomUUID(),null));
        assertThatThrownBy(()->service.update(tenant,new RuleConfigurationRequest(Map.of(),List.of(),"change")))
                .isInstanceOf(SecurityException.class);
    }

    private CbomComponent component(String primitive,Integer bits){CbomComponent c=new CbomComponent();
        ReflectionTestUtils.setField(c,"id",UUID.randomUUID());c.setName(primitive==null?"Unknown":primitive);c.setPrimitive(primitive);c.setKeySize(bits);
        c.setAssetType(com.prototype.vulnwatch.domain.CbomAssetType.ALGORITHM);c.setComponentFingerprint("fp-"+primitive+"-"+bits);return c;}

    @Test void previewCountsWhatTheEngineWillRaiseUnderTheProposedThresholds(){
        CbomComponent rsa2048=component("RSA",2048);
        when(components.findByTenant_IdAndActiveTrueOrderByNameAsc(tenant.getId())).thenReturn(List.of(rsa2048));
        var preview=service.preview(tenant,new RuleConfigurationRequest(Map.of("minimumRsaBits",3072),List.of(),"raise baseline"));
        assertThat(preview.currentWeakKeyFindings()).isZero();
        assertThat(preview.projectedWeakKeyFindings()).isEqualTo(1);
        assertThat(preview.changedParameters()).containsEntry("minimumRsaBits",java.util.Arrays.asList(2048,3072));
    }

    @Test void tenantParametersOverlayPackageDefaultsWithinBounds(){
        var registry=new CbomRulePackageRegistry(new ObjectMapper(),"classpath:cbom-rules/index.json");
        var packages=new CbomRulePackageService(configs,registry);
        assertThat(packages.parameters(tenant)).isEqualTo(CbomRiskEngine.DEFAULTS);
        var stored=new com.prototype.vulnwatch.domain.CbomRuleConfiguration();stored.setTenantId(tenant.getId());
        stored.setParametersJson("{\"minimumRsaBits\":3072,\"certificateExpiryWarningDays\":5000}");
        when(configs.findById(tenant.getId())).thenReturn(Optional.of(stored));
        assertThat(packages.parameters(tenant)).isEqualTo(new CbomRiskEngine.RuleParameters(3072,90));
    }

    @Test void configurationListsEveryRuleWithThisWorkspacesThresholdsAndOpenFindings(){
        var stored=new com.prototype.vulnwatch.domain.CbomRuleConfiguration();stored.setTenantId(tenant.getId());
        stored.setParametersJson("{\"minimumRsaBits\":3072}");
        when(configs.findById(tenant.getId())).thenReturn(Optional.of(stored));
        when(findings.countOpenByRule(tenant.getId())).thenReturn(List.<Object[]>of(new Object[]{"CBOM-MISSING-USAGE",6L}));
        var rules=service.configuration(tenant).rules();
        assertThat(rules).hasSize(13);
        var rsa=rules.stream().filter(r->r.id().equals("CBOM-WEAK-KEY")).findFirst().orElseThrow();
        assertThat(rsa.severity()).isEqualTo("HIGH");
        assertThat(rsa.mode()).isEqualTo("mandatory");
        assertThat(rsa.condition()).contains("3072 bits").doesNotContain("{");
        assertThat(rsa.recommendation()).contains("RSA-3072");
        var expiring=rules.stream().filter(r->r.id().equals("CBOM-CERT-EXPIRING")).findFirst().orElseThrow();
        assertThat(expiring.condition()).contains("90 days");
        assertThat(expiring.mode()).isEqualTo("optional");
        assertThat(rules).allSatisfy(r->assertThat(r.enabled()).isTrue());
        assertThat(rules.stream().filter(r->r.id().equals("CBOM-MISSING-USAGE")).findFirst().orElseThrow().openFindings()).isEqualTo(6);
        assertThat(rules).allSatisfy(r->{assertThat(r.title()).isNotBlank();assertThat(r.category()).isNotBlank();});
    }

    @Test void previewSaysWhatSwitchingRulesWillDefer(){
        var stored=new com.prototype.vulnwatch.domain.CbomRuleConfiguration();stored.setTenantId(tenant.getId());
        stored.setDisabledRuleIds(new String[]{"CBOM-MISSING-USAGE"});
        when(configs.findById(tenant.getId())).thenReturn(Optional.of(stored));
        var canonical=org.mockito.Mockito.mock(com.prototype.vulnwatch.repo.FindingRepository.class);
        when(canonical.countOpenCryptoFindingsOfRules(tenant,List.of("CBOM-WEAK-KEY"))).thenReturn(4L);
        service.setCanonicalFindings(canonical);
        var preview=service.preview(tenant,new RuleConfigurationRequest(Map.of(),List.of("CBOM-WEAK-KEY"),"off"));
        assertThat(preview.rulesTurnedOff()).containsExactly("CBOM-WEAK-KEY");
        assertThat(preview.rulesTurnedOn()).containsExactly("CBOM-MISSING-USAGE");
        assertThat(preview.findingsToDefer()).isEqualTo(4);
        var unchanged=service.preview(tenant,new RuleConfigurationRequest(Map.of(),null,"thresholds only"));
        assertThat(unchanged.rulesTurnedOff()).isEmpty();
        assertThat(unchanged.rulesTurnedOn()).isEmpty();
    }

    @Test void previewRejectsUnknownRules(){
        assertThatThrownBy(()->service.preview(tenant,new RuleConfigurationRequest(Map.of(),
                List.of("CBOM-NOPE"),"off"))).isInstanceOf(IllegalArgumentException.class).hasMessageContaining("Unknown rule");
    }

    @Test void storedDisabledRulesShowAsOffAndReachTheRuleContext(){
        var stored=new com.prototype.vulnwatch.domain.CbomRuleConfiguration();stored.setTenantId(tenant.getId());
        stored.setDisabledRuleIds(new String[]{"CBOM-MISSING-USAGE","CBOM-WEAK-KEY","CBOM-RETIRED-RULE"});
        when(configs.findById(tenant.getId())).thenReturn(Optional.of(stored));
        when(findings.countOpenByRule(tenant.getId())).thenReturn(List.of());
        var config=service.configuration(tenant);
        assertThat(config.disabledRuleIds()).containsExactly("CBOM-MISSING-USAGE","CBOM-WEAK-KEY","CBOM-RETIRED-RULE");
        assertThat(config.rules()).filteredOn(r->!r.enabled()).extracting(r->r.id()).containsExactlyInAnyOrder("CBOM-MISSING-USAGE","CBOM-WEAK-KEY");
        var registry=new CbomRulePackageRegistry(new ObjectMapper(),"classpath:cbom-rules/index.json");
        var context=new CbomRulePackageService(configs,registry).context(tenant);
        assertThat(context.disabledRuleIds()).containsExactlyInAnyOrder("CBOM-MISSING-USAGE","CBOM-WEAK-KEY");
        assertThat(context.runs("CBOM-WEAK-KEY")).isFalse();
    }
}
