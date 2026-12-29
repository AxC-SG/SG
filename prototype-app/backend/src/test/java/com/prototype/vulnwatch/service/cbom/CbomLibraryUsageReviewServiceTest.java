package com.prototype.vulnwatch.service.cbom;
import static org.assertj.core.api.Assertions.*;
import static org.mockito.Mockito.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.Tenant;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.server.ResponseStatusException;
class CbomLibraryUsageReviewServiceTest {
    private static final UUID BOM=UUID.randomUUID();
    private static final CbomLibraryUsageReviewService.Source SOURCE=new CbomLibraryUsageReviewService.Source(
        "https://github.com/example/app","a".repeat(40),"lib/usage.ts",10,"b".repeat(64));
    private static CbomLibraryUsageReviewService.Review review(CbomLibraryUsageReviewService.Usage usage,List<UUID> ids) {
        return new CbomLibraryUsageReviewService.Review(BOM,"c".repeat(64),usage,"Pinned source usage reviewed",List.of(SOURCE),ids);
    }
    @Test void requiresPinnedSourceEvidenceAndAlgorithmReferences() {
        assertThatCode(()->CbomLibraryUsageReviewService.validate(review(CbomLibraryUsageReviewService.Usage.DEVELOPMENT_ONLY,List.of()))).doesNotThrowAnyException();
        assertThatThrownBy(()->CbomLibraryUsageReviewService.validate(review(CbomLibraryUsageReviewService.Usage.CLASSICAL_PUBLIC_KEY,List.of()))).isInstanceOf(ResponseStatusException.class);
        var invalid=new CbomLibraryUsageReviewService.Review(BOM,"c".repeat(64),CbomLibraryUsageReviewService.Usage.DEVELOPMENT_ONLY,"review",List.of(new CbomLibraryUsageReviewService.Source(SOURCE.repository(),SOURCE.revision(),"../secret",2,SOURCE.sha256())),List.of());
        assertThatThrownBy(()->CbomLibraryUsageReviewService.validate(invalid)).isInstanceOf(ResponseStatusException.class);
    }
    @Test void nonSecurityHashCannotHidePublicKeyUsage() {
        assertThat(CbomLibraryUsageReviewService.matches(CbomLibraryUsageReviewService.Usage.NON_SECURITY_HASH,"QUANTUM_VULNERABLE","SIGNATURE")).isFalse();
        assertThat(CbomLibraryUsageReviewService.matches(CbomLibraryUsageReviewService.Usage.NON_SECURITY_HASH,"CLASSICALLY_WEAK","HASH_MAC")).isTrue();
        assertThat(CbomLibraryUsageReviewService.matches(CbomLibraryUsageReviewService.Usage.CLASSICAL_PUBLIC_KEY,"UNKNOWN","SIGNATURE")).isFalse();
        assertThat(CbomLibraryUsageReviewService.matches(CbomLibraryUsageReviewService.Usage.CLASSICAL_PUBLIC_KEY,"QUANTUM_VULNERABLE","SIGNATURE")).isTrue();
    }
    @Test void sourceReviewDoesNotBecomePqcCapabilityOrHideCatalogUpgrade() {
        var stored=new CbomLibraryUsageReviewService.Stored(review(CbomLibraryUsageReviewService.Usage.DEVELOPMENT_ONLY,List.of()),"reviewer");
        var unknown=new CryptoLibraryCatalogService.Assessment("sshpk","1.18.0",CryptoLibraryCatalogService.LibraryStatus.UNKNOWN,"context",null,"npm-sshpk");
        var assessed=CbomLibraryUsageReviewService.apply(unknown,stored);
        assertThat(assessed.status()).isEqualTo(CryptoLibraryCatalogService.LibraryStatus.USAGE_ASSESSED);
        assertThat(assessed.readyVersion()).isNull();
        assertThat(assessed.reason()).contains("Development-only","production execution is not asserted","lib/usage.ts:10");
        var upgrade=new CryptoLibraryCatalogService.Assessment("Provider","1",CryptoLibraryCatalogService.LibraryStatus.UPGRADE_NEEDED,"upgrade",null,"provider");
        assertThat(CbomLibraryUsageReviewService.apply(upgrade,stored)).isSameAs(upgrade);
        assertThat(CbomLibraryUsageReviewService.apply(unknown,null)).isSameAs(unknown);
    }
    @Test void wrongApplicationOrInactiveRevisionIsRejectedBeforeWriting() {
        var jdbc=mock(JdbcTemplate.class);var service=new CbomLibraryUsageReviewService(jdbc,new ObjectMapper(),mock(CryptoLibraryCatalogService.class));
        var tenant=new Tenant();tenant.setId(UUID.randomUUID());
        assertThatThrownBy(()->service.record(tenant,UUID.randomUUID(),UUID.randomUUID(),review(CbomLibraryUsageReviewService.Usage.DEVELOPMENT_ONLY,List.of()),"reviewer"))
            .isInstanceOf(ResponseStatusException.class).hasMessageContaining("404");
        verify(jdbc,never()).update(anyString(),any(Object[].class));
    }
    @Test void aReviewCannotClearAnUnreviewedActiveSourceOfTheSameLibrary() {
        var unknown=new CryptoLibraryCatalogService.Assessment("JWS","0.2.6",CryptoLibraryCatalogService.LibraryStatus.UNKNOWN,"gap",null,"jws");
        var reviewed=new CryptoLibraryCatalogService.Assessment("JWS","0.2.6",CryptoLibraryCatalogService.LibraryStatus.USAGE_ASSESSED,"reviewed",null,"jws");
        assertThat(CbomLibraryUsageReviewService.combineSources(unknown,reviewed)).isSameAs(unknown);
        assertThat(CbomLibraryUsageReviewService.combineSources(reviewed,unknown)).isSameAs(unknown);
    }
    @Test void acceptsOnlyExactNpmRevisionsForVendorSourceEvidence() {
        var source=new CbomLibraryUsageReviewService.Source("https://registry.npmjs.org/jws/-/jws-0.2.6.tgz","npm:jws@0.2.6","index.js",32,"b".repeat(64));
        var review=new CbomLibraryUsageReviewService.Review(BOM,"c".repeat(64),CbomLibraryUsageReviewService.Usage.CLASSICAL_PUBLIC_KEY,"review",List.of(source),List.of(UUID.randomUUID()));
        assertThatCode(()->CbomLibraryUsageReviewService.validate(review)).doesNotThrowAnyException();
        var invalid=new CbomLibraryUsageReviewService.Source(source.repository(),"npm:jws@latest",source.path(),32,source.sha256());
        assertThatThrownBy(()->CbomLibraryUsageReviewService.validate(new CbomLibraryUsageReviewService.Review(BOM,"c".repeat(64),review.usage(),"review",List.of(invalid),review.algorithmIds()))).isInstanceOf(ResponseStatusException.class);
    }
}
