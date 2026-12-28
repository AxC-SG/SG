package com.prototype.vulnwatch.service.cbom;
import static org.assertj.core.api.Assertions.assertThat;
import com.prototype.vulnwatch.domain.CbomAssetType;
import com.prototype.vulnwatch.domain.CbomComponent;
import java.time.LocalDate;
import org.junit.jupiter.api.Test;
class CbomCertificateLifecycleTest {
    private final LocalDate today=LocalDate.of(2026,12,26);
    private CbomComponent certificate(LocalDate expiry) {
        var c=new CbomComponent();c.setActive(true);c.setAssetType(CbomAssetType.CERTIFICATE);c.setNotAfter(expiry);return c;
    }
    @Test void countsOnlyActiveCertificatesWithKnownPastExpiry() {
        assertThat(CbomCertificateLifecycle.isExpired(certificate(today.minusDays(1)),today)).isTrue();
        assertThat(CbomCertificateLifecycle.isExpired(certificate(today),today)).isFalse();
        assertThat(CbomCertificateLifecycle.isExpired(certificate(today.plusDays(1)),today)).isFalse();
        assertThat(CbomCertificateLifecycle.isExpired(certificate(null),today)).isFalse();
        var inactive=certificate(today.minusDays(1));inactive.setActive(false);
        assertThat(CbomCertificateLifecycle.isExpired(inactive,today)).isFalse();
        var material=certificate(today.minusDays(1));material.setAssetType(CbomAssetType.RELATED_CRYPTO_MATERIAL);
        assertThat(CbomCertificateLifecycle.isExpired(material,today)).isFalse();
    }
}
