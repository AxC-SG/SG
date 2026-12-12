package com.prototype.vulnwatch.service.assetidentity;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/** Asset dedup requirements §6 and §8.3: image digest (I1) and repository key (R1). */
class ArtifactIdentityKeysTest {

    private static final String HEX = "0123456789abcdef".repeat(4);

    @Test
    void imageDigestIgnoresRegistryRepositoryAndTag() {
        assertThat(ArtifactIdentityKeys.imageDigest("ghcr.io/acme/api@sha256:" + HEX)).isEqualTo("sha256:" + HEX);
        assertThat(ArtifactIdentityKeys.imageDigest("123.dkr.ecr.us-east-1.amazonaws.com/api:1.2@SHA256:" + HEX.toUpperCase()))
                .isEqualTo("sha256:" + HEX);
        assertThat(ArtifactIdentityKeys.imageDigest("api:sbom:ghcr.io/acme/api:latest")).isNull();
        assertThat(ArtifactIdentityKeys.imageDigest("sha256:" + HEX + "ff")).isNull();
        assertThat(ArtifactIdentityKeys.imageDigest(null)).isNull();
    }

    @Test
    void repositoryKeyNormalizesEveryForm() {
        String key = "github.com/acme/payments";
        assertThat(ArtifactIdentityKeys.repositoryKey("github:Acme/Payments")).isEqualTo(key);
        assertThat(ArtifactIdentityKeys.repositoryKey("https://github.com/acme/payments.git")).isEqualTo(key);
        assertThat(ArtifactIdentityKeys.repositoryKey("git@github.com:acme/payments.git")).isEqualTo(key);
        assertThat(ArtifactIdentityKeys.repositoryKey("https://www.github.com/acme/payments/")).isEqualTo(key);
        assertThat(ArtifactIdentityKeys.repositoryKey("https://gitlab.com/acme/payments.git")).isEqualTo("gitlab.com/acme/payments");
        assertThat(ArtifactIdentityKeys.repositoryKey("git@bitbucket.org:acme/payments.git")).isEqualTo("bitbucket.org/acme/payments");
        assertThat(ArtifactIdentityKeys.repositoryKey("gitlab.com/acme/payments")).isEqualTo("gitlab.com/acme/payments");
    }

    @Test
    void nonRepositoryIdentifiersHaveNoKey() {
        assertThat(ArtifactIdentityKeys.repositoryKey("api:sbom:payments-service")).isNull();
        assertThat(ArtifactIdentityKeys.repositoryKey("payments-service")).isNull();
        assertThat(ArtifactIdentityKeys.repositoryKey(null)).isNull();
    }
}
