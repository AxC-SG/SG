package com.prototype.vulnwatch.service.cbom;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class CryptoLibraryNamesTest {

    @ParameterizedTest
    @ValueSource(strings = {"pkg:pypi/cryptography@51.0.0", "pkg:pypi/pycryptodome@3.23.0", "pkg:pypi/PyNaCl@1.6.0",
            "pkg:maven/org.bouncycastle/bcutil-jdk18on@1.87", "pkg:maven/com.google.crypto.tink/tink@1.18.0",
            "pkg:golang/github.com/cloudflare/circl@v1.6.5", "pkg:golang/golang.org/x/crypto@v0.45.0", "pkg:golang/stdlib@1.26",
            "pkg:npm/jsonwebtoken@9.0.2", "pkg:npm/node-forge@1.3.1", "pkg:npm/%40noble/secp256k1@2.0.0",
            "pkg:github/open-quantum-safe/oqs-provider@0.12.0", "pkg:cargo/openssl-sys@0.9.0"})
    void recognizesCryptographicPackageNames(String purl) {
        assertThat(CryptoLibraryNames.looksCryptographic(purl, null)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"pkg:pypi/cffi@2.1.1", "pkg:npm/lodash@4.17.21", "pkg:npm/cryptocurrency-icons@0.18.1",
            "pkg:maven/org.springframework/spring-core@7.0.0", "pkg:npm/md5@2.3.0", "pkg:npm/unforgettable@1.0.0",
            "pkg:npm/%40types/jsonwebtoken@9.0.0", "pkg:maven/javax.jws/javax.jws-api@1.1"})
    void leavesOtherPackagesAlone(String purl) {
        assertThat(CryptoLibraryNames.looksCryptographic(purl, null)).isFalse();
    }

    @Test
    void fallsBackToTheNameWithoutAPurl() {
        assertThat(CryptoLibraryNames.looksCryptographic(null, "Bouncy Castle")).isTrue();
        assertThat(CryptoLibraryNames.looksCryptographic(null, "ordinary dependency")).isFalse();
        assertThat(CryptoLibraryNames.looksCryptographic(null, null)).isFalse();
    }
}
