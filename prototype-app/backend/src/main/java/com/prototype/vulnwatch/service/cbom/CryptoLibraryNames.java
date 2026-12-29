package com.prototype.vulnwatch.service.cbom;

import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Recognizes a cryptographic library by its package name when neither the library catalog nor the BOM says what it is.
 *
 * <p>The answer only ever adds doubt: a recognized library without a catalog assessment blocks {@code PQC_READY}, and
 * never earns a readiness claim. A tenant clears a wrong match with a {@code NOT_CRYPTO} override. A cryptographic
 * library whose name says nothing about cryptography is not recognized.
 */
final class CryptoLibraryNames {

    /** Whole words of a package name. Hash-only and checksum packages are left out: they hold no public-key use. */
    private static final Set<String> WORDS = Set.of("crypt", "crypto", "bcrypt", "scrypt", "jasypt", "tink", "botan", "circl",
            "ssl", "tls", "dtls", "nss", "ssh", "sshd", "openssh", "libssh", "libssh2", "jsch", "paramiko", "asyncssh",
            "pgp", "gpg", "gpgme", "gnupg", "nacl", "pynacl", "tweetnacl", "sodium", "elliptic", "ecdsa", "ecdh", "eddsa",
            "rsa", "pkcs7", "pkcs11", "pkcs12", "x509", "pki", "forge", "jose", "jose4j", "jose2go", "jwt", "jjwt", "pyjwt",
            "jwa", "jwe", "jwk", "jwks", "jws", "bcprov", "bcpkix", "bcutil", "bctls", "bcpg", "oqs", "kyber", "mlkem",
            "dilithium", "mldsa", "sphincs", "slhdsa", "pqc", "aes", "cipher", "ciphers");
    /** Unambiguous wherever they appear in a name, such as {@code pycryptodome} or {@code node-openssl}. */
    private static final Pattern PARTS = Pattern.compile("crypto(?!curr)|encrypt|decrypt|openssl|libressl|boringssl"
            + "|wolfssl|mbedtls|gnutls|gcrypt|bouncycastle|libsodium|conscrypt|openpgp|jsonwebtoken|liboqs|oqsprovider"
            + "|secp256k1|ed25519|x25519|curve25519|mlkem|mldsa|slhdsa");
    /** Packages whose names say nothing about cryptography, by package type: exact registry names only. */
    private static final Map<String, Set<String>> EXACT = Map.of(
            "npm", Set.of("@noble/curves", "@noble/post-quantum", "http-signature", "sshpk", "jsrsasign", "@simplewebauthn/server"),
            "cargo", Set.of("ring", "rustls", "p256", "p384", "p521", "k256"),
            "composer", Set.of("phpseclib/phpseclib"),
            "maven", Set.of("io.netty/netty-codec-native-quic", "io.netty/netty-codec-classes-quic",
                    "io.netty.incubator/netty-incubator-codec-native-quic", "io.netty.incubator/netty-incubator-codec-classes-quic",
                    "io.netty/netty-tcnative", "io.netty/netty-tcnative-classes"));
    /** Distribution packages, whose names carry an ABI number: {@code libssl3}, {@code libnss3}, {@code libnettle8}. */
    private static final Set<String> DISTRIBUTIONS = Set.of("deb", "rpm", "apk", "alpm");
    private static final Pattern DISTRIBUTION_NAMES = Pattern.compile("libssl[0-9.]*(t64)?|libnss3|libnettle[0-9]*(t64)?|libhogweed[0-9]*(t64)?|nettle"
            + "|libmbedx509-[0-9]+");
    /** Platforms that carry a cryptographic provider. */
    private static final Set<String> PLATFORMS = Set.of("golang/stdlib", "generic/openjdk", "nuget/microsoft.netcore.app");
    /** TypeScript declarations ship no code; {@code javax.jws} is the web-services API, not JSON Web Signature. */
    private static final Pattern NOT_CRYPTO = Pattern.compile("@types/.*|javax\\.jws/.*");

    private CryptoLibraryNames() { }

    static boolean looksCryptographic(String purl, String fallbackName) {
        Optional<CryptoLibraryCatalogService.Purl> parsed = CryptoLibraryCatalogService.Purl.parse(purl);
        if (parsed.isPresent() && PLATFORMS.contains(parsed.get().type() + "/" + parsed.get().name())) return true;
        String name = parsed.map(CryptoLibraryCatalogService.Purl::name).orElse(fallbackName);
        if (name == null) return false;
        String lower = name.toLowerCase(Locale.ROOT);
        if (NOT_CRYPTO.matcher(lower).matches()) return false;
        if (parsed.isPresent()) {
            String type = parsed.get().type();
            if (EXACT.getOrDefault(type, Set.of()).contains(lower)) return true;
            // The purl name of a distribution package starts with its vendor (debian/libssl3).
            if (DISTRIBUTIONS.contains(type) && DISTRIBUTION_NAMES.matcher(lower.substring(lower.lastIndexOf('/') + 1)).matches()) return true;
        }
        for (String word : lower.split("[^a-z0-9]+")) {
            if (WORDS.contains(word) || PARTS.matcher(word).find()) return true;
        }
        return PARTS.matcher(lower.replaceAll("[ _.-]", "")).find();
    }
}
