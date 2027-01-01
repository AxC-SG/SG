package com.prototype.vulnwatch.service.cbom;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.CbomAssetType;
import com.prototype.vulnwatch.domain.CbomComponent;
import com.prototype.vulnwatch.domain.CbomCryptoFunctionClass;
import com.prototype.vulnwatch.domain.CbomQuantumClass;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Reads the key-exchange and authentication options a protocol declares: the TLS groups and signature schemes of its
 * cipher suites, and its IKEv2 transforms.
 *
 * <p>These lists say what the endpoint supports, not what a connection used. A post-quantum option next to a classical
 * one therefore proves nothing about a session, while a list without a classical option leaves nothing else to agree on.
 * Key exchange and authentication are answered apart: a hybrid group says nothing about the signatures.
 */
final class CbomProtocolDetails {

    /** One declared option and what the identity table says about it. */
    record Option(String name, CbomQuantumClassifier.Result result) {
        CbomQuantumClass quantumClass() { return result.quantumClass(); }
    }

    /**
     * IANA "Transform Type 4 - Key Exchange Method Transform IDs", written as names the identity table resolves. The
     * GOST groups and unassigned numbers are left out, so they stay undecided.
     */
    private static final Map<Integer, String> IKE_GROUPS = Map.ofEntries(
            Map.entry(1, "DH-768"), Map.entry(2, "DH-1024"), Map.entry(5, "DH-1536"), Map.entry(14, "DH-2048"),
            Map.entry(15, "DH-3072"), Map.entry(16, "DH-4096"), Map.entry(17, "DH-6144"), Map.entry(18, "DH-8192"),
            Map.entry(19, "ECDH-P256"), Map.entry(20, "ECDH-P384"), Map.entry(21, "ECDH-P521"), Map.entry(22, "DH-1024"),
            Map.entry(23, "DH-2048"), Map.entry(24, "DH-2048"), Map.entry(25, "ECDH-P192"), Map.entry(26, "ECDH-P224"),
            Map.entry(27, "brainpoolP224r1"), Map.entry(28, "brainpoolP256r1"), Map.entry(29, "brainpoolP384r1"),
            Map.entry(30, "brainpoolP512r1"), Map.entry(31, "X25519"), Map.entry(32, "X448"), Map.entry(35, "ML-KEM-512"),
            Map.entry(36, "ML-KEM-768"), Map.entry(37, "ML-KEM-1024"));
    private static final ObjectMapper MAPPER = new ObjectMapper();

    private CbomProtocolDetails() { }

    /** TLS groups and IKEv2 key exchange methods, each once. */
    static List<Option> keyExchanges(CbomComponent protocol, CbomAlgorithmIdentity table) {
        Set<Option> options = new LinkedHashSet<>();
        for (String group : suiteValues(protocol.getCipherSuites(), "tlsGroups")) {
            // RFC 8701 GREASE values are placeholders no peer can choose.
            if (group.toLowerCase(Locale.ROOT).startsWith("grease")) continue;
            options.add(new Option(group, keyExchange(group, table)));
        }
        for (JsonNode method : read(protocol.getIkev2TransformTypes()).path("ke")) {
            if (!method.path("group").isInt()) continue;
            int id = method.path("group").asInt();
            if (id == 0) continue; // NONE
            String name = IKE_GROUPS.get(id);
            options.add(new Option("IKE group " + id + (name == null ? "" : " (" + name + ")"),
                    name == null ? CbomQuantumClassifier.Result.unknown(CbomCryptoFunctionClass.KEY_ESTABLISHMENT,
                            "The IKE group number is not recognised") : keyExchange(name, table)));
        }
        return List.copyOf(options);
    }

    /** TLS signature schemes and named IKEv2 authentication methods, each once. Shared-key methods sign nothing. */
    static List<Option> authentications(CbomComponent protocol, CbomAlgorithmIdentity table) {
        Set<Option> options = new LinkedHashSet<>();
        for (String scheme : suiteValues(protocol.getCipherSuites(), "tlsSignatureSchemes")) {
            if (scheme.toLowerCase(Locale.ROOT).startsWith("grease")) continue;
            options.add(new Option(scheme, classify(signatureName(scheme), "signature", table)));
        }
        for (JsonNode method : read(protocol.getIkev2TransformTypes()).path("auth")) {
            String name = method.path("name").asText("").trim();
            String lower = name.toLowerCase(Locale.ROOT);
            // A referenced algorithm is an asset of its own and is counted there.
            if (name.isEmpty() || method.path("algorithm").isTextual() || lower.contains("shared key") || lower.equals("psk")
                    || lower.startsWith("null") || lower.contains("password")) continue;
            options.add(new Option(name, classify(signatureName(name), "signature", table)));
        }
        return List.copyOf(options);
    }

    /** Names of declared IKEv2 encryption transforms that are weak today. */
    static List<String> weakEncryption(CbomComponent protocol, CbomAlgorithmIdentity table) {
        List<String> weak = new ArrayList<>();
        for (JsonNode method : read(protocol.getIkev2TransformTypes()).path("encr")) {
            String name = method.path("name").asText("").trim();
            if (name.isEmpty()) continue;
            CbomComponent algorithm = algorithm(name.replaceFirst("(?i)^ENCR_", ""), "block-cipher");
            if (method.path("keyLength").isInt()) algorithm.setKeySize(method.path("keyLength").asInt());
            if (CbomQuantumClassifier.classifyOwn(algorithm, table).quantumClass() == CbomQuantumClass.CLASSICALLY_WEAK) weak.add(name);
        }
        return weak;
    }

    /** The ciphers and hashes a protocol allows: those its TLS suites spell and its IKEv2 encryption, PRF and integrity transforms. */
    static List<CbomComponent> symmetricOptions(CbomComponent protocol) {
        Map<String, CbomComponent> options = new java.util.LinkedHashMap<>();
        for (String suite : CbomQuantumClassifier.cipherSuiteNames(protocol.getCipherSuites())) {
            String upper = suite.toUpperCase(Locale.ROOT).replace('-', '_');
            List<String> tokens = List.of(upper.split("_"));
            int aes = tokens.indexOf("AES");
            if (aes >= 0 && aes + 1 < tokens.size() && tokens.get(aes + 1).matches("128|192|256")) add(options, "AES-" + tokens.get(aes + 1), null);
            else tokens.stream().filter(token -> token.matches("AES(128|192|256)")).findFirst()
                    .ifPresent(token -> add(options, "AES-" + token.substring(3), null));
            for (String cipher : List.of("CHACHA20", "CAMELLIA", "ARIA", "SEED", "SM4")) if (tokens.contains(cipher)) add(options, cipher, null);
            String last = tokens.get(tokens.size() - 1);
            if (last.equals("SHA")) add(options, "HMAC-SHA-1", null);
            else if (last.matches("SHA(256|384|512)")) add(options, "HMAC-" + last, null);
        }
        JsonNode transforms = read(protocol.getIkev2TransformTypes());
        for (JsonNode method : transforms.path("encr")) {
            String name = method.path("name").asText("").trim();
            if (!name.isEmpty()) add(options, name.replaceFirst("(?i)^ENCR_", ""), method.path("keyLength").isInt() ? method.path("keyLength").asInt() : null);
        }
        for (String kind : List.of("prf", "integ")) for (JsonNode method : transforms.path(kind)) {
            String name = method.path("name").asText("").trim();
            if (!name.isEmpty() && !name.equalsIgnoreCase("NONE")) {
                add(options, name.replaceFirst("(?i)^(PRF|AUTH)_", "").replaceFirst("(?i)SHA2_", "SHA"), null);
            }
        }
        return List.copyOf(options.values());
    }

    private static void add(Map<String, CbomComponent> options, String name, Integer keySize) {
        CbomComponent option = algorithm(name, null);
        option.setKeySize(keySize);
        options.putIfAbsent(name + "|" + keySize, option);
    }

    /**
     * The TLS and IKE names that spell a digest before or after the signature algorithm, reduced to what the identity
     * table resolves. A SHA-1 or MD5 digest stays in the name, because it makes the signature weak.
     */
    private static String signatureName(String name) {
        String lower = name.toLowerCase(Locale.ROOT);
        if (lower.startsWith("rsa_p") || lower.startsWith("rsa digital")) return lower.endsWith("sha1") ? "sha1WithRSAEncryption" : "RSASSA-PSS";
        if (lower.startsWith("dss")) return "DSA";
        if (lower.equals("ecdsa_sha1")) return "ecdsa-with-SHA1";
        if (lower.startsWith("ecdsa_") || lower.startsWith("ecdsa with")) return "ECDSA";
        return name;
    }

    /** A group is a curve, a finite field or a KEM; the identity table names curves only by their use. */
    private static CbomQuantumClassifier.Result keyExchange(String group, CbomAlgorithmIdentity table) {
        CbomQuantumClassifier.Result direct = classify(group, "key-agree", table);
        if (direct.identity() != null || !group.toLowerCase(Locale.ROOT).matches("(secp|sect|brainpoolp|prime)[0-9].*")) return direct;
        CbomComponent curve = algorithm("ECDH", "key-agree");
        curve.setCurve(group);
        return CbomQuantumClassifier.classifyOwn(curve, table);
    }

    private static CbomQuantumClassifier.Result classify(String name, String primitive, CbomAlgorithmIdentity table) {
        return CbomQuantumClassifier.classifyOwn(algorithm(name, primitive), table);
    }

    private static CbomComponent algorithm(String name, String primitive) {
        CbomComponent component = new CbomComponent();
        component.setAssetType(CbomAssetType.ALGORITHM);
        component.setName(name);
        component.setPrimitive(primitive);
        return component;
    }

    static String names(List<Option> options) {
        return options.stream().map(Option::name).collect(Collectors.joining(", "));
    }

    private static List<String> suiteValues(String cipherSuites, String field) {
        List<String> values = new ArrayList<>();
        for (JsonNode suite : read(cipherSuites)) {
            for (JsonNode value : suite.path(field)) if (value.isTextual() && !value.asText().isBlank()) values.add(value.asText().trim());
        }
        return values.stream().distinct().toList();
    }

    private static JsonNode read(String json) {
        if (json == null || json.isBlank()) return MAPPER.missingNode();
        try {
            return MAPPER.readTree(json);
        } catch (java.io.IOException unreadable) {
            // Stored by the parser from a schema-valid document; unreadable content declares nothing.
            return MAPPER.missingNode();
        }
    }
}
