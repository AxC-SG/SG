package com.prototype.vulnwatch.service.cbom;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.CbomAssetType;
import com.prototype.vulnwatch.domain.CbomComponent;
import com.prototype.vulnwatch.domain.CbomCryptoFunctionClass;
import com.prototype.vulnwatch.domain.CbomQuantumClass;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * The only post-quantum classifier. Rules and readiness both read its result, so a finding and a
 * readiness count never disagree.
 *
 * <ul>
 *   <li><b>Algorithms</b> are classified by their identity ({@link CbomAlgorithmIdentity}) and their
 *       key or curve size. Hard floors decide {@code CLASSICALLY_WEAK}: RSA, DSA and Diffie-Hellman
 *       under 2048 bits, curves under 224 bits, symmetric keys under 128 bits. Tenant minimums are
 *       a rule concern ({@code CBOM-WEAK-KEY}), not a class.</li>
 *   <li><b>Certificates</b> take the worst class of their signature algorithm
 *       ({@code signatureAlgorithmRef}) and their subject public key ({@code subjectPublicKeyRef}).</li>
 *   <li><b>Key material</b> takes the class of its {@code algorithmRef}; symmetric material without
 *       one is quantum-safe.</li>
 *   <li><b>Protocols</b> take the class of their key exchange, from cipher-suite names and the
 *       algorithms their suites and {@code cryptoRefArray} reference. A hybrid group next to a
 *       classical one leaves the protocol {@code QUANTUM_VULNERABLE} and marks it transitional.
 *       From evaluator 2.2 the TLS groups and IKEv2 methods it declares count too; its signatures are
 *       judged apart ({@link CbomProtocolDetails}).</li>
 *   <li><b>Libraries</b> are not classified here (the library catalog decides them).</li>
 * </ul>
 * Anything undecided is {@code UNKNOWN}; nothing is guessed.
 */
public final class CbomQuantumClassifier {

    public record Result(CbomQuantumClass quantumClass, CbomCryptoFunctionClass function,
            CbomAlgorithmIdentity.Identity identity, String reason, boolean transitional, List<String> weakCipherSuites) {
        static Result unknown(CbomCryptoFunctionClass function, String reason) {
            return new Result(CbomQuantumClass.UNKNOWN, function, null, reason, false, List.of());
        }

        /** The declared fields contradict each other: nothing was remediated, the evidence became ambiguous. */
        public boolean conflicting() { return reason != null && reason.startsWith(CONFLICT_REASON); }
    }

    static final String CONFLICT_REASON = "The declared fields contradict each other: ";

    /** Hard floors for {@code CLASSICALLY_WEAK}. */
    public static final int FACTORING_FLOOR_BITS = 2048;
    public static final int CURVE_FLOOR_BITS = 224;
    public static final int SYMMETRIC_FLOOR_BITS = 128;

    private static final Set<String> SYMMETRIC_MATERIAL = Set.of("secret-key", "shared-secret", "password",
            "credential", "token", "seed", "tag", "nonce", "salt", "initialization-vector", "digest");
    /** Cipher-suite tokens that make a suite weak today. */
    private static final Set<String> WEAK_SUITE_TOKENS = Set.of("NULL", "EXPORT", "EXPORT1024", "RC4", "RC2", "DES",
            "DES40", "3DES", "IDEA", "MD5", "ANON");
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final int MAX_DEPTH = 3;

    private CbomQuantumClassifier() { }

    /** Classification from the component's own declared fields only. */
    public static Result classifyOwn(CbomComponent c, CbomAlgorithmIdentity table) {
        if (c.getAssetType() == null) return Result.unknown(CbomCryptoFunctionClass.OTHER, "The asset declares no type");
        return switch (c.getAssetType()) {
            case ALGORITHM -> algorithm(c, table);
            case CERTIFICATE -> Result.unknown(CbomCryptoFunctionClass.SIGNATURE,
                    "The certificate references no signature algorithm or public key the CBOM describes");
            case PROTOCOL -> protocol(c, table, List.of());
            case RELATED_CRYPTO_MATERIAL -> material(c);
            case LIBRARY -> Result.unknown(CbomCryptoFunctionClass.OTHER,
                    "A crypto library is judged by the library catalog, not by its own fields");
            case UNKNOWN -> Result.unknown(CbomCryptoFunctionClass.OTHER,
                    "This historical asset has no recognized cryptographic type");
        };
    }

    /** Classification that follows the algorithms and keys a component references. */
    public static Result classify(CbomComponent c, CbomComponentGraph graph, CbomAlgorithmIdentity table) {
        return classify(c, graph, table, new HashSet<>(), 0);
    }

    private static Result classify(CbomComponent c, CbomComponentGraph graph, CbomAlgorithmIdentity table,
            Set<UUID> seen, int depth) {
        if (c.getAssetType() == CbomAssetType.ALGORITHM || c.getAssetType() == CbomAssetType.LIBRARY
                || c.getAssetType() == null) {
            return classifyOwn(c, table);
        }
        if (c.getId() != null && !seen.add(c.getId())) return classifyOwn(c, table);
        List<Referenced> referenced = new ArrayList<>();
        if (depth < MAX_DEPTH) {
            for (CbomComponentGraph.Edge edge : graph.edges(c.getId())) {
                if (!CbomRelationshipExtractor.USES_ALGORITHM.equals(edge.type())
                        && !CbomRelationshipExtractor.CERTIFIES_KEY.equals(edge.type())) continue;
                CbomComponent target = graph.component(edge.target());
                if (target == null) continue;
                referenced.add(new Referenced(target, edge.type(), classify(target, graph, table, seen, depth + 1)));
            }
        }
        return switch (c.getAssetType()) {
            case PROTOCOL -> protocol(c, table, referenced);
            case CERTIFICATE -> inherit(classifyOwn(c, table), referenced, CbomCryptoFunctionClass.SIGNATURE);
            case RELATED_CRYPTO_MATERIAL -> inherit(classifyOwn(c, table), referenced, null);
            default -> classifyOwn(c, table);
        };
    }

    private record Referenced(CbomComponent component, String type, Result result) { }

    private static Result algorithm(CbomComponent c, CbomAlgorithmIdentity table) {
        CbomCryptoFunctionClass declared = declaredFunction(c);
        Optional<CbomAlgorithmIdentity.Identity> resolved = table.resolve(c);
        if (resolved.isEmpty()) {
            Optional<String> conflict = table.conflict(c);
            if (conflict.isPresent()) {
                return new Result(CbomQuantumClass.UNKNOWN, declared == null ? CbomCryptoFunctionClass.OTHER : declared, null,
                        CONFLICT_REASON + conflict.get(), false, List.of());
            }
            return Result.unknown(declared == null ? CbomCryptoFunctionClass.OTHER : declared,
                    "The identity table does not recognise this algorithm (OID, algorithmFamily or name)");
        }
        CbomAlgorithmIdentity.Identity identity = resolved.get();
        CbomCryptoFunctionClass function = declared == null ? identity.defaultFunction() : declared;
        String family = identity.family();
        CbomQuantumClass base = identity.baseClass();
        if (base == CbomQuantumClass.QUANTUM_VULNERABLE && function == CbomCryptoFunctionClass.OTHER
                && identity.defaultFunction() == CbomCryptoFunctionClass.OTHER) {
            return Result.unknown(function, "The CBOM names an elliptic curve but does not say whether it is used for key exchange or signatures");
        }
        CbomAlgorithmIdentity.SizeRule rule = identity.entry().sizeRule();
        if (base == CbomQuantumClass.QUANTUM_VULNERABLE && rule == CbomAlgorithmIdentity.SizeRule.FACTORING
                && identity.keySize() != null && identity.keySize() < FACTORING_FLOOR_BITS) {
            return result(CbomQuantumClass.CLASSICALLY_WEAK, function, identity,
                    family + "-" + identity.keySize() + " is too short to be safe today, and is broken by Shor's algorithm");
        }
        Integer curveBits = CbomAlgorithmIdentity.curveBits(identity.curve());
        if (base == CbomQuantumClass.QUANTUM_VULNERABLE && rule == CbomAlgorithmIdentity.SizeRule.CURVE
                && curveBits != null && curveBits < CURVE_FLOOR_BITS) {
            return result(CbomQuantumClass.CLASSICALLY_WEAK, function, identity,
                    family + " on " + identity.curve() + " (" + curveBits + "-bit curve) is too small to be safe today");
        }
        if (base == CbomQuantumClass.QUANTUM_SAFE_SYMMETRIC && rule == CbomAlgorithmIdentity.SizeRule.SYMMETRIC
                && identity.keySize() != null && identity.keySize() < SYMMETRIC_FLOOR_BITS) {
            return result(CbomQuantumClass.CLASSICALLY_WEAK, function, identity,
                    family + "-" + identity.keySize() + " keys are too short today and under quantum search");
        }
        return result(base, function, identity, switch (base) {
            case CLASSICALLY_WEAK -> family + " is broken or deprecated today; replace it regardless of quantum risk";
            case QUANTUM_VULNERABLE -> family + " is broken by Shor's algorithm on a cryptographically relevant quantum computer";
            case HYBRID -> family + " combines a classical and a post-quantum algorithm";
            case PQC -> family + " is a post-quantum algorithm";
            case QUANTUM_SAFE_SYMMETRIC -> family + (identity.keySize() == null ? "" : "-" + identity.keySize())
                    + " is not meaningfully weakened by quantum computers";
            case UNKNOWN -> "Undecided";
        });
    }

    private static Result result(CbomQuantumClass quantumClass, CbomCryptoFunctionClass function,
            CbomAlgorithmIdentity.Identity identity, String reason) {
        return new Result(quantumClass, function, identity, reason, false, List.of());
    }

    private static Result material(CbomComponent c) {
        String type = c.getComponentType() == null ? "" : c.getComponentType().trim().toLowerCase(Locale.ROOT);
        if (SYMMETRIC_MATERIAL.contains(type)) {
            return new Result(CbomQuantumClass.QUANTUM_SAFE_SYMMETRIC, CbomCryptoFunctionClass.OTHER, null,
                    "Symmetric " + type + " (not an asymmetric key); quantum computers do not break it", false, List.of());
        }
        return Result.unknown(CbomCryptoFunctionClass.OTHER, "The key material declares no algorithm it is used with");
    }

    /** Worst referenced class wins; a quantum-safe result stands only when every reference is decided. */
    private static Result inherit(Result own, List<Referenced> referenced, CbomCryptoFunctionClass fixedFunction) {
        if (own.quantumClass() != CbomQuantumClass.UNKNOWN) return own;
        Referenced worst = null;
        boolean allDecided = true;
        for (Referenced ref : referenced) {
            if (ref.result().quantumClass() == CbomQuantumClass.UNKNOWN) { allDecided = false; continue; }
            if (worst == null || ref.result().quantumClass().rank() < worst.result().quantumClass().rank()) worst = ref;
        }
        if (worst == null) return own;
        if (worst.result().quantumClass() == CbomQuantumClass.QUANTUM_SAFE_SYMMETRIC && !allDecided) return own;
        CbomCryptoFunctionClass function = fixedFunction != null ? fixedFunction : worst.result().function();
        return new Result(worst.result().quantumClass(), function, worst.result().identity(),
                "Uses " + worst.component().getName() + ": " + worst.result().reason(), false, List.of());
    }

    /**
     * Key exchange decides a protocol. Weak suites make it {@code CLASSICALLY_WEAK}; with no key
     * exchange declared it is {@code UNKNOWN}.
     */
    private static Result protocol(CbomComponent c, CbomAlgorithmIdentity table, List<Referenced> referenced) {
        List<String> weakSuites = new ArrayList<>();
        List<KeyExchange> exchanges = new ArrayList<>();
        for (String suite : cipherSuiteNames(c.getCipherSuites())) {
            String upper = suite.toUpperCase(Locale.ROOT);
            List<String> tokens = List.of(upper.split("_"));
            if (tokens.stream().anyMatch(WEAK_SUITE_TOKENS::contains)) weakSuites.add(suite);
            int with = tokens.indexOf("WITH");
            if (with > 1) {
                table.resolveName(tokens.get(1)).ifPresent(identity -> exchanges.add(new KeyExchange(suite, identity.baseClass(), identity)));
            }
        }
        List<String> undecided = new ArrayList<>();
        if (table.protocolDetails()) {
            weakSuites.addAll(CbomProtocolDetails.weakEncryption(c, table));
            for (CbomProtocolDetails.Option option : CbomProtocolDetails.keyExchanges(c, table)) {
                if (option.quantumClass() == CbomQuantumClass.UNKNOWN) undecided.add(option.name());
                else exchanges.add(new KeyExchange(option.name(), option.quantumClass(), option.result().identity()));
            }
        }
        for (Referenced ref : referenced) {
            Result r = ref.result();
            if (r.quantumClass() == CbomQuantumClass.CLASSICALLY_WEAK && r.function() != CbomCryptoFunctionClass.KEY_ESTABLISHMENT) {
                weakSuites.add(ref.component().getName());
            }
            if (r.function() == CbomCryptoFunctionClass.KEY_ESTABLISHMENT && r.quantumClass() != CbomQuantumClass.UNKNOWN) {
                exchanges.add(new KeyExchange(ref.component().getName(), r.quantumClass(), r.identity()));
            }
        }
        List<String> weak = List.copyOf(weakSuites);
        if (!weak.isEmpty()) {
            return new Result(CbomQuantumClass.CLASSICALLY_WEAK, CbomCryptoFunctionClass.KEY_ESTABLISHMENT, null,
                    "Weak cipher suite or algorithm: " + String.join(", ", weak), false, weak);
        }
        if (exchanges.isEmpty() && !undecided.isEmpty()) {
            return Result.unknown(CbomCryptoFunctionClass.KEY_ESTABLISHMENT,
                    "The protocol's key exchange is not recognised: " + String.join(", ", undecided));
        }
        if (exchanges.isEmpty()) {
            return Result.unknown(CbomCryptoFunctionClass.KEY_ESTABLISHMENT,
                    "The protocol declares no key exchange (cipher suites or referenced key-establishment algorithms)");
        }
        KeyExchange weakExchange = exchanges.stream().filter(k -> k.quantumClass() == CbomQuantumClass.CLASSICALLY_WEAK).findFirst().orElse(null);
        if (weakExchange != null) {
            return new Result(CbomQuantumClass.CLASSICALLY_WEAK, CbomCryptoFunctionClass.KEY_ESTABLISHMENT, weakExchange.identity(),
                    "Weak key exchange: " + weakExchange.name(), false, List.of());
        }
        KeyExchange classical = exchanges.stream().filter(k -> k.quantumClass() == CbomQuantumClass.QUANTUM_VULNERABLE).findFirst().orElse(null);
        KeyExchange modern = exchanges.stream().filter(k -> k.quantumClass() == CbomQuantumClass.HYBRID
                || k.quantumClass() == CbomQuantumClass.PQC).findFirst().orElse(null);
        if (classical != null) {
            return new Result(CbomQuantumClass.QUANTUM_VULNERABLE, CbomCryptoFunctionClass.KEY_ESTABLISHMENT, classical.identity(),
                    modern == null ? "Classical key exchange (" + classical.name() + ") is broken by Shor's algorithm"
                            : "Offers " + modern.name() + " but still allows classical key exchange (" + classical.name() + ")",
                    modern != null, List.of());
        }
        if (!undecided.isEmpty()) {
            return Result.unknown(CbomCryptoFunctionClass.KEY_ESTABLISHMENT, "The protocol also allows key exchange that is not recognised: "
                    + String.join(", ", undecided));
        }
        boolean hybrid = exchanges.stream().anyMatch(k -> k.quantumClass() == CbomQuantumClass.HYBRID);
        if (modern != null) {
            return new Result(hybrid ? CbomQuantumClass.HYBRID : CbomQuantumClass.PQC, CbomCryptoFunctionClass.KEY_ESTABLISHMENT,
                    modern.identity(), (hybrid ? "Hybrid" : "Post-quantum") + " key exchange only (" + modern.name() + ")", false, List.of());
        }
        return Result.unknown(CbomCryptoFunctionClass.KEY_ESTABLISHMENT, "The protocol's key exchange is not recognised");
    }

    private record KeyExchange(String name, CbomQuantumClass quantumClass, CbomAlgorithmIdentity.Identity identity) { }

    /** The key-exchange token of each cipher suite that names one ({@code ECDHE} in {@code TLS_ECDHE_RSA_WITH_...}). */
    static List<String> suiteKeyExchanges(String json) {
        List<String> exchanges = new ArrayList<>();
        for (String suite : cipherSuiteNames(json)) {
            List<String> tokens = List.of(suite.toUpperCase(Locale.ROOT).split("_"));
            if (tokens.indexOf("WITH") > 1) exchanges.add(tokens.get(1));
        }
        return exchanges;
    }

    static List<String> cipherSuiteNames(String json) {
        List<String> names = new ArrayList<>();
        if (json == null || json.isBlank()) return names;
        try {
            for (JsonNode suite : MAPPER.readTree(json)) {
                JsonNode name = suite.get("name");
                if (name != null && name.isTextual() && !name.asText().isBlank()) names.add(name.asText().trim());
            }
        } catch (Exception unreadable) {
            // Stored by the parser from a schema-valid document; unreadable content declares nothing.
        }
        return names;
    }

    /** Function from the spec primitive, else from cryptoFunctions; null when neither says. */
    static CbomCryptoFunctionClass declaredFunction(CbomComponent c) {
        String primitive = c.getPrimitive() == null ? "" : c.getPrimitive().trim().toLowerCase(Locale.ROOT);
        switch (primitive) {
            case "signature": return CbomCryptoFunctionClass.SIGNATURE;
            case "key-agree", "kem", "pke": return CbomCryptoFunctionClass.KEY_ESTABLISHMENT;
            case "block-cipher", "stream-cipher", "ae": return CbomCryptoFunctionClass.ENCRYPTION;
            case "hash", "mac", "xof": return CbomCryptoFunctionClass.HASH_MAC;
            case "kdf", "drbg", "combiner": return CbomCryptoFunctionClass.OTHER;
            default: break;
        }
        String[] functions = c.getCryptoFunctions();
        if (functions == null) return null;
        Set<String> declared = new HashSet<>();
        for (String f : functions) if (f != null) declared.add(f.trim().toLowerCase(Locale.ROOT));
        if (declared.contains("encapsulate") || declared.contains("decapsulate")) return CbomCryptoFunctionClass.KEY_ESTABLISHMENT;
        if (declared.contains("sign") || declared.contains("verify")) return CbomCryptoFunctionClass.SIGNATURE;
        if (declared.contains("encrypt") || declared.contains("decrypt")) return CbomCryptoFunctionClass.ENCRYPTION;
        if (declared.contains("digest") || declared.contains("tag")) return CbomCryptoFunctionClass.HASH_MAC;
        if (declared.contains("keyderive")) return CbomCryptoFunctionClass.OTHER;
        return null;
    }
}
