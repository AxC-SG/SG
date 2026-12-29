package com.prototype.vulnwatch.service.cbom;

import com.prototype.vulnwatch.domain.CbomComponent;
import com.prototype.vulnwatch.domain.CbomCryptoFunctionClass;
import com.prototype.vulnwatch.domain.CbomQuantumClass;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Resolves an algorithm to a canonical identity from the rule package's identity table.
 *
 * <p>Resolution order: the declared OID, then the CycloneDX 1.7 {@code algorithmFamily}, then the
 * component name, then {@code parameterSetIdentifier}. A name matches exactly first (lowercase,
 * letters and digits only: {@code sha256WithRSAEncryption}, {@code X25519MLKEM768}), then by its
 * longest leading run of tokens ({@code AES-256-GCM} → {@code aes256gcm}, {@code aes256},
 * {@code aes}), each also tried without trailing digits ({@code rsa2048} → {@code rsa}). A name that
 * spells both a post-quantum and a classical public-key algorithm ({@code x25519_mlkem512},
 * {@code mldsa44_ed25519}) is a hybrid, whichever half comes first. Nothing
 * else is guessed: an algorithm the table does not know has no identity.
 *
 * <p>A table released for evaluator 2.1 or later also cross-checks the declared fields. A specific name refines a
 * general family (an HPKE component named {@code X25519MLKEM768} is that hybrid), and fields that contradict each
 * other leave the algorithm without an identity; {@link #conflict} says which ones. Older packages keep their
 * original behaviour, so a tenant pinned to one is classified as before.
 */
public final class CbomAlgorithmIdentity {

    /** How a key or curve size is judged. */
    public enum SizeRule { FACTORING, CURVE, SYMMETRIC }

    /** One row of the package's identity table. */
    public record Entry(String family, CbomQuantumClass quantumClass, CbomCryptoFunctionClass function,
            SizeRule sizeRule, Integer defaultSize, List<String> algorithmFamilies, List<String> oids,
            List<String> names, Map<String, Integer> oidSizes, List<String> refines,
            Map<String, List<String>> parameterSets) {
        public Entry(String family, CbomQuantumClass quantumClass, CbomCryptoFunctionClass function, SizeRule sizeRule,
                Integer defaultSize, List<String> algorithmFamilies, List<String> oids, List<String> names,
                Map<String, Integer> oidSizes) {
            this(family, quantumClass, function, sizeRule, defaultSize, algorithmFamilies, oids, names, oidSizes, List.of(), Map.of());
        }

        public Entry {
            refines = List.copyOf(refines);
            parameterSets = Map.copyOf(parameterSets);
            algorithmFamilies = List.copyOf(algorithmFamilies);
            oids = List.copyOf(oids);
            names = List.copyOf(names);
            oidSizes = Map.copyOf(oidSizes);
        }
    }

    /**
     * A resolved identity. {@code keySize} is the declared size, else the size the OID or name
     * implies; {@code curve} is the declared curve, else a curve the name names. {@code variant} is the table's
     * canonical parameter set (ML-KEM-768), or null when the component states none the table knows.
     */
    public record Identity(Entry entry, String matchedBy, String matchedValue, Integer keySize,
            String parameterSet, String curve, String variant) {
        public String family() { return entry.family(); }
        public CbomQuantumClass baseClass() { return entry.quantumClass(); }
        public CbomCryptoFunctionClass defaultFunction() { return entry.function(); }
    }

    public static final CbomAlgorithmIdentity EMPTY = new CbomAlgorithmIdentity(List.of());

    private static final Pattern TOKEN = Pattern.compile("[a-z0-9]+");
    private static final Pattern TRAILING_DIGITS = Pattern.compile("^(.*?[a-z])\\d+$");
    /** Symmetric key sizes as names write them (AES-128-GCM); other numbers (ChaCha20) are not sizes. */
    private static final Pattern SYMMETRIC_SIZE_IN_NAME = Pattern.compile("(?<![0-9])(40|56|64|80|96|112|128|192|256)(?![0-9])");
    /** Modulus sizes as names write them (RSA-2048, ffdhe3072). */
    private static final Pattern FACTORING_SIZE_IN_NAME = Pattern.compile("(?<![0-9])(\\d{3,5})(?![0-9])");
    private static final Pattern CURVE_NAME = Pattern.compile("(?:secp|sect|prime|brainpoolp|p-?|nistp)(\\d{3})|(25519|448)");

    /** The classical half of a hybrid name, matched against the normalised name. */
    private static final Pattern CLASSICAL_HALF = Pattern.compile(
            "x25519|x448|curve25519|curve448|ed25519|ed448|p(?:224|256|384|521)|bp(?:256|384|512)|prime256v1|brainpoolp\\d{3}|ecdsa|ecdhe?|eddsa|rsa|ffdhe?");
    /** Hybrids whose name spells neither half: X-Wing is X25519 with ML-KEM-768. */
    private static final Map<String, String> NAMED_HYBRIDS = Map.of("xwing", "mlkem");
    /** BIKE is not in the table, so alone it stays unknown; it is code-based like HQC, which types its hybrids. */
    private static final Map<String, String> UNLISTED_PQC = Map.of("bike", "hqc");

    /** Families that name a construction rather than an algorithm: the component name says which algorithm it runs. */
    private static final Set<String> GENERIC_FAMILIES = Set.of("hpke");
    /** Short enough to appear inside unrelated names (ECDH-SS), so it only matches as a whole word. */
    private static final Set<String> WHOLE_WORD_ONLY = Set.of("hss");
    private static final int MIN_PREFIX_ALIAS = 6;

    private final boolean crossChecked;
    private final boolean protocolDetails;
    private final List<Entry> entries;
    private final Map<String, Entry> byOid = new HashMap<>();
    private final Map<String, Entry> byFamily = new HashMap<>();
    private final Map<String, Entry> byName = new HashMap<>();

    public CbomAlgorithmIdentity(List<Entry> entries) {
        this(entries, false);
    }

    public CbomAlgorithmIdentity(List<Entry> entries, boolean crossChecked) {
        this(entries, crossChecked, false);
    }

    public CbomAlgorithmIdentity(List<Entry> entries, boolean crossChecked, boolean protocolDetails) {
        this.crossChecked = crossChecked;
        this.protocolDetails = protocolDetails;
        this.entries = List.copyOf(entries);
        for (Entry entry : this.entries) {
            for (String oid : entry.oids()) put(byOid, oid.trim(), entry, "OID");
            for (String family : entry.algorithmFamilies()) put(byFamily, normalise(family), entry, "algorithmFamily");
            for (String name : entry.names()) put(byName, normalise(name), entry, "name");
        }
    }

    public List<Entry> entries() { return entries; }

    /** Evaluator 2.2: judges a protocol's TLS groups, signature schemes and IKEv2 transforms, and reads an OID given as a name. */
    boolean protocolDetails() { return protocolDetails; }

    private static void put(Map<String, Entry> map, String key, Entry entry, String what) {
        if (key.isEmpty()) throw new IllegalStateException("Identity table has a blank " + what + " for " + entry.family());
        Entry previous = map.put(key, entry);
        if (previous != null && previous != entry) {
            throw new IllegalStateException("Identity table maps " + what + " " + key + " to both "
                    + previous.family() + " and " + entry.family());
        }
    }

    /** Lowercase letters and digits only. */
    public static String normalise(String value) {
        return value == null ? "" : value.toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]", "");
    }

    /** Identity of an algorithm component from its own declared fields. */
    public Optional<Identity> resolve(CbomComponent c) {
        if (crossChecked) {
            if (conflict(c).isPresent()) return Optional.empty();
            Optional<Identity> refined = refinedByName(c);
            if (refined.isPresent()) return refined;
        }
        String oid = c.getOid() == null ? null : c.getOid().trim();
        if (oid != null && byOid.containsKey(oid)) {
            Entry entry = byOid.get(oid);
            Integer size = c.getKeySize() != null ? c.getKeySize() : entry.oidSizes().get(oid);
            return Optional.of(identity(entry, "OID", oid, size, c, null));
        }
        String family = normalise(c.getAlgorithmFamily());
        if (!family.isEmpty() && byFamily.containsKey(family)) {
            return Optional.of(identity(byFamily.get(family), "algorithmFamily", c.getAlgorithmFamily(), c.getKeySize(), c,
                    c.getName()));
        }
        // Some tools write the OID as the name.
        String name = c.getName() == null ? "" : c.getName().trim();
        if (protocolDetails && byOid.containsKey(name)) {
            return Optional.of(identity(byOid.get(name), "OID", name,
                    c.getKeySize() != null ? c.getKeySize() : byOid.get(name).oidSizes().get(name), c, null));
        }
        Optional<Identity> byName = resolveName(c.getName(), c);
        if (byName.isPresent()) return byName;
        return resolveName(c.getParameterSetIdentifier(), c);
    }

    /** One declared field and what it says the algorithm is. */
    private record Claim(String field, String value, Entry entry, String variant) {
        String text() { return field + " " + value + " (" + (variant != null ? variant : entry.family()) + ")"; }
    }

    /** The declared fields that contradict each other, with both values; empty when they agree. */
    public Optional<String> conflict(CbomComponent c) {
        if (!crossChecked) return Optional.empty();
        List<Claim> claims = claims(c);
        for (int i = 0; i < claims.size(); i++) {
            for (int j = i + 1; j < claims.size(); j++) {
                if (contradicts(claims.get(i), claims.get(j))) {
                    return Optional.of(claims.get(i).text() + " contradicts " + claims.get(j).text());
                }
            }
        }
        return Optional.empty();
    }

    private List<Claim> claims(CbomComponent c) {
        List<Claim> claims = new ArrayList<>();
        String oid = c.getOid() == null ? null : c.getOid().trim();
        if (oid != null && byOid.containsKey(oid)) claims.add(new Claim("OID", oid, byOid.get(oid), variant(byOid.get(oid), oid)));
        Entry family = byFamily.get(normalise(c.getAlgorithmFamily()));
        if (family != null) claims.add(new Claim("algorithm family", c.getAlgorithmFamily(), family, null));
        resolveName(c.getName()).ifPresent(named -> claims.add(new Claim("name", c.getName(), named.entry(), named.variant())));
        // A parameter set only means something for the algorithm the other fields name.
        if (!claims.isEmpty() && c.getParameterSetIdentifier() != null) {
            Entry entry = claims.get(claims.size() - 1).entry();
            String declared = variant(entry, c.getParameterSetIdentifier());
            if (declared != null) claims.add(new Claim("parameter set", c.getParameterSetIdentifier(), entry, declared));
        }
        return claims;
    }

    private static boolean contradicts(Claim a, Claim b) {
        if (a.entry().family().equals(b.entry().family())) {
            return a.variant() != null && b.variant() != null && !a.variant().equals(b.variant());
        }
        if (refines(b, a) || refines(a, b)) return false;
        Kind left = kind(a.entry()), right = kind(b.entry());
        if (left == null || right == null) return false;
        // Two classical public-key labels (ecPublicKey with ECDH) are a question of use, not of quantum safety.
        return left != right || left == Kind.POST_QUANTUM;
    }

    private enum Kind { POST_QUANTUM, CLASSICAL_PUBLIC_KEY, CIPHER }

    /** Hashes, MACs and key derivation are parts of many algorithm names, so they contradict nothing. */
    private static Kind kind(Entry entry) {
        if (entry.quantumClass() == CbomQuantumClass.PQC || entry.quantumClass() == CbomQuantumClass.HYBRID) return Kind.POST_QUANTUM;
        if (entry.quantumClass() == CbomQuantumClass.QUANTUM_VULNERABLE) return Kind.CLASSICAL_PUBLIC_KEY;
        if (entry.function() == CbomCryptoFunctionClass.SIGNATURE || entry.function() == CbomCryptoFunctionClass.KEY_ESTABLISHMENT) {
            return Kind.CLASSICAL_PUBLIC_KEY;
        }
        return entry.function() == CbomCryptoFunctionClass.ENCRYPTION ? Kind.CIPHER : null;
    }

    /** True when {@code specific} is a more exact statement of the algorithm {@code general} names. */
    private static boolean refines(Claim specific, Claim general) {
        if (specific.entry().refines().contains(general.entry().family())) return true;
        if (!"algorithm family".equals(general.field()) || !"name".equals(specific.field())) return false;
        boolean sameUse = (specific.entry().function() == CbomCryptoFunctionClass.SIGNATURE)
                == (general.entry().function() == CbomCryptoFunctionClass.SIGNATURE);
        if (GENERIC_FAMILIES.contains(normalise(general.value()))) return sameUse;
        if (specific.entry().quantumClass() != CbomQuantumClass.HYBRID || !sameUse) return false;
        return general.entry().quantumClass() == CbomQuantumClass.QUANTUM_VULNERABLE
                || specific.entry().family().equals(CbomPqcEligibility.HYBRID_PREFIX + general.entry().family());
    }

    /** The name's identity when it says more than the declared OID or family does. */
    private Optional<Identity> refinedByName(CbomComponent c) {
        List<Claim> claims = claims(c);
        Claim name = claims.stream().filter(claim -> "name".equals(claim.field())).findFirst().orElse(null);
        if (name == null) return Optional.empty();
        boolean refines = false;
        for (Claim other : claims) {
            if (other == name || other.entry() == name.entry() || "parameter set".equals(other.field())) continue;
            if (!refines(name, other)) return Optional.empty();
            refines = true;
        }
        return refines ? resolveName(c.getName(), c) : Optional.empty();
    }

    /** The canonical parameter set a value names: an alias exactly, or a longer name that starts with one. */
    private static String variant(Entry entry, String value) {
        if (value == null || entry.parameterSets().isEmpty()) return null;
        String collapsed = normalise(value);
        String best = null;
        int length = 0;
        for (Map.Entry<String, List<String>> set : entry.parameterSets().entrySet()) {
            for (String alias : set.getValue()) {
                if (alias.equals(value.trim())) return set.getKey();
                String key = normalise(alias);
                if (key.equals(collapsed)) return set.getKey();
                boolean prefix = entry.quantumClass() != CbomQuantumClass.HYBRID && key.length() >= MIN_PREFIX_ALIAS
                        && !Character.isDigit(key.charAt(0)) && collapsed.startsWith(key)
                        && !Character.isDigit(collapsed.charAt(key.length()));
                if (prefix && key.length() > length) {
                    best = set.getKey();
                    length = key.length();
                }
            }
        }
        return best;
    }

    /** Identity of a bare algorithm name, such as a cipher-suite token or a key-exchange group. */
    public Optional<Identity> resolveName(String name) {
        return resolveName(name, null);
    }

    private Optional<Identity> resolveName(String raw, CbomComponent c) {
        if (raw == null || raw.isBlank()) return Optional.empty();
        String lower = raw.toLowerCase(Locale.ROOT);
        String collapsed = normalise(raw);
        Entry exact = byName.get(collapsed);
        if (exact != null) return Optional.of(identity(exact, "name", raw, declaredSize(c, lower, exact), c, raw));
        Entry hybrid = hybrid(collapsed);
        if (hybrid != null) return Optional.of(identity(hybrid, "name", raw, null, c, raw));
        List<String> tokens = new ArrayList<>();
        Matcher matcher = TOKEN.matcher(lower);
        while (matcher.find()) tokens.add(matcher.group());
        for (int end = tokens.size(); end > 0; end--) {
            String key = String.join("", tokens.subList(0, end));
            Entry entry = byName.get(key);
            if (entry == null) {
                Matcher trailing = TRAILING_DIGITS.matcher(key);
                if (trailing.matches()) entry = byName.get(trailing.group(1));
            }
            if (entry != null) return Optional.of(identity(entry, "name", raw, declaredSize(c, lower, entry), c, raw));
        }
        return Optional.empty();
    }

    /** The hybrid a normalised name spells: one post-quantum name of the table next to a classical public-key name. */
    private Entry hybrid(String collapsed) {
        Entry pqc = byName.get(NAMED_HYBRIDS.getOrDefault(collapsed, ""));
        if (pqc == null) {
            String pqcName = "";
            for (Map.Entry<String, Entry> candidate : byName.entrySet()) {
                if (candidate.getValue().quantumClass() == CbomQuantumClass.PQC && candidate.getKey().length() > pqcName.length()
                        && !WHOLE_WORD_ONLY.contains(candidate.getKey()) && collapsed.contains(candidate.getKey())) {
                    pqcName = candidate.getKey();
                    pqc = candidate.getValue();
                }
            }
            for (Map.Entry<String, String> unlisted : UNLISTED_PQC.entrySet()) {
                if (pqc == null && collapsed.contains(unlisted.getKey())) {
                    pqcName = unlisted.getKey();
                    pqc = byName.get(unlisted.getValue());
                }
            }
            // The separator keeps the text on either side of the post-quantum name from joining into a classical one.
            if (pqc == null || !CLASSICAL_HALF.matcher(collapsed.replace(pqcName, "|")).find()) return null;
        }
        return new Entry("Hybrid " + pqc.family(), CbomQuantumClass.HYBRID, pqc.function(), null, null,
                List.of(), List.of(), List.of(), Map.of());
    }

    /** The declared key size, else the size the name states for algorithms whose strength depends on it. */
    private Integer declaredSize(CbomComponent c, String lowerName, Entry entry) {
        if (c != null && c.getKeySize() != null && c.getKeySize() > 0) return c.getKeySize();
        if (entry.sizeRule() == null || entry.sizeRule() == SizeRule.CURVE) return null;
        // Digest sizes in a name (sha256WithRSAEncryption, HMAC-SHA384) are not key sizes.
        // Older packages keep reading rsa-sha2-512 as they did, so a pinned tenant's results do not move.
        String stripped = lowerName.replaceAll(crossChecked ? "(sha[23]|sha|shake|ripemd|blake2[bs]?)[-_]?\\d*"
                : "(sha3|sha|shake|ripemd|blake2[bs]?)[-_]?\\d*", " ");
        Matcher matcher = (entry.sizeRule() == SizeRule.SYMMETRIC ? SYMMETRIC_SIZE_IN_NAME : FACTORING_SIZE_IN_NAME).matcher(stripped);
        return matcher.find() ? Integer.valueOf(matcher.group(1)) : null;
    }

    private static Identity identity(Entry entry, String matchedBy, String matchedValue, Integer size, CbomComponent c,
            String name) {
        Integer resolvedSize = size != null ? size : entry.defaultSize();
        String parameterSet = c == null ? null : c.getParameterSetIdentifier();
        String curve = c != null && c.getCurve() != null && !c.getCurve().isBlank() ? c.getCurve()
                : name != null && entry.sizeRule() == SizeRule.CURVE && curveBits(name) != null ? name : null;
        String variant = variant(entry, matchedValue);
        if (variant == null && c != null) variant = variant(entry, c.getName());
        if (variant == null) variant = variant(entry, parameterSet);
        return new Identity(entry, matchedBy, matchedValue, entry.sizeRule() == SizeRule.CURVE ? null : resolvedSize,
                parameterSet, curve, variant);
    }

    /** Field size of a named curve in bits (P-256 → 256, secp384r1 → 384, X25519 → 255), or null. */
    public static Integer curveBits(String curve) {
        if (curve == null) return null;
        Matcher matcher = CURVE_NAME.matcher(curve.toLowerCase(Locale.ROOT));
        if (!matcher.find()) return null;
        if (matcher.group(2) != null) return "25519".equals(matcher.group(2)) ? 255 : 448;
        return Integer.valueOf(matcher.group(1));
    }
}
