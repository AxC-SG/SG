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
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Resolves an algorithm to a canonical identity from the rule package's identity table.
 *
 * <p>Resolution order: the declared OID, then the CycloneDX 1.7 {@code algorithmFamily}, then the
 * component name, then {@code parameterSetIdentifier}. A name matches exactly first (lowercase,
 * letters and digits only: {@code sha256WithRSAEncryption}, {@code X25519MLKEM768}), then by its
 * longest leading run of tokens ({@code AES-256-GCM} → {@code aes256gcm}, {@code aes256},
 * {@code aes}), each also tried without trailing digits ({@code rsa2048} → {@code rsa}). Nothing
 * else is guessed: an algorithm the table does not know has no identity.
 */
public final class CbomAlgorithmIdentity {

    /** How a key or curve size is judged. */
    public enum SizeRule { FACTORING, CURVE, SYMMETRIC }

    /** One row of the package's identity table. */
    public record Entry(String family, CbomQuantumClass quantumClass, CbomCryptoFunctionClass function,
            SizeRule sizeRule, Integer defaultSize, List<String> algorithmFamilies, List<String> oids,
            List<String> names, Map<String, Integer> oidSizes) {
        public Entry {
            algorithmFamilies = List.copyOf(algorithmFamilies);
            oids = List.copyOf(oids);
            names = List.copyOf(names);
            oidSizes = Map.copyOf(oidSizes);
        }
    }

    /**
     * A resolved identity. {@code keySize} is the declared size, else the size the OID or name
     * implies; {@code curve} is the declared curve, else a curve the name names.
     */
    public record Identity(Entry entry, String matchedBy, String matchedValue, Integer keySize,
            String parameterSet, String curve) {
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

    private final List<Entry> entries;
    private final Map<String, Entry> byOid = new HashMap<>();
    private final Map<String, Entry> byFamily = new HashMap<>();
    private final Map<String, Entry> byName = new HashMap<>();

    public CbomAlgorithmIdentity(List<Entry> entries) {
        this.entries = List.copyOf(entries);
        for (Entry entry : this.entries) {
            for (String oid : entry.oids()) put(byOid, oid.trim(), entry, "OID");
            for (String family : entry.algorithmFamilies()) put(byFamily, normalise(family), entry, "algorithmFamily");
            for (String name : entry.names()) put(byName, normalise(name), entry, "name");
        }
    }

    public List<Entry> entries() { return entries; }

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
        Optional<Identity> byName = resolveName(c.getName(), c);
        if (byName.isPresent()) return byName;
        return resolveName(c.getParameterSetIdentifier(), c);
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

    /** The declared key size, else the size the name states for algorithms whose strength depends on it. */
    private static Integer declaredSize(CbomComponent c, String lowerName, Entry entry) {
        if (c != null && c.getKeySize() != null && c.getKeySize() > 0) return c.getKeySize();
        if (entry.sizeRule() == null || entry.sizeRule() == SizeRule.CURVE) return null;
        // Digest sizes in a name (sha256WithRSAEncryption, HMAC-SHA384) are not key sizes.
        String stripped = lowerName.replaceAll("(sha3|sha|shake|ripemd|blake2[bs]?)[-_]?\\d*", " ");
        Matcher matcher = (entry.sizeRule() == SizeRule.SYMMETRIC ? SYMMETRIC_SIZE_IN_NAME : FACTORING_SIZE_IN_NAME).matcher(stripped);
        return matcher.find() ? Integer.valueOf(matcher.group(1)) : null;
    }

    private static Identity identity(Entry entry, String matchedBy, String matchedValue, Integer size, CbomComponent c,
            String name) {
        Integer resolvedSize = size != null ? size : entry.defaultSize();
        String parameterSet = c == null ? null : c.getParameterSetIdentifier();
        String curve = c != null && c.getCurve() != null && !c.getCurve().isBlank() ? c.getCurve()
                : name != null && entry.sizeRule() == SizeRule.CURVE && curveBits(name) != null ? name : null;
        return new Identity(entry, matchedBy, matchedValue, entry.sizeRule() == SizeRule.CURVE ? null : resolvedSize,
                parameterSet, curve);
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
