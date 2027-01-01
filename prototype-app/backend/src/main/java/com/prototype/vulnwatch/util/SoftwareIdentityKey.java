package com.prototype.vulnwatch.util;

import java.util.Locale;

/**
 * The key that ties a software identity to its EOL mapping: {@code vendor::product}, or the canonical key when the
 * product is blank. Package identities from BOMs carry only a canonical key, so without the fallback they would all
 * share {@code ::}. The Java and SQL forms must stay equivalent.
 */
public final class SoftwareIdentityKey {

    private SoftwareIdentityKey() {
    }

    public static String of(String vendor, String product, String canonicalKey) {
        String normalizedProduct = normalize(product);
        return normalizedProduct.isEmpty()
                ? normalize(canonicalKey)
                : normalize(vendor) + "::" + normalizedProduct;
    }

    /** The same key as a SQL expression over a {@code software_identities} alias. */
    public static String sql(String alias) {
        return """
                (CASE WHEN btrim(coalesce(%1$s.product, '')) = '' THEN lower(btrim(coalesce(%1$s.canonical_key, '')))
                      ELSE lower(btrim(coalesce(%1$s.vendor, ''))) || '::' || lower(btrim(%1$s.product)) END)"""
                .formatted(alias);
    }

    private static String normalize(String value) {
        return value == null ? "" : value.trim().toLowerCase(Locale.ROOT);
    }
}
