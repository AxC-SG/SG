package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.EolProductCatalog;
import com.prototype.vulnwatch.domain.SoftwareIdentity;
import com.prototype.vulnwatch.service.EolSlugResolverService.SlugMatch;
import com.prototype.vulnwatch.util.IdentityUtil;
import com.prototype.vulnwatch.util.PurlUtil;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Matches a software identity to an endoflife.date product by exact identity only.
 *
 * <p>A package matches when its type, namespace and name are published by endoflife.date (or listed in
 * {@link #EXTRA_PACKAGES} or {@link EolPackageGroups}). A package never inherits the lifecycle of its language, package manager or distribution:
 * an npm library is not Node.js. Other software matches by vendor and product together, never by a bare name.
 */
final class EolCatalogIndex {

    /** Packages that carry the product's own version but are missing from endoflife.date's identifiers. */
    private static final Map<String, String> EXTRA_PACKAGES = Map.of(
            "pkg:maven:org.apache.tomcat.embed:tomcat-embed-core", "tomcat",
            "pkg:golang::stdlib", "go",
            "pkg:composer:symfony:symfony", "symfony",
            "pkg:npm::electron", "electron",
            "pkg:generic::openssl", "openssl"
    );

    /** Distributions backport fixes, so neither the distribution's nor the upstream product's dates apply. */
    private static final Set<String> DISTRIBUTION_TYPES = Set.of("deb", "rpm", "apk", "alpm");

    /** Identities without one of these package types are installed software, matched by vendor and product. */
    private static final Set<String> SOFTWARE_TYPES = Set.of("", "generic", "unknown");

    private static final Map<String, String> NAME_HINTS = Map.ofEntries(
            Map.entry("canonical::ubuntu", "ubuntu"),
            Map.entry("debian::debian", "debian"),
            Map.entry("redhat::rhel", "rhel"),
            Map.entry("redhat::red-hat-enterprise-linux", "rhel"),
            Map.entry("centos::centos", "centos"),
            Map.entry("microsoft::windows-10", "windows"),
            Map.entry("microsoft::windows-11", "windows"),
            Map.entry("microsoft::windows-server-2019", "windows-server"),
            Map.entry("microsoft::windows-server-2022", "windows-server"),
            Map.entry("microsoft::windows-server-2025", "windows-server"),
            Map.entry("microsoft::sql-server", "mssqlserver"),
            Map.entry("amazon::corretto", "amazon-corretto"),
            Map.entry("apache::httpd", "apache-http-server"),
            Map.entry("apache::http-server", "apache-http-server"),
            Map.entry("nginx::nginx", "nginx"),
            Map.entry("elastic::elasticsearch", "elasticsearch"),
            Map.entry("elastic::kibana", "kibana"),
            Map.entry("docker::docker", "docker-engine"),
            Map.entry("python::python", "python"),
            Map.entry("nodejs::node-js", "nodejs"),
            Map.entry("ruby::ruby", "ruby"),
            Map.entry("golang::go", "go"),
            Map.entry("rust::rust", "rust"),
            Map.entry("apple::macos", "macos"),
            Map.entry("apple::mac-os-x", "macos")
    );

    private final Set<String> slugs = new HashSet<>();
    private final Map<String, String> byPackage = new HashMap<>();
    private final Map<String, String> byVendorProduct = new HashMap<>();
    private final boolean hasIdentifiers;

    EolCatalogIndex(Collection<EolProductCatalog> catalog) {
        Set<String> ambiguous = new HashSet<>();
        boolean identified = false;
        for (EolProductCatalog product : catalog) {
            slugs.add(product.getSlug());
            for (String identifier : product.getIdentifiersList()) {
                identified = true;
                if (identifier.startsWith("pkg:")) {
                    put(byPackage, packageKey(identifier), product.getSlug(), ambiguous);
                } else {
                    put(byVendorProduct, cpeKey(identifier), product.getSlug(), ambiguous);
                }
            }
        }
        // Two products claim the same identifier: neither is a safe automatic match.
        ambiguous.forEach(key -> { byPackage.remove(key); byVendorProduct.remove(key); });
        EXTRA_PACKAGES.forEach((key, slug) -> { if (slugs.contains(slug)) byPackage.putIfAbsent(key, slug); });
        EolPackageGroups.PRODUCT_BY_PACKAGE.forEach((purl, slug) -> {
            if (slugs.contains(slug)) byPackage.putIfAbsent(packageKey(purl), slug);
        });
        hasIdentifiers = identified;
    }

    /** False until a catalog refresh has stored identifiers; absence of a match then proves nothing. */
    boolean hasIdentifiers() {
        return hasIdentifiers;
    }

    SlugMatch match(SoftwareIdentity identity) {
        Set<String> packageKeys = new LinkedHashSet<>();
        String canonical = IdentityUtil.normalize(identity.getCanonicalKey());
        if (canonical.startsWith("pkg:")) {
            packageKeys.add(canonical);
        }
        if (identity.getPurl() != null && identity.getPurl().startsWith("pkg:")) {
            packageKeys.add(packageKey(identity.getPurl()));
        }

        if (packageKeys.stream().map(EolCatalogIndex::typeOf).anyMatch(DISTRIBUTION_TYPES::contains)) {
            return null;
        }
        for (String key : packageKeys) {
            String slug = byPackage.get(key);
            if (slug != null) {
                return new SlugMatch(slug, "EXACT", "PURL");
            }
        }
        if (!packageKeys.stream().map(EolCatalogIndex::typeOf).allMatch(SOFTWARE_TYPES::contains)) {
            return null;
        }
        String cpeSlug = identity.getCpe23() == null ? null : byVendorProduct.get(cpeKey(identity.getCpe23()));
        if (cpeSlug != null) {
            return new SlugMatch(cpeSlug, "EXACT", "CPE");
        }
        return matchVendorProduct(identity.getVendor(), identity.getProduct());
    }

    private SlugMatch matchVendorProduct(String rawVendor, String rawProduct) {
        String vendor = name(rawVendor).replaceFirst("-(inc|corp|corporation|ltd|llc)$", "");
        String product = name(rawProduct);
        if (vendor.isEmpty() || product.isEmpty()) {
            return null;
        }
        String key = vendor + "::" + product;
        String slug = byVendorProduct.get(key);
        if (slug != null) {
            return new SlugMatch(slug, "HIGH", "VENDOR_PRODUCT");
        }
        slug = NAME_HINTS.get(key);
        if (slug != null && slugs.contains(slug)) {
            return new SlugMatch(slug, "MEDIUM", "NAME");
        }
        // "Amazon Linux 2023" by Amazon: the slug itself has to repeat the vendor.
        String unversioned = product.replaceFirst("-[0-9][0-9-]*$", "");
        if (slugs.contains(unversioned) && (unversioned.equals(vendor) || unversioned.startsWith(vendor + "-"))) {
            return new SlugMatch(unversioned, "MEDIUM", "NAME_SLUG");
        }
        return null;
    }

    private static void put(Map<String, String> index, String key, String slug, Set<String> ambiguous) {
        if (key == null) {
            return;
        }
        String previous = index.putIfAbsent(key, slug);
        if (previous != null && !previous.equals(slug)) {
            ambiguous.add(key);
        }
    }

    /** The canonical-key form of a package URL, exactly as inventory ingestion derives it. */
    private static String packageKey(String purl) {
        PurlUtil.ParsedPurl parsed = PurlUtil.parse(purl);
        return IdentityUtil.canonicalIdentityKey(parsed.ecosystem(), parsed.namespace(), parsed.packageName());
    }

    private static String typeOf(String packageKey) {
        String[] parts = packageKey.split(":", 3);
        return parts.length < 2 ? "" : parts[1];
    }

    /** Vendor and product of {@code cpe:2.3:a:vendor:product...} or {@code cpe:/a:vendor:product...}. */
    private static String cpeKey(String cpe) {
        String[] parts = cpe.trim().toLowerCase(Locale.ROOT).split("(?<!\\\\):");
        int vendor = cpe.startsWith("cpe:2.3:") ? 3 : 2;
        if (parts.length <= vendor + 1) {
            return null;
        }
        String vendorName = name(parts[vendor]);
        String productName = name(parts[vendor + 1]);
        return vendorName.isEmpty() || productName.isEmpty() ? null : vendorName + "::" + productName;
    }

    private static String name(String value) {
        return value == null ? "" : value.trim().toLowerCase(Locale.ROOT)
                .replaceAll("[^a-z0-9+#]+", "-").replaceAll("^-|-$", "");
    }
}
