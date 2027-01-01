package com.prototype.vulnwatch.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyIterable;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.prototype.vulnwatch.domain.EolProductCatalog;
import com.prototype.vulnwatch.domain.SoftwareEolMapping;
import com.prototype.vulnwatch.domain.SoftwareIdentity;
import com.prototype.vulnwatch.repo.EolProductCatalogRepository;
import com.prototype.vulnwatch.repo.SoftwareEolMappingRepository;
import com.prototype.vulnwatch.repo.SoftwareIdentityRepository;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.Pageable;
import org.springframework.test.util.ReflectionTestUtils;

class EolSlugResolverServiceTest {

    /** A catalog holding every product that has a package group. */
    private static final EolCatalogIndex GROUPS = new EolCatalogIndex(
            EolPackageGroups.PRODUCT_BY_PACKAGE.values().stream().distinct().map(slug -> product(slug)).toList());

    private static final List<EolProductCatalog> CATALOG = List.of(
            product("nodejs", "node", "pkg:generic/node", "pkg:deb/debian/nodejs", "cpe:2.3:a:nodejs:node.js"),
            product("python", "pkg:generic/python", "cpe:2.3:a:python:python"),
            product("go", "golang", "pkg:generic/go", "cpe:2.3:a:golang:go"),
            product("php", "cpe:2.3:a:php:php"), product("ruby"), product("rust"), product("dotnet"), product("docker-engine", "docker"),
            product("debian"), product("ubuntu"), product("alpine-linux", "alpine"), product("rhel"),
            product("react", "pkg:npm/react"), product("angular", "pkg:npm/%40angular/core"),
            product("spring-boot", "pkg:maven/org.springframework.boot/spring-boot"),
            product("django", "pkg:pypi/django"), product("laravel", "pkg:composer/laravel/framework"),
            product("tomcat", "pkg:maven/org.apache.tomcat/tomcat"),
            product("chrome", "cpe:2.3:a:google:chrome"), product("splunk", "cpe:/a:splunk:splunk", "cpe:2.3:a:splunk:splunk"),
            product("amazon-linux", "amzn"), product("windows-server"),
            product("ansible", "pkg:github/ansible/ansible"), product("ansible-core", "pkg:github/ansible/ansible"));

    private final SoftwareIdentityRepository identities = mock(SoftwareIdentityRepository.class);
    private final EolProductCatalogRepository catalog = mock(EolProductCatalogRepository.class);
    private final SoftwareEolMappingRepository mappings = mock(SoftwareEolMappingRepository.class);
    private final EolSlugResolverService service = new EolSlugResolverService(identities, catalog, mappings);

    @ParameterizedTest
    @CsvSource({
            "pkg:maven:org.springframework.boot:spring-boot, spring-boot", "pkg:npm::react, react",
            "pkg:npm:@angular:core, angular", "pkg:pypi::django, django", "pkg:composer:laravel:framework, laravel",
            "pkg:maven:org.apache.tomcat.embed:tomcat-embed-core, tomcat", "pkg:golang::stdlib, go", "pkg:generic::python, python"
    })
    void exactPackagesMatchThroughTheCanonicalKey(String canonicalKey, String slug) {
        assertEquals(slug, new EolCatalogIndex(CATALOG).match(identity(canonicalKey, null, null)).slug());
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "pkg:npm::ajv", "pkg:npm::node", "pkg:npm:evil:react", "pkg:pypi::requests", "pkg:pypi::python", "pkg:golang:gorilla:mux",
            "pkg:gem::rake", "pkg:cargo::serde", "pkg:nuget::newtonsoft.json", "pkg:composer:monolog:monolog",
            "pkg:maven:org.springframework.boot:my-spring-boot", "pkg:docker:library:myapp", "pkg:oci::app",
            "pkg:deb:debian:sudo", "pkg:deb:debian:nodejs", "pkg:rpm:rhel:bash", "pkg:apk:alpine:musl", "pkg:github:ansible:ansible"
    })
    void packagesNeverInheritALanguageDistributionOrLookalikeProduct(String canonicalKey) {
        // Even a product name that equals a slug must not turn a package into that product.
        String name = canonicalKey.substring(canonicalKey.lastIndexOf(':') + 1);
        assertNull(new EolCatalogIndex(CATALOG).match(identity(canonicalKey, name, name)));
    }

    @ParameterizedTest
    @CsvSource({
            "google, chrome, chrome", "splunk_inc, splunk, splunk", "Microsoft, Windows Server 2019, windows-server",
            "amazon, Amazon Linux 2023, amazon-linux", "acme, go, ", "acme, python, ", ", chrome, ", "acme, docker, ",
            "google, chrome_helper, ", "microsoft, react, "
    })
    void installedSoftwareNeedsVendorAndProduct(String vendor, String product, String slug) {
        var match = new EolCatalogIndex(CATALOG).match(identity("pkg:generic:v:" + product, vendor, product));
        assertEquals(slug, match == null ? null : match.slug());
    }

    @ParameterizedTest
    @CsvSource({
            "pkg:npm::angular-sanitize, angularjs", "pkg:npm::angular-route, angularjs", "pkg:npm::react-dom, react",
            "pkg:npm:@react-native:codegen, react-native", "pkg:npm:@eslint:js, eslint",
            "pkg:maven:org.springframework.boot:spring-boot-starter-webmvc, spring-boot",
            "pkg:maven:org.springframework:spring-jcl, spring-framework", "pkg:maven:org.apache.tomcat:tomcat-juli, tomcat",
            "pkg:maven:org.eclipse.jetty:jetty-http, eclipse-jetty", "pkg:maven:org.apache.maven:maven-model, apache-maven",
            "pkg:maven:org.keycloak:keycloak-services, keycloak", "pkg:composer:symfony:console, symfony"
    })
    void packagesReleasedWithAProductShareItsLifecycle(String canonicalKey, String slug) {
        assertEquals(slug, GROUPS.match(identity(canonicalKey, null, null)).slug());
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "pkg:npm::angular-ui-router", "pkg:npm::angular-gettext-cli", "pkg:npm:@angular:router", "pkg:npm::react-router", "pkg:npm::react-redux",
            "pkg:npm:@react-native:async-storage", "pkg:npm:@react-native-community:cli", "pkg:npm:@eslint:eslintrc", "pkg:npm::grunt-cli",
            "pkg:npm::express-jwt", "pkg:maven:org.springframework.data:spring-data-commons",
            "pkg:maven:org.springframework.security:spring-security-rsa", "pkg:maven:org.springframework.cloud:spring-cloud-commons",
            "pkg:maven:org.eclipse.jetty.alpn:alpn-api", "pkg:maven:org.eclipse.jetty.orbit:javax.servlet",
            "pkg:maven:org.keycloak:keycloak-admin-client", "pkg:maven:org.keycloak:keycloak-authz-client",
            "pkg:maven:io.dropwizard.metrics:metrics-core", "pkg:maven:org.hibernate.validator:hibernate-validator",
            "pkg:maven:org.apache.maven.plugins:maven-compiler-plugin", "pkg:maven:org.apache.maven.shared:maven-shared-utils",
            "pkg:composer:symfony:polyfill-php80", "pkg:composer:symfony:deprecation-contracts", "pkg:maven:evil:jetty-http", "pkg:npm:evil:react-dom"
    })
    void independentlyVersionedNeighboursStayUnknown(String canonicalKey) {
        assertNull(GROUPS.match(identity(canonicalKey, null, null)));
    }

    @Test
    void packageGroupsNeedTheirProductAndNeverOverrideTheCatalog() {
        assertNull(new EolCatalogIndex(List.of(product("react", "pkg:npm/react"))).match(identity("pkg:npm::angular-sanitize", null, null)));
        var index = new EolCatalogIndex(List.of(product("react", "pkg:npm/react"), product("react-dom-lts", "pkg:npm/react-dom")));
        assertEquals("react-dom-lts", index.match(identity("pkg:npm::react-dom", null, null)).slug());
    }

    @Test
    void packageUrlAndCpeOnTheIdentityStillMatch() {
        SoftwareIdentity byPurl = identity("some-key", null, "x");
        byPurl.setPurl("pkg:maven/org.springframework.boot/spring-boot@2.0.3?type=jar");
        SoftwareIdentity byCpe = identity("other-key", null, "x");
        byCpe.setCpe23("cpe:2.3:a:nodejs:node.js:18.1.0:*:*:*:*:*:*:*");
        assertEquals("spring-boot", new EolCatalogIndex(CATALOG).match(byPurl).slug());
        assertEquals("nodejs", new EolCatalogIndex(CATALOG).match(byCpe).slug());
    }

    @Test
    void blankIdentitiesGetTheirOwnKeyAndStaleMappingsAreRemoved() {
        SoftwareIdentity boot = identity("pkg:maven:org.springframework.boot:spring-boot", null, null);
        SoftwareIdentity react = identity("pkg:npm::react", null, null);
        SoftwareIdentity ajv = identity("pkg:npm::ajv", null, null);
        SoftwareIdentity lodash = identity("pkg:npm::lodash", null, "lodash");
        SoftwareEolMapping wrong = mapping("::lodash", "nodejs", false);
        SoftwareEolMapping manual = mapping("pkg:npm::react", "nodejs", true);
        SoftwareEolMapping manualUnmatched = mapping("acme::thing", "go", true);
        given(CATALOG, List.of(boot, react, ajv, lodash), List.of(wrong, manual, manualUnmatched));

        assertEquals(1, service.resolveAll());

        Map<String, SoftwareEolMapping> saved = saved();
        assertEquals(List.of("pkg:maven:org.springframework.boot:spring-boot"), List.copyOf(saved.keySet()));
        assertEquals(boot.getId(), saved.values().iterator().next().getSoftwareIdentityId());
        verify(mappings).deleteAllInBatch(List.of(wrong));
        assertEquals("nodejs", manual.getEolSlug());
    }

    @Test
    void sharedKeyMapsOnlyWhenItsIdentitiesAgree() {
        SoftwareIdentity chromeA = identity("a", "google", "chrome");
        SoftwareIdentity chromeB = identity("b", "google", "Chrome");
        SoftwareIdentity goPackage = identity("pkg:npm::go", "golang", "go");
        SoftwareIdentity goTool = identity("go-tool", "golang", "go");
        SoftwareIdentity goToolTwo = identity("go-tool-2", "golang", "go");
        given(CATALOG, List.of(chromeA, chromeB, goPackage, goTool, goToolTwo), List.of());

        service.resolveAll();

        assertEquals(List.of("google::chrome"), List.copyOf(saved().keySet()));
        assertNull(saved().get("google::chrome").getSoftwareIdentityId());
    }

    @Test
    void mappingsSurviveUntilTheCatalogHasIdentifiers() {
        given(List.of(product("chrome", "google-chrome")), List.of(), List.of(mapping("google::chrome", "chrome", false)));
        service.resolveAll();
        verify(mappings, never()).deleteAllInBatch(anyIterable());
    }

    @Test
    void suggestionsResolveCanonicalKeys() {
        when(catalog.findAll()).thenReturn(CATALOG);
        when(identities.findByCanonicalKey("pkg:npm::react")).thenReturn(java.util.Optional.of(identity("pkg:npm::react", null, null)));
        assertEquals("react", service.resolveCandidates("pkg:npm::react").get(0).slug());
        assertEquals("chrome", service.resolveCandidates("google::chrome").get(0).slug());
        assertTrue(service.resolveCandidates("pkg:npm::missing").isEmpty());
    }

    private void given(List<EolProductCatalog> products, List<SoftwareIdentity> software, List<SoftwareEolMapping> existing) {
        when(catalog.findAll()).thenReturn(products);
        when(identities.findAll(any(Pageable.class))).thenReturn(new PageImpl<>(software));
        when(mappings.findAll()).thenReturn(existing);
    }

    @SuppressWarnings("unchecked")
    private Map<String, SoftwareEolMapping> saved() {
        ArgumentCaptor<Iterable<SoftwareEolMapping>> captor = ArgumentCaptor.forClass(Iterable.class);
        verify(mappings).saveAll(captor.capture());
        List<SoftwareEolMapping> rows = new ArrayList<>();
        captor.getValue().forEach(rows::add);
        return rows.stream().collect(Collectors.toMap(SoftwareEolMapping::getNormalizedKey, Function.identity()));
    }

    private static EolProductCatalog product(String slug, String... names) {
        EolProductCatalog product = new EolProductCatalog();
        product.setSlug(slug);
        product.setAliasesList(Arrays.asList(names));
        return product;
    }

    private static SoftwareIdentity identity(String canonicalKey, String vendor, String product) {
        SoftwareIdentity identity = new SoftwareIdentity();
        ReflectionTestUtils.setField(identity, "id", UUID.randomUUID());
        identity.setCanonicalKey(canonicalKey);
        identity.setVendor(vendor);
        identity.setProduct(product);
        return identity;
    }

    private static SoftwareEolMapping mapping(String key, String slug, boolean confirmed) {
        SoftwareEolMapping mapping = new SoftwareEolMapping();
        mapping.setNormalizedKey(key);
        mapping.setEolSlug(slug);
        mapping.setConfirmed(confirmed);
        return mapping;
    }
}
