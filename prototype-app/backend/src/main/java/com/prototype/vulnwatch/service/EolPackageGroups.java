package com.prototype.vulnwatch.service;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Packages released in lockstep with an endoflife.date product that endoflife.date does not list itself: angular-sanitize
 * 1.8.0 is part of AngularJS 1.8.0, so it has the same end of life.
 *
 * <p>Exact names only. Each name was checked on December 31, 2026 against the versions published on Maven Central, npm
 * or Packagist: its release lines are release lines of the product. A package that merely shares a namespace, or that
 * ever moved to its own version numbers, does not belong here.
 */
final class EolPackageGroups {

    /** Package URL without a version, to the endoflife.date product that carries its lifecycle. */
    static final Map<String, String> PRODUCT_BY_PACKAGE = packages();

    private EolPackageGroups() {
    }

    private static Map<String, String> packages() {
        Map<String, String> packages = new LinkedHashMap<>();
        // Released together from one build; all versions exist for spring-boot itself.
        add(packages, "spring-boot", "pkg:maven/org.springframework.boot/", """
                spring-boot-actuator spring-boot-autoconfigure-processor spring-boot-cache
                spring-boot-cache-test spring-boot-configuration-metadata
                spring-boot-configuration-processor spring-boot-data-commons spring-boot-data-jpa
                spring-boot-data-jpa-test spring-boot-flyway spring-boot-health spring-boot-hibernate
                spring-boot-http-client spring-boot-http-converter spring-boot-jackson spring-boot-jackson2
                spring-boot-jdbc spring-boot-jdbc-test spring-boot-jpa spring-boot-jpa-test
                spring-boot-micrometer-metrics spring-boot-micrometer-observation spring-boot-persistence
                spring-boot-properties-migrator spring-boot-restclient spring-boot-resttestclient
                spring-boot-security spring-boot-security-oauth2-client
                spring-boot-security-oauth2-resource-server spring-boot-security-test spring-boot-servlet
                spring-boot-sql spring-boot-starter-cache spring-boot-starter-cache-test
                spring-boot-starter-data-jpa-test spring-boot-starter-flyway spring-boot-starter-jackson
                spring-boot-starter-jackson-test spring-boot-starter-jdbc-test spring-boot-starter-json
                spring-boot-starter-micrometer-metrics spring-boot-starter-restclient
                spring-boot-starter-security-oauth2-client
                spring-boot-starter-security-oauth2-resource-server spring-boot-starter-security-test
                spring-boot-starter-tomcat-runtime spring-boot-starter-webmvc
                spring-boot-starter-webmvc-test spring-boot-test spring-boot-test-autoconfigure
                spring-boot-thymeleaf spring-boot-tomcat spring-boot-transaction spring-boot-validation
                spring-boot-web-server spring-boot-webmvc spring-boot-webmvc-test
                """);
        // Same build and version as spring-core. Spring Data, Cloud and the rest version on their own.
        add(packages, "spring-framework", "pkg:maven/org.springframework/", """
                spring-aspects spring-context-indexer spring-context-support spring-core-test
                spring-instrument spring-jcl spring-r2dbc spring-test spring-webflux
                """);
        // Same build and version as spring-security-core. spring-security-rsa is separate (1.x) and left out.
        add(packages, "spring-security", "pkg:maven/org.springframework.security/", """
                spring-security-acl spring-security-aspects spring-security-cas spring-security-crypto
                spring-security-data spring-security-ldap spring-security-messaging
                spring-security-oauth2-jose spring-security-oauth2-resource-server spring-security-taglibs
                spring-security-test
                """);
        // Same version as tomcat-catalina and tomcat-embed-core.
        add(packages, "tomcat", "pkg:maven/org.apache.tomcat/", """
                tomcat-annotations-api tomcat-api tomcat-catalina tomcat-coyote tomcat-el-api
                tomcat-jaspic-api tomcat-jdbc tomcat-jni tomcat-jsp-api tomcat-juli tomcat-servlet-api
                tomcat-util tomcat-util-scan
                """);
        add(packages, "tomcat", "pkg:maven/org.apache.tomcat.embed/", """
                tomcat-embed-el tomcat-embed-websocket
                """);
        // Same version as jetty-server. alpn-api, orbit and toolchain artifacts are separate and left out.
        add(packages, "eclipse-jetty", "pkg:maven/org.eclipse.jetty/", """
                jetty-alpn-client jetty-alpn-java-client jetty-alpn-java-server jetty-alpn-openjdk8-server
                jetty-alpn-server jetty-client jetty-continuation jetty-http jetty-io jetty-jmx
                jetty-security jetty-servlet jetty-servlets jetty-util jetty-webapp jetty-websocket
                jetty-xml
                """);
        add(packages, "eclipse-jetty", "pkg:maven/org.eclipse.jetty.http2/", """
                http2-common http2-hpack http2-server
                """);
        add(packages, "eclipse-jetty", "pkg:maven/org.eclipse.jetty.websocket/", """
                websocket-api websocket-client websocket-common
                """);
        // Same version as keycloak-core. keycloak-admin-client and keycloak-authz-client have had their own releases since 26.0 and are left out.
        add(packages, "keycloak", "pkg:maven/org.keycloak/", """
                keycloak-adapter-core keycloak-adapter-spi keycloak-admin-cli keycloak-authz-policy-common
                keycloak-client-cli-dist keycloak-client-registration-api keycloak-client-registration-cli
                keycloak-common keycloak-dependencies-server-all keycloak-dependencies-server-min
                keycloak-installed-adapter keycloak-jaxrs-oauth-client keycloak-jboss-adapter-core
                keycloak-jetty-adapter-spi keycloak-jetty-core keycloak-jetty93-adapter
                keycloak-jetty94-adapter keycloak-js-adapter keycloak-kerberos-federation
                keycloak-ldap-federation keycloak-model-infinispan keycloak-model-jpa keycloak-osgi-adapter
                keycloak-saml-adapter-api-public keycloak-saml-adapter-core keycloak-saml-core
                keycloak-saml-core-public keycloak-saml-jetty-adapter-core
                keycloak-saml-servlet-filter-adapter keycloak-saml-tomcat-adapter-core
                keycloak-saml-undertow-adapter keycloak-saml-wildfly-adapter
                keycloak-saml-wildfly-elytron-adapter keycloak-server-spi keycloak-server-spi-private
                keycloak-services keycloak-servlet-adapter-spi keycloak-servlet-filter-adapter
                keycloak-spring-boot-2-adapter keycloak-spring-boot-adapter
                keycloak-spring-boot-adapter-core keycloak-spring-security-adapter keycloak-sssd-federation
                keycloak-themes keycloak-tomcat-adapter keycloak-tomcat-adapter-spi
                keycloak-tomcat-core-adapter keycloak-undertow-adapter keycloak-undertow-adapter-spi
                keycloak-util-embedded-ldap keycloak-wildfly-adapter keycloak-wildfly-adduser
                keycloak-wildfly-elytron-oidc-adapter
                """);
        // Same version as dropwizard-core. io.dropwizard.metrics is a separate project and left out.
        add(packages, "dropwizard", "pkg:maven/io.dropwizard/", """
                dropwizard-assets dropwizard-auth dropwizard-client dropwizard-configuration dropwizard-db
                dropwizard-forms dropwizard-hibernate dropwizard-http2 dropwizard-jackson dropwizard-jersey
                dropwizard-jetty dropwizard-lifecycle dropwizard-logging dropwizard-metrics
                dropwizard-metrics-graphite dropwizard-migrations dropwizard-request-logging
                dropwizard-servlets dropwizard-testing dropwizard-util dropwizard-validation
                dropwizard-views dropwizard-views-freemarker dropwizard-views-mustache
                """);
        // Same version as log4j-core.
        add(packages, "log4j", "pkg:maven/org.apache.logging.log4j/", """
                log4j-1.2-api log4j-api log4j-jcl log4j-jul log4j-slf4j-impl log4j-slf4j2-impl
                log4j-to-slf4j log4j-web
                """);
        // Maven core modules only, same version as maven-core. Plugins, resolver and shared libraries version on their own.
        add(packages, "apache-maven", "pkg:maven/org.apache.maven/", """
                maven-aether-provider maven-artifact maven-builder-support maven-core maven-model
                maven-model-builder maven-plugin-api maven-repository-metadata maven-resolver-provider
                maven-settings maven-settings-builder
                """);
        // Same version as groovy.
        add(packages, "apache-groovy", "pkg:maven/org.codehaus.groovy/", """
                groovy-xml
                """);
        // Same version as ant.
        add(packages, "ant", "pkg:maven/org.apache.ant/", """
                ant-launcher
                """);
        // Same version as jruby. jzlib and dirgra are separate and left out.
        add(packages, "jruby", "pkg:maven/org.jruby/", """
                jruby-base jruby-stdlib
                """);
        // Modules of the AngularJS release, same version as angular. Community angular-* packages are left out.
        add(packages, "angularjs", "pkg:npm/", """
                angular-animate angular-aria angular-cookies angular-loader angular-messages angular-mocks
                angular-resource angular-route angular-sanitize angular-touch
                """);
        // Released with react; every 16+ release line is shared.
        add(packages, "react", "pkg:npm/", """
                react-dom react-is react-test-renderer
                """);
        // Released with react-native. Patch numbers differed up to 0.74, the 0.x release line never did, and lifecycles are per line.
        add(packages, "react-native", "pkg:npm/%40react-native/", """
                assets-registry babel-plugin-codegen babel-preset codegen community-cli-plugin
                debugger-frontend dev-middleware gradle-plugin js-polyfills normalize-colors
                virtualized-lists
                """);
        // Same version as eslint. Other @eslint packages version on their own.
        add(packages, "eslint", "pkg:npm/%40eslint/", """
                js
                """);
        // Components split from symfony/symfony, same version. Polyfills and *-contracts version on their own.
        add(packages, "symfony", "pkg:composer/symfony/", """
                console css-selector error-handler event-dispatcher finder http-foundation http-kernel mime
                process routing string translation var-dumper
                """);
        return Map.copyOf(packages);
    }

    private static void add(Map<String, String> packages, String slug, String prefix, String names) {
        for (String name : names.trim().split("\\s+")) {
            packages.put(prefix + name, slug);
        }
    }
}
