package com.prototype.vulnwatch.service.cbom;

import static org.assertj.core.api.Assertions.assertThat;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import org.junit.jupiter.api.Test;

class CbomRelationshipExtractorTest {
    @Test void extractsCycloneDxDeclaredDependencies(){
        String json="{\"dependencies\":[{\"ref\":\"crypto:key\",\"dependsOn\":[\"crypto:algorithm\"]}]}";
        assertThat(new CbomRelationshipExtractor(new ObjectMapper()).extract(json.getBytes(StandardCharsets.UTF_8)))
                .containsExactly(new CbomRelationshipExtractor.DeclaredRelationship("crypto:key","crypto:algorithm"));
    }

    @Test void extractsLibraryProvidesEdges(){
        String json="{\"dependencies\":[{\"ref\":\"lib:openssl\",\"provides\":[\"alg:aes\"]}]}";
        assertThat(new CbomRelationshipExtractor(new ObjectMapper()).extract(json.getBytes(StandardCharsets.UTF_8)))
                .containsExactly(new CbomRelationshipExtractor.DeclaredRelationship("lib:openssl","alg:aes",
                        CbomRelationshipExtractor.PROVIDES,"Crypto library provides this asset (CycloneDX provides)"));
    }

    private static Set<String> capability(String dependencies, String... assets) {
        String json = "{\"dependencies\":[" + dependencies + "]}";
        return CbomRelationshipExtractor.capabilityOnly(Set.of(assets), Set.of(),
                new CbomRelationshipExtractor(new ObjectMapper()).extract(json.getBytes(StandardCharsets.UTF_8)));
    }

    @Test void assetsALibraryOnlyProvidesAreCapability(){
        String provides="{\"ref\":\"lib\",\"provides\":[\"kem\",\"sig\"]}";
        assertThat(capability("{\"ref\":\"app\",\"dependsOn\":[\"lib\"]},"+provides,"kem","sig")).containsExactlyInAnyOrder("kem","sig");
        // An algorithm that only an unused algorithm needs is not used either.
        assertThat(capability(provides+",{\"ref\":\"kem\",\"dependsOn\":[\"sha3\"]}","kem","sig","sha3"))
                .containsExactlyInAnyOrder("kem","sig","sha3");
    }

    private static com.prototype.vulnwatch.domain.CbomComponent found(String name, String version, String... files) {
        var component = new com.prototype.vulnwatch.domain.CbomComponent();
        component.setName(name);
        component.setLibraryVersion(version);
        component.setSourceLocations(java.util.Arrays.stream(files).map(file -> "{\"location\":\"" + file + "\"}")
                .collect(java.util.stream.Collectors.joining(",", "[", "]")));
        return component;
    }

    private static Set<String> located(com.prototype.vulnwatch.domain.CbomComponent library, com.prototype.vulnwatch.domain.CbomComponent asset) {
        return CbomRelationshipExtractor.usedWhereProviderIs(java.util.Map.of("lib", library, "rsa", asset), java.util.List.of(
                new CbomRelationshipExtractor.DeclaredRelationship("lib", "rsa", CbomRelationshipExtractor.PROVIDES, "")));
    }

    @Test void aProvidedAssetFoundWhereItsLibraryIsCalledIsUsed(){
        assertThat(located(found("jws","0.2.6","lib/insecurity.ts"), found("RSA",null,"lib/insecurity.ts"))).containsExactly("rsa");
        // Another package that calls the library ships with the application.
        assertThat(located(found("crypto-js","3.3.0","dependencies/npm/pdfkit@0.11.0/js/pdfkit.js"),
                found("MD5",null,"dependencies/npm/pdfkit@0.11.0/js/pdfkit.js"))).containsExactly("rsa");
        // The application's own folder may be named like the library.
        assertThat(located(found("jwt","1.0","src/jwt/sign.ts"), found("RSA",null,"src/jwt/sign.ts"))).containsExactly("rsa");
        String provides="{\"dependencies\":[{\"ref\":\"lib\",\"provides\":[\"rsa\",\"kem\"]},{\"ref\":\"rsa\",\"dependsOn\":[\"sha\"]}]}";
        assertThat(CbomRelationshipExtractor.capabilityOnly(Set.of("rsa","kem","sha"), Set.of("rsa","lib"),
                new CbomRelationshipExtractor(new ObjectMapper()).extract(provides.getBytes(StandardCharsets.UTF_8)))).containsExactly("kem");
    }

    @Test void theLinesThatImplementAnAlgorithmAreNotAUse(){
        assertThat(located(found("circl","1.6"), found("Dilithium2",null,"sign/schemes/schemes.go"))).isEmpty();
        assertThat(located(found("jws","0.2.6","lib/insecurity.ts"), found("RSA",null,"lib/other.ts"))).isEmpty();
        for (String own : new String[] {"dependencies/npm/jws@0.2.6/index.js","node_modules/jws/index.js","jws-0.2.6/index.js"})
            assertThat(located(found("@scope/jws","0.2.6",own), found("RSA",null,own))).isEmpty();
    }

    @Test void anythingThatDependsOnAProvidedAssetMakesItUsed(){
        String provides="{\"ref\":\"lib\",\"provides\":[\"kem\",\"sig\"]}";
        assertThat(capability(provides+",{\"ref\":\"app\",\"dependsOn\":[\"kem\"]}","kem","sig")).containsExactly("sig");
        // Use passes through other used assets: application -> protocol -> group.
        assertThat(capability(provides+",{\"ref\":\"app\",\"dependsOn\":[\"tls\"]},{\"ref\":\"tls\",\"dependsOn\":[\"kem\"]}","tls","kem","sig"))
                .containsExactly("sig");
        // A certificate or key nothing refers to is the application's own.
        assertThat(capability(provides+",{\"ref\":\"key\",\"dependsOn\":[\"kem\"]}","key","kem","sig")).containsExactly("sig");
    }

    @Test void halvesOnlyAHybridRefersToAreItsParts(){
        String hybrid="{\"ref\":\"h\",\"dependsOn\":[\"x\",\"m\"]}";
        for(String app:new String[]{"h","x"}){
            String json="{\"dependencies\":[{\"ref\":\"app\",\"dependsOn\":[\""+app+"\"]},"+hybrid+"]}";
            var parts=CbomRelationshipExtractor.hybridParts(Set.of("h","x","m"),Set.of("h"),
                    new CbomRelationshipExtractor(new ObjectMapper()).extract(json.getBytes(StandardCharsets.UTF_8)));
            assertThat(parts.keySet()).isEqualTo("h".equals(app)?Set.of("x","m"):Set.of("m"));
        }
        assertThat(CbomSourceLocations.within("[{\"location\":\"a.c\",\"line\":1}]","[{\"location\":\"a.c\",\"line\":1,\"additionalContext\":\"x\"}]")).isTrue();
        assertThat(CbomSourceLocations.within("[{\"location\":\"a.c\",\"line\":9}]","[{\"location\":\"a.c\",\"line\":1}]")).isFalse();
    }

    @Test void documentsWithoutLibraryProvidesHaveNoCapability(){
        assertThat(capability("{\"ref\":\"a\",\"dependsOn\":[\"b\"]},{\"ref\":\"b\",\"dependsOn\":[\"a\"]}","a","b")).isEmpty();
        assertThat(capability("","a")).isEmpty();
    }
}
