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
        return CbomRelationshipExtractor.capabilityOnly(Set.of(assets),
                new CbomRelationshipExtractor(new ObjectMapper()).extract(json.getBytes(StandardCharsets.UTF_8)));
    }

    @Test void assetsALibraryOnlyProvidesAreCapability(){
        String provides="{\"ref\":\"lib\",\"provides\":[\"kem\",\"sig\"]}";
        assertThat(capability("{\"ref\":\"app\",\"dependsOn\":[\"lib\"]},"+provides,"kem","sig")).containsExactlyInAnyOrder("kem","sig");
        // An algorithm that only an unused algorithm needs is not used either.
        assertThat(capability(provides+",{\"ref\":\"kem\",\"dependsOn\":[\"sha3\"]}","kem","sig","sha3"))
                .containsExactlyInAnyOrder("kem","sig","sha3");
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
