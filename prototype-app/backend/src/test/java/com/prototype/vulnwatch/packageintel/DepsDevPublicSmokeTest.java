package com.prototype.vulnwatch.packageintel;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import static org.junit.jupiter.api.Assertions.*;

/** Explicitly opt-in. Uses a public fixture coordinate, never tenant inventory. */
@EnabledIfSystemProperty(named="run.depsdev.smoke",matches="true")
class DepsDevPublicSmokeTest {
    @Test void retrievesTheKnownPublicFixtureWithTheProductionTransport() {
        var coordinate=new PackageCoordinate("NPM","react","18.2.0");
        var result=new DepsDevClient(new com.prototype.vulnwatch.client.http.OutboundHttpClient(new org.springframework.web.client.RestTemplate(),
                com.prototype.vulnwatch.client.http.OutboundHostPolicy.forTests("deps-dev=api.deps.dev")),
                new com.prototype.vulnwatch.client.http.OutboundPolicyFactory(new com.prototype.vulnwatch.client.http.OutboundPolicyDefaults(0L,1,0L,0L,true,false)),new ObjectMapper()).version(coordinate);
        assertEquals("react",result.path("versionKey").path("name").asText());
        assertEquals("18.2.0",result.path("versionKey").path("version").asText());
        assertTrue(result.path("licenses").isArray());
    }
}
