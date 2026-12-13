package com.prototype.vulnwatch.packageintel;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class PackageEvidenceCollectorTest {
    private final ObjectMapper mapper=new ObjectMapper();
    private final DepsDevClient client=mock(DepsDevClient.class);
    private final PackageCoordinate c=new PackageCoordinate("NPM","example","1");
    @Test void validatesIdentityBeforeAcceptingProviderEvidence() throws Exception {
        when(client.version(c)).thenReturn(mapper.readTree("{\"versionKey\":{\"system\":\"NPM\",\"name\":\"different\",\"version\":\"1\"}}"));
        assertThrows(DepsDevClient.ProviderFailure.class,()->new PackageEvidenceCollector(client,mapper).collect(c,true));
        verify(client,never()).dependencies(any());
    }
    @Test void retainsEvidenceAndMarksOptionalFailuresWithoutChangingScoring() throws Exception {
        when(client.version(c)).thenReturn(mapper.readTree("{\"versionKey\":{\"system\":\"NPM\",\"name\":\"example\",\"version\":\"1\"},\"licenses\":[\"MIT\"]}"));
        when(client.versions(c)).thenThrow(new DepsDevClient.ProviderFailure(503));
        when(client.dependencies(c)).thenThrow(new DepsDevClient.ProviderFailure(404));
        when(client.requirements(c)).thenReturn(mapper.readTree("{}"));
        var result=new PackageEvidenceCollector(client,mapper).collect(c,true);
        assertEquals("MIT",result.path("version").path("licenses").get(0).asText());
        assertFalse(result.path("scoringEnabled").asBoolean());assertEquals(2,result.path("warnings").size());
    }
    @Test void unresolvedGraphsArePartialEvidenceAndUpgradeCandidatesAreComparedSeparately() throws Exception {
        when(client.version(c)).thenReturn(mapper.readTree("{\"versionKey\":{\"system\":\"NPM\",\"name\":\"example\",\"version\":\"1\"}}"));
        when(client.versions(c)).thenReturn(mapper.readTree("{\"versions\":[{\"versionKey\":{\"system\":\"NPM\",\"name\":\"example\",\"version\":\"2\"},\"isDefault\":true}]}"));
        when(client.version(new PackageCoordinate("NPM","example","2"))).thenReturn(mapper.readTree("{\"versionKey\":{\"system\":\"NPM\",\"name\":\"example\",\"version\":\"2\"},\"licenses\":[\"MIT\"]}"));
        when(client.requirements(c)).thenReturn(mapper.readTree("{\"npm\":{\"dependencies\":{\"dependencies\":[{\"name\":\"child\",\"requirement\":\"^2.0.0\"}]}}}"));
        when(client.dependencies(c)).thenReturn(mapper.readTree("{\"nodes\":[{\"versionKey\":{\"system\":\"NPM\",\"name\":\"example\",\"version\":\"1\"},\"errors\":[\"unresolved requirement\"]}],\"edges\":[]}"));
        var result=new PackageEvidenceCollector(client,mapper).collect(c,true);
        assertEquals("^2.0.0",result.path("requirementRows").get(0).path("requirement").asText());
        assertEquals("2",result.path("candidateEvidence").path("versionKey").path("version").asText());
        assertTrue(result.path("warnings").toString().contains("GRAPH_RESOLUTION_GAPS"));assertFalse(result.path("scoringEnabled").asBoolean());
    }
    @Test void graphsRemainOptionalAndAreNeverImplicitForUnrequestedEnrichment() throws Exception {
        when(client.version(c)).thenReturn(mapper.readTree("{\"versionKey\":{\"system\":\"NPM\",\"name\":\"example\",\"version\":\"1\"}}"));
        when(client.versions(c)).thenReturn(mapper.readTree("{\"versions\":[]}"));
        var result=new PackageEvidenceCollector(client,mapper).collect(c,false);
        assertFalse(result.has("upstreamGraph"));verify(client,never()).dependencies(any());
    }
    private void advisoryFixture(int count) {
        var version=mapper.createObjectNode();version.set("versionKey",mapper.valueToTree(java.util.Map.of("system","NPM","name","example","version","1")));
        var references=version.putArray("advisoryKeys");
        for(int i=0;i<count;i++) references.addObject().put("id","GHSA-test-"+i);
        when(client.version(c)).thenReturn(version);
        var versions=mapper.createObjectNode();versions.putArray("versions");when(client.versions(c)).thenReturn(versions);
        when(client.advisory(anyString())).thenAnswer(call->mapper.createObjectNode().set("advisoryKey",mapper.createObjectNode().put("id",call.getArgument(0,String.class))));
    }
    @Test void expandsAllTwentyFiveAdvisoriesInsteadOfOnlyThree() {
        advisoryFixture(25);
        var result=new PackageEvidenceCollector(client,mapper).collect(c,false);
        assertEquals(25,result.path("advisories").size());assertTrue(result.path("warnings").isEmpty());
        assertFalse(result.path("scoringEnabled").asBoolean());
    }
    @Test void advisoryExpansionRemainsBoundedForLargeProviderResponses() {
        advisoryFixture(40);
        var result=new PackageEvidenceCollector(client,mapper).collect(c,false);
        assertEquals(32,result.path("advisories").size());
        assertTrue(result.path("warnings").toString().contains("ADVISORY_DETAILS_LIMIT"));
        verify(client,times(32)).advisory(anyString());
    }
    @Test void repeatedReferencesDoNotConsumeTheBudgetOrDuplicateEvidence() {
        advisoryFixture(1);
        ((com.fasterxml.jackson.databind.node.ArrayNode)client.version(c).path("advisoryKeys")).addObject().put("id","GHSA-test-0");
        var result=new PackageEvidenceCollector(client,mapper).collect(c,false);
        assertEquals(1,result.path("advisories").size());verify(client,times(1)).advisory(anyString());
    }
    @Test void providerRateLimitsReachQueueBackoffInsteadOfPublishingIncompleteEvidence() {
        advisoryFixture(4);var throttled=new DepsDevClient.ProviderFailure(429,120);
        when(client.advisory("GHSA-test-3")).thenThrow(throttled);
        assertSame(throttled,assertThrows(DepsDevClient.ProviderFailure.class,()->new PackageEvidenceCollector(client,mapper).collect(c,false)));
    }
    @Test void missingUpstreamAdvisoriesRemainExplicitGapsWhileOtherDetailsAreRetained() {
        advisoryFixture(4);when(client.advisory("GHSA-test-3")).thenThrow(new DepsDevClient.ProviderFailure(404));
        var result=new PackageEvidenceCollector(client,mapper).collect(c,false);
        assertEquals(3,result.path("advisories").size());
        assertTrue(result.path("warnings").toString().contains("ADVISORY_DETAILS_UNAVAILABLE"));
    }
}
