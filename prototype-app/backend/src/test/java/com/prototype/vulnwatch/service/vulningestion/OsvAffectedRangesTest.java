package com.prototype.vulnwatch.service.vulningestion;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.client.http.OsvApiClient.OsvAffected;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class OsvAffectedRangesTest {
    private final ObjectMapper mapper = new ObjectMapper();
    @Test void keepsDisjointReleaseLinesAndExclusiveFixedBoundaries() throws Exception {
        var affected = mapper.readValue("""
          {"package":{"ecosystem":"npm","name":"cross-spawn"},"ranges":[{"type":"SEMVER","events":[
           {"introduced":"0"},{"fixed":"6.0.8"},{"introduced":"7.0.0"},{"fixed":"7.1.1"}]}]}
          """, OsvAffected.class);
        var intervals = OsvAffectedRanges.intervals(affected);
        assertEquals(2, intervals.size());
        assertNull(intervals.get(0).start());
        assertEquals("6.0.8", intervals.get(0).end());
        assertFalse(intervals.get(0).endInclusive());
        assertEquals("7.0.0", intervals.get(1).start());
    }
    @Test void ignoresCommitRangesButKeepsExplicitVersions() throws Exception {
        var affected = mapper.readValue("""
          {"package":{"ecosystem":"npm","name":"example"},"versions":["1.0.0"],
           "ranges":[{"type":"GIT","events":[{"introduced":"abcdef"}]}]}
          """, OsvAffected.class);
        var intervals = OsvAffectedRanges.intervals(affected);
        assertEquals(1, intervals.size());
        assertEquals("1.0.0", intervals.get(0).exact());
    }
    @Test void distinguishesLastAffectedFromExclusiveLimit() throws Exception {
        var affected = mapper.readValue("""
          {"package":{"ecosystem":"PyPI","name":"example"},"ranges":[{"type":"ECOSYSTEM","events":[
           {"introduced":"1"},{"last_affected":"2"},{"introduced":"3"},{"limit":"4"}]}]}
          """, OsvAffected.class);
        var intervals = OsvAffectedRanges.intervals(affected);
        assertTrue(intervals.get(0).endInclusive());
        assertFalse(intervals.get(1).endInclusive());
    }
    @Test void refusesMalformedIntervals() throws Exception {
        var affected = mapper.readValue("""
          {"package":{"ecosystem":"npm","name":"example"},"ranges":[{"type":"SEMVER","events":[{"fixed":"2"}]}]}
          """, OsvAffected.class);
        assertThrows(IllegalArgumentException.class, () -> OsvAffectedRanges.intervals(affected));
    }
    @Test void nativeDebianRangeAvoidsExpandingRedundantVersionsButKeepsExplicitExceptions() throws Exception {
        var affected=mapper.readValue("""
          {"package":{"ecosystem":"Debian:12","name":"chromium"},
           "versions":["148.0.0-1~deb12u1","149.0.7827.53-1~deb12u1"],
           "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"149.0.7827.53-1~deb12u1"}]}]}
          """,OsvAffected.class);
        var intervals=OsvAffectedRanges.intervals(affected);
        assertEquals(2,intervals.size());
        assertTrue(intervals.stream().allMatch(value -> value.scheme()==com.prototype.vulnwatch.domain.VersionScheme.DPKG));
        assertTrue(intervals.stream().anyMatch(value -> "149.0.7827.53-1~deb12u1".equals(value.exact())));
        assertFalse(intervals.stream().anyMatch(value -> "148.0.0-1~deb12u1".equals(value.exact())));
    }
    @Test void historicalPythonVersionsRemainExplicitWhenTheirRangeComparisonIsUndefined() throws Exception {
        var affected=mapper.readValue("""
          {"package":{"ecosystem":"PyPI","name":"example"},"versions":["0.1-bulbasaur","0.2"],
           "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.0"}]}]}
          """,OsvAffected.class);
        var intervals=OsvAffectedRanges.intervals(affected);
        assertEquals(2,intervals.size());
        assertTrue(intervals.stream().anyMatch(value -> "0.1-bulbasaur".equals(value.exact())));
        assertFalse(intervals.stream().anyMatch(value -> "0.2".equals(value.exact())));
    }
    @Test void repeatedLastAffectedValuesEstablishEndpointsWithoutInventingAnInterval() throws Exception {
        var affected=mapper.readValue("""
          {"package":{"ecosystem":"PyPI","name":"example"},"ranges":[{"type":"ECOSYSTEM","events":[
           {"introduced":"0"},{"last_affected":"2.5"},{"last_affected":"2.5.1"}]}]}
          """,OsvAffected.class);
        var intervals=OsvAffectedRanges.intervals(affected);
        assertEquals(2,intervals.size());
        assertEquals("2.5",intervals.get(0).end());assertTrue(intervals.get(0).endInclusive());
        assertEquals("2.5.1",intervals.get(1).exact());assertNull(intervals.get(1).start());assertNull(intervals.get(1).end());
    }
    @Test void additionalFixedBoundariesCannotBroadenPreviouslyEstablishedReleaseLines() throws Exception {
        var affected=mapper.readValue("""
          {"package":{"ecosystem":"PyPI","name":"example"},"ranges":[{"type":"ECOSYSTEM","events":[
           {"introduced":"5.0.0"},{"fixed":"5.0.12"},{"introduced":"6.0.0"},{"fixed":"6.0.5"},
           {"introduced":"6.2.0"},{"fixed":"6.2.2"},{"fixed":"6.2.6"},{"fixed":"6.0.16"},{"fixed":"5.0.46"}]}]}
          """,OsvAffected.class);
        var intervals=OsvAffectedRanges.intervals(affected);assertEquals(3,intervals.size());
        assertEquals("5.0.12",intervals.get(0).end());assertEquals("6.0.5",intervals.get(1).end());assertEquals("6.2.2",intervals.get(2).end());
    }
    @Test void anUnpairedFixedVersionInsideAnAffectedRangeRemainsAConflict() throws Exception {
        var affected=mapper.readValue("""
          {"package":{"ecosystem":"PyPI","name":"example"},"ranges":[{"type":"ECOSYSTEM","events":[
           {"introduced":"1.0"},{"fixed":"3.0"},{"fixed":"2.0"}]}]}
          """,OsvAffected.class);
        assertThrows(IllegalArgumentException.class,()->OsvAffectedRanges.intervals(affected));
    }
}
