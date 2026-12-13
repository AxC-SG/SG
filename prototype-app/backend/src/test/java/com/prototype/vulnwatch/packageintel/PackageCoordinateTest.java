package com.prototype.vulnwatch.packageintel;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class PackageCoordinateTest {
    @Test void normalizesSupportedNamesWithoutLosingVersionOrPlus() {
        assertEquals(new PackageCoordinate("NPM","@scope/name","1.0.0+build"),PackageCoordinate.fromPurl("pkg:npm/%40scope/name@1.0.0+build"));
        assertEquals(new PackageCoordinate("MAVEN","org.example:library","2.0"),PackageCoordinate.fromPurl("pkg:maven/org.example/library@2.0"));
        assertEquals("a-b-c",PackageCoordinate.fromPurl("pkg:pypi/A_b.C@1").name());
        assertEquals("NUGET",PackageCoordinate.fromPurl("pkg:nuget/Example@1.0.0").system());
    }
    @Test void refusesAmbiguousPrivateOrUnsupportedCoordinates() {
        for(String value:new String[]{"react","pkg:npm/react","pkg:npm/react@","pkg:deb/openssl@1","pkg:npm/react@1?repository_url=https://internal","pkg:npm/react@1#source","pkg:npm/react@1%0a"})
            assertThrows(IllegalArgumentException.class,()->PackageCoordinate.fromPurl(value),value);
    }
    @Test void providerPathsEncodeEveryUntrustedSegment() {
        assertEquals("systems/NPM/packages/%40scope%2Fname/versions/1.0.0%2Bbuild",DepsDevClient.versionPath(new PackageCoordinate("NPM","@scope/name","1.0.0+build")));
        assertFalse(DepsDevClient.versionPath(new PackageCoordinate("NPM","a?x=https://evil","1")).contains("https://"));
    }
}
