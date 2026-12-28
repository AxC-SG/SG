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
    @Test void acceptsMavenClassifiersWithoutAcceptingRegistryOverrides() {
        assertEquals(new PackageCoordinate("MAVEN","io.netty:native","4.2.Final"),PackageCoordinate.fromPurl("pkg:maven/io.netty/native@4.2.Final?classifier=linux-aarch_64&type=jar"));
        assertEquals("io.netty:native",PackageCoordinate.fromPurl("pkg:maven/io.netty/native@4.2.Final?type=jar&classifier=osx-x86_64").name());
        for(String query:new String[]{"classifier=linux&repository_url=https://private","classifier=a&classifier=b","classifier=","classifier=../../private","type=zip","classifier=linux&unknown=value"})
            assertThrows(IllegalArgumentException.class,()->PackageCoordinate.fromPurl("pkg:maven/io.netty/native@4.2.Final?"+query));
    }
    @Test void providerPathsEncodeEveryUntrustedSegment() {
        assertEquals("systems/NPM/packages/%40scope%2Fname/versions/1.0.0%2Bbuild",DepsDevClient.versionPath(new PackageCoordinate("NPM","@scope/name","1.0.0+build")));
        assertFalse(DepsDevClient.versionPath(new PackageCoordinate("NPM","a?x=https://evil","1")).contains("https://"));
    }
}
