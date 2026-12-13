package com.prototype.vulnwatch.packageintel;

import com.prototype.vulnwatch.util.IdentityUtil;
import com.prototype.vulnwatch.util.PurlUtil;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class ScopedPackageIdentityTest {
    @Test void rawAndEncodedNpmScopesProduceTheSameCorrelationCoordinates() {
        var raw=PurlUtil.parse("pkg:npm/@scope/library@1.2.3");
        var encoded=PurlUtil.parse("pkg:npm/%40scope/library@1.2.3");
        assertEquals("@scope",raw.namespace());assertEquals("library",raw.packageName());assertEquals("1.2.3",raw.version());
        assertEquals(raw.namespace(),encoded.namespace());assertEquals(raw.packageName(),encoded.packageName());
        assertTrue(IdentityUtil.correlationCoordKeys("npm","@scope/library","pkg:npm/@scope/library@1.2.3").contains(IdentityUtil.coordKey("npm","@scope","library")));
    }
    @Test void namespacedPackagesMatchProviderCoordinatesWithoutMatchingUnrelatedUnscopedNames() {
        var npm=IdentityUtil.correlationCoordKeys("npm","library","pkg:npm/%40scope/library@1.2.3");
        assertTrue(npm.contains(IdentityUtil.coordKey("npm","@scope/library")));
        assertFalse(npm.contains(IdentityUtil.coordKey("npm","library")));
        assertFalse(npm.contains(IdentityUtil.coordKey("npm","@other/library")));
        var maven=IdentityUtil.correlationCoordKeys("maven","core","pkg:maven/org.example/core@1.0");
        assertTrue(maven.contains(IdentityUtil.coordKey("maven","org.example","core")));
        assertTrue(maven.contains(IdentityUtil.coordKey("maven","org.example:core")));
        assertFalse(maven.contains(IdentityUtil.coordKey("maven","core")));
    }
    @Test void aScopeWithoutAVersionCannotBecomeAnInventedVersionMatch() {
        var value=PurlUtil.parse("pkg:npm/@scope/library");assertNull(value.version());assertEquals("library",value.packageName());assertEquals("@scope",value.namespace());
    }
}
