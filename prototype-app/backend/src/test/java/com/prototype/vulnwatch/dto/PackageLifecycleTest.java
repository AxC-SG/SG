package com.prototype.vulnwatch.dto;

import static com.prototype.vulnwatch.dto.PackageLifecycle.Signal.ARCHIVED;
import static com.prototype.vulnwatch.dto.PackageLifecycle.Signal.DEPRECATED;
import static com.prototype.vulnwatch.dto.PackageLifecycle.Signal.NO_RECENT_RELEASE;
import static com.prototype.vulnwatch.dto.PackageLifecycle.Signal.OUTDATED;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.time.Instant;
import java.time.LocalDate;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class PackageLifecycleTest {
    private static final LocalDate TODAY = LocalDate.of(2026, 12, 31);

    private static PackageLifecycle of(String installed, String installedDate, boolean deprecated, boolean archived, String latest, String latestDate) {
        return PackageLifecycle.of(new PackageLifecycle.Evidence(installed, installedDate, deprecated, deprecated ? " Moved to other " : "", "github.com/a/b",
                archived, "2026-08-24T00:00:00Z", latest, latestDate, Instant.parse("2026-12-25T10:00:00Z")), TODAY);
    }

    @Test
    void listsEverySignalMostSeriousFirst() {
        var all = of("1.0.0", "2018-01-01T00:00:00Z", true, true, "2.0.0", "2020-01-01T00:00:00Z");
        assertEquals(List.of(DEPRECATED, ARCHIVED, NO_RECENT_RELEASE, OUTDATED), all.signals());
        assertEquals("Moved to other", all.deprecationMessage());
        assertEquals("2026-08-24", all.repositoryCheckedAt());
        assertEquals("2026-12-25", all.checkedAt());
    }

    @Test
    void recentReleaseLooksAtThePackageNotTheInstalledVersion() {
        assertEquals(List.of(), of("1.0.0", "2015-01-01T00:00:00Z", false, false, "1.9.0", "2026-01-01T00:00:00Z").signals());
        // The installed version is newer than the provider's default version.
        assertEquals(List.of(), of("1.9.1", "2026-01-01T00:00:00Z", false, false, "1.5.0", "2020-01-01T00:00:00Z").signals());
        assertEquals(List.of(), of("1.0.0", "2020-01-01T00:00:00Z", false, false, "1.1.0", "2024-12-31T00:00:00Z").signals(), "exactly two years is not over two years");
        assertEquals(List.of(NO_RECENT_RELEASE), of("1.0.0", "2020-01-01T00:00:00Z", false, false, "1.1.0", "2024-12-30T00:00:00Z").signals());
    }

    @Test
    void missingMetadataGivesNoSignal() {
        var none = PackageLifecycle.of(new PackageLifecycle.Evidence("1.0.0", "2010-01-01T00:00:00Z", false, null, null, false, null, null, null, null), TODAY);
        assertEquals(List.of(), none.signals());
        assertNull(none.latestReleaseDate());
        assertNull(none.repository());
        assertNull(none.checkedAt());
        assertEquals(List.of(), of("1.0.0", "bad", false, false, "1.0.0", "not-a-date").signals());
    }

    @ParameterizedTest
    @CsvSource({
            "1.9.9,2.0.0,true", "v1.2.3,2.0.0,true", "2.0.0,2.9.0,false", "3.0.0,2.0.0,false",
            "0.2.0,0.9.0,false", "0.9.0,1.0.0,true",
            "2.0.0-beta.1,2.0.0,false", "1.0.0-rc.1,2.0.0,true", "1.0.0,2.0.0-rc.1,false", "1.0.0,2.0.0+build.5,true",
            "10.0.0,9.0.0,false", "9.0.0,10.0.0,true", "latest,2.0.0,false", "1.0.0,,false", ",2.0.0,false"
    })
    void comparesMajorVersions(String installed, String latest, boolean expected) {
        assertEquals(expected, PackageLifecycle.behindLatestMajor(installed, latest));
    }
}
