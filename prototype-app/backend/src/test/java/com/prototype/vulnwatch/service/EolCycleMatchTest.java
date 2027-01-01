package com.prototype.vulnwatch.service;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class EolCycleMatchTest {

    @ParameterizedTest
    @CsvSource({
            "10.4.0, 1, false", "10.4.0, 10, true", "1.20.3, 1.2, false", "1.2.3, 1.2, true", "1.2, 1.2, true",
            "1.2, 1.2.3, false", "v7.30.6, 7, true", "1.5.14.RELEASE, 1.5, true", "1.1.1k, 1.1.1, true",
            "2012-r2, 2012-r2, true", "2012-r20, 2012-r2, false", "5-sp35, 5-sp3, false", "5-spx, 5-sp, false", "source, 1, false"
    })
    void matchesOnlyUpToASegmentBoundary(String version, String cycle, boolean expected) {
        assertEquals(expected, EolCycleMatch.matches(version, cycle));
    }

    @Test
    void mostSpecificCycleWinsWhateverTheOrder() {
        assertEquals(Optional.of("2.12"), EolCycleMatch.best("2.12.4", List.of("2", "2.3", "2.12", "1")));
        assertEquals(Optional.of("2"), EolCycleMatch.best("2.24.1", List.of("2.3", "2.12", "2", "1")));
        assertEquals(Optional.empty(), EolCycleMatch.best("4.1.6", List.of("4.3", "3.2")));
    }
}
