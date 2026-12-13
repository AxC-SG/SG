package com.prototype.vulnwatch.security;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.prototype.vulnwatch.service.FixDemoDataSeeder;
import org.junit.jupiter.api.Test;
import org.springframework.web.server.ResponseStatusException;

class UnfinishedCapabilityBoundaryTest {
    @Test
    void syntheticFixDataCannotBeGenerated() {
        assertThatThrownBy(() -> new FixDemoDataSeeder().generateDemoFixes()).isInstanceOf(ResponseStatusException.class);
    }
}
