package com.prototype.vulnwatch.service.ownership;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.Connection;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.Page;
import com.prototype.vulnwatch.service.ownership.directory.DirectoryProviderClient.ProviderFailure;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class ProviderProbeTest {

    private final UUID source = UUID.randomUUID();
    private final DirectoryProviderClient provider = mock(DirectoryProviderClient.class);

    private void tables() {
        when(provider.tables()).thenReturn(List.of("users", "groups"));
        when(provider.connect(source)).thenReturn(new Connection("c", Map.of()));
    }

    @Test
    void aProviderFailureKeepsItsStableCode() {
        tables();
        when(provider.fetch(any(), eq("users"), isNull(), eq(false))).thenThrow(new ProviderFailure("FORBIDDEN", "Grant consent"));
        var result = ProviderProbe.test(provider, source);
        assertThat(result.succeeded()).isFalse();
        assertThat(result.failure()).isEqualTo("FORBIDDEN");
        assertThat(result.message()).isEqualTo("Grant consent");
    }

    @Test
    void anUnexpectedRuntimeExceptionBecomesACleanFailureWithoutItsMessage() {
        tables();
        when(provider.fetch(any(), any(), any(), eq(false))).thenThrow(new IllegalStateException("jdbc:secret@host stack detail"));
        var test = ProviderProbe.test(provider, source);
        assertThat(test.succeeded()).isFalse();
        assertThat(test.failure()).isEqualTo("BAD_RESPONSE");
        assertThat(test.message()).doesNotContain("secret");
        var preview = ProviderProbe.preview(provider, source, 3);
        assertThat(preview.succeeded()).isFalse();
        assertThat(preview.failure()).isEqualTo("BAD_RESPONSE");
        assertThat(preview.message()).doesNotContain("secret");
    }

    @Test
    void aFailingConnectIsHandledToo() {
        when(provider.connect(source)).thenThrow(new NullPointerException("internal"));
        assertThat(ProviderProbe.test(provider, source).failure()).isEqualTo("BAD_RESPONSE");
        assertThat(ProviderProbe.preview(provider, source, 3).failure()).isEqualTo("BAD_RESPONSE");
    }

    @Test
    void aReadableProviderSucceeds() {
        tables();
        when(provider.fetch(any(), any(), any(), eq(false))).thenReturn(new Page(List.of(), null, true, false));
        assertThat(ProviderProbe.test(provider, source).succeeded()).isTrue();
    }
}
