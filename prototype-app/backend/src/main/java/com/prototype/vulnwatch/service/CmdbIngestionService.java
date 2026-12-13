package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.dto.CmdbInventorySyncResponse;
import com.prototype.vulnwatch.service.cmdbingestion.CmdbInventoryIngestionRunner;
import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class CmdbIngestionService {

    private final CmdbInventoryIngestionRunner cmdbInventoryIngestionRunner;

    public CmdbIngestionService(CmdbInventoryIngestionRunner cmdbInventoryIngestionRunner) {
        this.cmdbInventoryIngestionRunner = cmdbInventoryIngestionRunner;
    }

    @Transactional
    public CmdbInventorySyncResponse ingestRows(
            Tenant tenant,
            String sourceSystem,
            List<Map<String, String>> installRowValues,
            List<Map<String, String>> discoveryRowValues,
            HostInventorySourceDescriptor sourceDescriptor
    ) {
        return cmdbInventoryIngestionRunner.ingestRows(
                tenant,
                sourceSystem,
                installRowValues,
                discoveryRowValues,
                sourceDescriptor
        );
    }

    /**
     * Software for hosts the caller has already matched; the hosts themselves are not updated
     * (see {@link CmdbInventoryIngestionRunner#ingestRowsForKnownHosts}).
     */
    @Transactional
    public CmdbInventorySyncResponse ingestRowsForKnownHosts(
            Tenant tenant,
            String sourceSystem,
            Map<com.prototype.vulnwatch.domain.Ci, List<Map<String, String>>> rowsByCi,
            HostInventorySourceDescriptor sourceDescriptor
    ) {
        return cmdbInventoryIngestionRunner.ingestRowsForKnownHosts(tenant, sourceSystem, rowsByCi, sourceDescriptor);
    }

    public record HostInventorySourceDescriptor(
            String originalFilename,
            String ingestionSourceType,
            String sourceSystem,
            String sourceReference,
            String sourceEndpoint,
            String contentType,
            Long contentLengthBytes
    ) {
    }
}
