package com.prototype.vulnwatch.service;

/** Exclude BOM declarations while retaining inventory observations and shared identities. */
final class InstalledSoftwareScope {
    private InstalledSoftwareScope() { }
    static String and(String alias) {
        if (!alias.matches("[a-z_]+")) throw new IllegalArgumentException("Invalid inventory alias");
        return """
             AND NOT EXISTS (SELECT 1 FROM sbom_uploads installed_upload
                 WHERE installed_upload.id = %1$s.sbom_upload_id
                   AND (installed_upload.format IN ('CYCLONEDX', 'SPDX')
                     OR lower(coalesce(installed_upload.ingestion_source_system,'')) IN ('bom-upload','sbom','aibom','cbom')))
             AND NOT EXISTS (SELECT 1 FROM bom_component_contributions installed_bom
                 WHERE installed_bom.tenant_id = %1$s.tenant_id
                   AND installed_bom.inventory_component_id = %1$s.id)
            """.formatted(alias);
    }
}
