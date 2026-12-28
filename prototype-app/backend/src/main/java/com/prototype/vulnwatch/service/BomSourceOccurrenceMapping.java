package com.prototype.vulnwatch.service;

/** A source can report many occurrences of the same full package identity while owning one standing claim. */
final class BomSourceOccurrenceMapping {
    private BomSourceOccurrenceMapping() { }
    static String inventoryIdsSql(String component) {
        if(!component.matches("[a-z][a-z0-9_]*")) throw new IllegalArgumentException("Internal SQL alias required");
        return """
            select distinct occurrence_inventory.id as inventory_id
            from bom_component_contributions occurrence_claim
            join inventory_components occurrence_inventory on occurrence_inventory.id=occurrence_claim.inventory_component_id
                and occurrence_inventory.tenant_id=occurrence_claim.tenant_id
            join bom_ingestion_records occurrence_bom on occurrence_bom.id=occurrence_claim.bom_id
                and occurrence_bom.tenant_id=occurrence_claim.tenant_id
            where occurrence_claim.tenant_id=%1$s.tenant_id and occurrence_claim.bom_id=%1$s.bom_id
                and occurrence_claim.source_id=occurrence_bom.source_id and occurrence_claim.contribution_state='SUPPORTED'
                and occurrence_bom.status='ACTIVE' and occurrence_inventory.asset_id=occurrence_bom.asset_id
                and occurrence_inventory.component_status='ACTIVE'
                and (occurrence_claim.bom_component_id=%1$s.id
                    or (nullif(trim(%1$s.purl),'') is not null and occurrence_inventory.purl=%1$s.purl))
            """.formatted(component);
    }
    static String supportedSql(String component) { return "exists("+inventoryIdsSql(component)+")"; }
}
