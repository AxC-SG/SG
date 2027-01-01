package com.prototype.vulnwatch.service;
import com.prototype.vulnwatch.dto.BomComponentSummaryResponse;
import org.junit.jupiter.api.Test;
import java.util.List;
import static org.junit.jupiter.api.Assertions.*;
class ComponentSecurityClassificationTest {
    private BomComponentSummaryResponse row(int cves,int findings,String state) {
        return new BomComponentSummaryResponse("id","component",null,null,"AI/ML",null,"app","app",List.of("AI_BOM"),false,null,0,0,0,0,cves,state,"UNKNOWN",findings,0,0,null,List.of());
    }
    @Test void includesConfirmedSoftwareVulnerabilitiesAndOpenFindingsAcrossTypes() throws Exception {
        assertTrue(row(1,0,"APPLICABLE").vulnerable());
        assertTrue(row(0,3,"UNCHECKED").vulnerable());
        assertTrue(new com.fasterxml.jackson.databind.ObjectMapper().readTree(new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(row(0,2,"UNCHECKED"))).path("vulnerable").asBoolean());
    }
    @Test void lifecycleStatusSeparatesSupportedFromUnknown() {
        var component = new com.prototype.vulnwatch.domain.InventoryComponent();
        assertEquals("UNKNOWN", BomInventoryReadService.eolStatus(component));
        component.setIsEol(false);
        assertEquals("UNKNOWN", BomInventoryReadService.eolStatus(component), "not EOL needs a matched release");
        component.setEolSlug("react");
        component.setEolCycle("19");
        assertEquals("SUPPORTED", BomInventoryReadService.eolStatus(component), "no announced end date is still supported");
        component.setIsEol(true);
        assertEquals("EOL", BomInventoryReadService.eolStatus(component));
    }
    @Test void declarationsAndUnconfirmedDocumentLinksAreNotVulnerabilityEvidence() {
        assertFalse(row(1,0,"DOCUMENT_LINK").vulnerable());
        assertFalse(row(0,0,"UNKNOWN").vulnerable());
        assertTrue(row(1,1,"DOCUMENT_LINK").vulnerable());
    }
}
