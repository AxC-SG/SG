package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.ApplicabilityState;
import com.prototype.vulnwatch.packageintel.PackageCoordinate;
import java.util.Collection;

/** A missing advisory row is conclusive only with a completed, current evaluation checkpoint. */
final class BomCorrelationStatus {
    private BomCorrelationStatus() {}
    static String fingerprintSql(String alias) {
        if(!alias.matches("[a-z][a-z0-9_]*")) throw new IllegalArgumentException("Internal SQL alias required");
        return "'software-correlation-v2:' || md5(jsonb_build_array("+alias+".tenant_id,"+alias+".asset_id,"+alias+".component_status,"
            +alias+".ecosystem,"+alias+".package_name,"+alias+".package_group,"+alias+".version,"+alias+".purl,"
            +alias+".normalized_name,"+alias+".normalized_version,"+alias+".normalized_purl,"+alias+".coord_key,"
            +alias+".software_identity_id,"+alias+".manual_identity_id,"
            +"(select a.state from assets a where a.id="+alias+".asset_id and a.tenant_id="+alias+".tenant_id),"
            +"(select coalesce(jsonb_agg(jsonb_build_array(m.cpe_id,m.observed_version) order by m.cpe_id),'[]'::jsonb) from inventory_component_cpe_map m where m.component_id="+alias+".id and m.tenant_id="+alias+".tenant_id))::text)"+
            " || coalesce((select ':' || md5(string_agg(e.id::text || ':' || e.evidence_value,',' order by e.id))"+
            " from bom_component_evidence e join bom_component_contributions x on x.bom_component_id=e.bom_component_id and x.bom_id=e.bom_id and x.tenant_id=e.tenant_id"+
            " join bom_ingestion_records b on b.id=e.bom_id and b.tenant_id=e.tenant_id and b.status='ACTIVE'"+
            " where x.inventory_component_id="+alias+".id and x.tenant_id="+alias+".tenant_id and b.asset_id="+alias+".asset_id"+
            " and x.contribution_state='SUPPORTED' and e.evidence_type='SOURCE_PACKAGE_RESOLUTION' and e.source_system='LOCAL_SOURCE_REVIEW'),'')";
    }
    static boolean exactPackage(String purl) {
        try { PackageCoordinate.fromPurl(purl); return true; } catch(IllegalArgumentException e) { return false; }
    }
    static String resolve(Collection<ApplicabilityState> states,String completedOutcome,String purl) {
        if(states.contains(ApplicabilityState.APPLICABLE)) return "APPLICABLE";
        if(states.contains(ApplicabilityState.UNKNOWN)) return "UNKNOWN";
        if(!states.isEmpty()) return "NOT_APPLICABLE";
        if(completedOutcome==null) return "NOT_EVALUATED";
        // A reviewed first-party source wrapper is not an independent registry package.
        // Its dependency findings remain separate and retain precedence above.
        if(completedOutcome.equals("SOURCE_PACKAGE_RESOLVED")) return "NOT_APPLICABLE";
        // Legacy evaluators wrote UNKNOWN for zero candidate rows; retain genuine unknown identities.
        if((completedOutcome.equals("NO_MATCH") || completedOutcome.equals("UNKNOWN")) && exactPackage(purl)) return "NO_MATCH";
        return "UNKNOWN";
    }
}
