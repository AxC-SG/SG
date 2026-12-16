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
            +"(select coalesce(jsonb_agg(jsonb_build_array(m.cpe_id,m.observed_version) order by m.cpe_id),'[]'::jsonb) from inventory_component_cpe_map m where m.component_id="+alias+".id and m.tenant_id="+alias+".tenant_id))::text)";
    }
    static boolean exactPackage(String purl) {
        try { PackageCoordinate.fromPurl(purl); return true; } catch(IllegalArgumentException e) { return false; }
    }
    static String resolve(Collection<ApplicabilityState> states,String completedOutcome,String purl) {
        if(states.contains(ApplicabilityState.APPLICABLE)) return "APPLICABLE";
        if(states.contains(ApplicabilityState.UNKNOWN)) return "UNKNOWN";
        if(!states.isEmpty()) return "NOT_APPLICABLE";
        if(completedOutcome==null) return "NOT_EVALUATED";
        // Legacy evaluators wrote UNKNOWN for zero candidate rows; retain genuine unknown identities.
        if((completedOutcome.equals("NO_MATCH") || completedOutcome.equals("UNKNOWN")) && exactPackage(purl)) return "NO_MATCH";
        return "UNKNOWN";
    }
}
