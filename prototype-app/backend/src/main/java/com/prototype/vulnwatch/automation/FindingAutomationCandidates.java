package com.prototype.vulnwatch.automation;

import com.prototype.vulnwatch.domain.Tenant;
import java.util.*;
import java.util.function.Consumer;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/** Filters before hydration and keyset-pages projections: previews never load the tenant's assessment graph. */
@Service
public class FindingAutomationCandidates {
    public record Candidate(UUID stateId,UUID componentId,UUID assetId,String assetName,FindingAutomationPolicy.Scope scope,String key) { }
    private final JdbcTemplate jdbc;
    public FindingAutomationCandidates(JdbcTemplate jdbc){this.jdbc=jdbc;}
    private static final String EXPLOIT_AVAILABLE="""
        (v.in_kev or exists(select 1 from jsonb_array_elements(case when v.references_json is json array then v.references_json::jsonb else '[]'::jsonb end) reference
          cross join lateral jsonb_array_elements_text(case when jsonb_typeof(reference->'tags')='array' then reference->'tags' else '[]'::jsonb end) tag
          where lower(tag)='exploit'))
        """;
    private static final String PATCH_AVAILABLE="exists(select 1 from platform.vulnerability_targets patch where patch.vulnerability_id=v.id and nullif(btrim(patch.fixed),'') is not null)";
    public boolean patchAvailable(UUID vulnerabilityId) {
        return Boolean.TRUE.equals(jdbc.queryForObject("select exists(select 1 from platform.vulnerability_targets patch where patch.vulnerability_id=? and nullif(btrim(patch.fixed),'') is not null)",Boolean.class,vulnerabilityId));
    }
    private static final String PACKAGE_KEY="""
        case when c.purl like 'pkg:%' then regexp_replace(substring(c.purl from '^[^?#]*'),'@[^/@]*$','') || coalesce(substring(c.purl from '[?#].*$'),'')
        when c.software_identity_id is not null then 'identity:' || c.software_identity_id::text else 'component:' || c.id::text end
        """;
    private static final String GROUP_KEY="case when a.type='APPLICATION' then ("+PACKAGE_KEY+") else 'component:' || c.id::text || '|advisory:' || v.id::text end";
    public void visit(Tenant tenant,FindingAutomationPolicy policy,UUID asset,String key,Consumer<Candidate> consumer) {
        var parameters=new ArrayList<Object>();parameters.add(tenant.getId());parameters.add(policy.minimumConfidence());
        StringBuilder where=new StringBuilder("""
            from component_vulnerability_states s join inventory_components c on c.id=s.component_id and c.tenant_id=s.tenant_id
            join assets a on a.id=c.asset_id and a.tenant_id=c.tenant_id join platform.vulnerabilities v on v.id=s.vulnerability_id
            where s.tenant_id=? and c.component_status='ACTIVE' and a.state='ACTIVE' and s.last_evaluated_at is not null and s.confidence_score>=?
              and s.analyst_disposition is distinct from 'NOT_IMPACTED' and s.impact_state is distinct from 'FIXED'
              and upper(btrim(v.external_id)) not like 'MAL-%'
              and not exists(select 1 from org_cve_records o where o.tenant_id=s.tenant_id and o.vulnerability_id=v.id and o.suppressed_at is not null and (o.suppressed_until is null or o.suppressed_until>now()))
            """);
        where.append(policy.investigates()?" and s.applicability_state<>'NOT_APPLICABLE'":" and s.applicability_state='APPLICABLE' and s.eligible_for_finding and s.impact_state in ('IMPACTED','NO_PATCH')");
        where.append(in("v.severity",policy.severities(),parameters));
        var scopes=new ArrayList<String>();
        if(policy.scopes().contains(FindingAutomationPolicy.Scope.SOFTWARE_ASSETS))scopes.add("(a.type<>'APPLICATION'"+in("a.id",policy.assetIds(),parameters)+")");
        if(policy.scopes().contains(FindingAutomationPolicy.Scope.SBOM_APPLICATIONS))scopes.add("(a.type='APPLICATION'"+in("a.id",policy.applicationIds(),parameters)+" and exists(select 1 from bom_component_contributions b join bom_sources source on source.id=b.source_id and source.tenant_id=b.tenant_id where b.tenant_id=c.tenant_id and b.inventory_component_id=c.id and b.contribution_state='SUPPORTED' and source.state='ACTIVE' and source.bom_type='SBOM'"+in("source.id",policy.bomSourceIds(),parameters)+"))");
        where.append(" and (").append(String.join(" or ",scopes)).append(')');
        where.append(in("c.software_identity_id",policy.softwareIdentityIds(),parameters)).append(in("c.package_name",policy.packageNames(),parameters));
        if(asset!=null){where.append(" and a.id=?");parameters.add(asset);}
        if(key!=null){where.append(" and (").append(GROUP_KEY).append(")=?");parameters.add(key);}
        for(var condition:policy.conditions()) {
            String column=switch(condition.field()){case DESCRIPTION->"coalesce(v.description_text,v.description_snippet)";case EXPLOIT_AVAILABLE->EXPLOIT_AVAILABLE;case PATCH_AVAILABLE->PATCH_AVAILABLE;
                case ATTACK_VECTOR->"(case upper(v.attack_vector) when 'N' then 'NETWORK' when 'A' then 'ADJACENT' when 'ADJACENT_NETWORK' then 'ADJACENT' when 'L' then 'LOCAL' when 'P' then 'PHYSICAL' else upper(v.attack_vector) end)";
                case ATTACK_COMPLEXITY->"(case upper(v.attack_complexity) when 'L' then 'LOW' when 'M' then 'MEDIUM' when 'H' then 'HIGH' else upper(v.attack_complexity) end)";
                case CVE_ID->"v.external_id";case SEVERITY->"v.severity";case CVSS->"v.cvss_score";case EPSS->"v.epss_score";case KEV->"v.in_kev";case SOURCE->"v.source";};
            boolean number=condition.field()==FindingAutomationCondition.Field.CVSS || condition.field()==FindingAutomationCondition.Field.EPSS;
            if(condition.operator()==FindingAutomationCondition.Operator.CONTAINS) {where.append(" and position(lower(?) in lower(").append(column).append("))>0");parameters.add(condition.value());}
            else {
                String operator=switch(condition.operator()){case EQ->"=";case NE->"<>";case GTE->">=";case LTE->"<=";default->throw new IllegalArgumentException("Unsupported condition");};
                if(number || FindingAutomationCondition.booleanField(condition.field())){where.append(" and ").append(column).append(operator).append('?');parameters.add(number?Double.parseDouble(condition.value()):Boolean.parseBoolean(condition.value()));}
                else {where.append(" and lower(").append(column).append(')').append(operator).append("lower(?)");parameters.add(condition.value());}
            }
        }
        UUID cursor=null;
        while(true) {
            var pageParameters=new ArrayList<>(parameters);String after="";
            if(cursor!=null){after=" and s.id>?";pageParameters.add(cursor);}
            var rows=jdbc.query("select s.id,c.id,a.id,a.name,a.type,("+GROUP_KEY+") as group_key "+where+after+" order by s.id limit 500",(rs,index)->new Candidate(rs.getObject(1,UUID.class),rs.getObject(2,UUID.class),rs.getObject(3,UUID.class),rs.getString(4),"APPLICATION".equals(rs.getString(5))?FindingAutomationPolicy.Scope.SBOM_APPLICATIONS:FindingAutomationPolicy.Scope.SOFTWARE_ASSETS,rs.getString(6)),pageParameters.toArray());
            for(var row:rows)consumer.accept(row);
            if(rows.size()<500)break;cursor=rows.get(rows.size()-1).stateId();
        }
    }
    private static String in(String column,Collection<?> values,List<Object> parameters) {
        if(values.isEmpty())return "";parameters.addAll(values);return " and "+column+" in ("+String.join(",",Collections.nCopies(values.size(),"?"))+")";
    }
}
