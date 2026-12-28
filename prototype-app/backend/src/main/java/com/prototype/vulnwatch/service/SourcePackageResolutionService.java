package com.prototype.vulnwatch.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.packageintel.PackageCoordinate;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/** Reviewed first-party source ownership is separate from third-party SDK identity. */
@Service
public class SourcePackageResolutionService {
    private final JdbcTemplate jdbc;
    private final ObjectMapper mapper;
    public SourcePackageResolutionService(JdbcTemplate jdbc,ObjectMapper mapper) { this.jdbc=jdbc;this.mapper=mapper; }
    public record Resolution(UUID componentId,String owningPackage,int dependencies) { }

    /** Called only at the completed job boundary, after dependency assessments have committed. */
    public List<Resolution> resolveCompletedSources(Tenant tenant,UUID jobId) {
        var candidates=jdbc.queryForList("""
            select distinct on (i.unit_id) i.unit_id,c.purl,c.version,b.checksum_sha256,e.evidence_value
            from bom_evaluation_items i
            join bom_evaluation_jobs j on j.id=i.job_id and j.tenant_id=i.tenant_id
            join bom_ingestion_records b on b.id=j.bom_id and b.tenant_id=j.tenant_id and b.status='ACTIVE'
            join inventory_components c on c.id=i.unit_id and c.tenant_id=i.tenant_id and c.asset_id=b.asset_id and c.component_status='ACTIVE'
            join bom_component_contributions x on x.inventory_component_id=c.id and x.tenant_id=c.tenant_id and x.bom_id=b.id and x.contribution_state='SUPPORTED'
            join bom_component_evidence e on e.bom_component_id=x.bom_component_id and e.bom_id=b.id and e.tenant_id=c.tenant_id
                and e.evidence_type='SOURCE_PACKAGE_RESOLUTION' and e.source_system='LOCAL_SOURCE_REVIEW'
            where i.tenant_id=? and i.job_id=? and i.unit_kind='SOFTWARE' and i.status='DONE' and i.outcome='UNKNOWN'
                and c.purl like 'pkg:generic/%' and c.version='source'
                and not exists(select 1 from component_vulnerability_states v where v.component_id=c.id and v.tenant_id=c.tenant_id)
                and not exists(select 1 from bom_evaluation_items pending where pending.job_id=j.id and pending.tenant_id=j.tenant_id and pending.status='PENDING')
            order by i.unit_id,e.created_at desc,e.id desc
            """,tenant.getId(),jobId);
        List<Resolution> resolved=new ArrayList<>();
        for(var candidate:candidates) {
            try {
                JsonNode proof=mapper.readTree((String)candidate.get("evidence_value"));
                if(!validProof(proof,(String)candidate.get("purl"),(String)candidate.get("version"),(String)candidate.get("checksum_sha256"))) continue;
                Set<String> dependencies=new LinkedHashSet<>();
                proof.path("dependencyPurls").forEach(value -> dependencies.add(value.asText()));
                boolean complete=true;
                for(String purl:dependencies) {
                    PackageCoordinate.fromPurl(purl);
                    Integer count=jdbc.queryForObject("""
                        select count(*) from bom_evaluation_items i
                        join inventory_components c on c.id=i.unit_id and c.tenant_id=i.tenant_id
                        join bom_evaluation_jobs j on j.id=i.job_id and j.tenant_id=i.tenant_id
                        join bom_ingestion_records b on b.id=j.bom_id and b.tenant_id=j.tenant_id and b.status='ACTIVE' and b.asset_id=c.asset_id
                        where i.tenant_id=? and i.job_id=? and i.unit_kind='SOFTWARE' and c.component_status='ACTIVE'
                            and c.purl=? and i.status in ('DONE','SKIPPED')
                            and i.outcome in ('APPLICABLE','NOT_APPLICABLE','NO_MATCH','UNCHANGED')
                        """,Integer.class,tenant.getId(),jobId,purl);
                    if(count==null || count==0) { complete=false;break; }
                }
                if(!complete) continue;
                UUID component=(UUID)candidate.get("unit_id");
                int changed=jdbc.update("update bom_evaluation_items set outcome='SOURCE_PACKAGE_RESOLVED',evaluated_at=clock_timestamp() where tenant_id=? and job_id=? and unit_kind='SOFTWARE' and unit_id=? and status='DONE' and outcome='UNKNOWN'",tenant.getId(),jobId,component);
                if(changed==1) resolved.add(new Resolution(component,proof.path("owningPackagePurl").asText(),dependencies.size()));
            } catch(com.fasterxml.jackson.core.JsonProcessingException | IllegalArgumentException invalid) {
                // Malformed or stale evidence remains unknown; it never becomes a clean result.
            }
        }
        return List.copyOf(resolved);
    }
    static boolean validProof(JsonNode proof,String purl,String version,String checksum) {
        try {
            if(checksum==null || checksum.isBlank() || !checksum.equals(proof.path("bomChecksum").asText())
                    || !purl.equals(proof.path("declaredPurl").asText()) || !version.equals(proof.path("declaredVersion").asText())
                    || !proof.path("schema").asText().equals("source-package-resolution-v1")
                    || !proof.path("reviewedInput").asText().equals("SOURCE_AND_RETAINED_BOM")
                    || proof.path("reviewedBy").asText().isBlank()) return false;
            java.time.Instant.parse(proof.path("reviewedAt").asText());
            var owner=PackageCoordinate.fromPurl(proof.path("owningPackagePurl").asText());
            if(owner.version().equalsIgnoreCase("source")) return false;
            if(!proof.path("dependencyPurls").isArray() || proof.path("dependencyPurls").isEmpty() || proof.path("dependencyPurls").size()>64) return false;
            if(!proof.path("sourceFiles").isArray() || proof.path("sourceFiles").isEmpty()) return false;
            for(JsonNode file:proof.path("sourceFiles"))
                if(file.path("path").asText().isBlank() || !file.path("sha256").asText().matches("[a-f0-9]{64}")) return false;
            return !proof.path("manifest").path("path").asText().isBlank()
                    && proof.path("manifest").path("sha256").asText().matches("[a-f0-9]{64}");
        } catch(IllegalArgumentException | java.time.format.DateTimeParseException invalid) { return false; }
    }
}
