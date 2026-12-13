package com.prototype.vulnwatch.packageintel;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.*;
import com.prototype.vulnwatch.service.*;
import com.prototype.vulnwatch.service.vulningestion.VulnerabilitySyncRunService;
import com.prototype.vulnwatch.util.IdentityUtil;
import java.util.*;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Advisory evidence enters the existing reviewed staging pipeline, never direct tenant findings. */
@Service
public class PackageAdvisoryStagingService {
    private final JdbcTemplate jdbc;
    private final ObjectMapper mapper;
    private final VulnerabilitySyncRunService runs;
    private final IntelligenceStagingService staging;
    public PackageAdvisoryStagingService(JdbcTemplate jdbc,ObjectMapper mapper,VulnerabilitySyncRunService runs,IntelligenceStagingService staging){this.jdbc=jdbc;this.mapper=mapper;this.runs=runs;this.staging=staging;}
    @Transactional
    public Map<String,Object> stage(UUID packageId,String actor) {
        var rows=jdbc.queryForList("""
            select s.id,s.payload::text,i.system,i.name,i.version from platform.package_publications p
            join platform.package_evidence_snapshots s on s.id=p.snapshot_id join platform.package_identities i on i.id=p.package_id
            where p.package_id=? and not p.withdrawn for share of p
            """,packageId);
        if(rows.isEmpty()) throw new org.springframework.web.server.ResponseStatusException(org.springframework.http.HttpStatus.NOT_FOUND,"Published package evidence not found");
        var row=rows.get(0);UUID snapshot=(UUID)row.get("id");
        jdbc.queryForObject("select pg_advisory_xact_lock(hashtextextended(?,0))",Object.class,snapshot.toString());
        var prior=jdbc.queryForList("select run_id from platform.package_advisory_staging where snapshot_id=?",UUID.class,snapshot);
        if(!prior.isEmpty()) return Map.of("runId",prior.get(0),"status","STAGED_FOR_REVIEW");
        JsonNode evidence=parse((String)row.get("payload"));JsonNode advisories=evidence.path("advisories");
        if(!advisories.isArray() || advisories.isEmpty()) return Map.of("status","NO_ADVISORY_DETAILS","staged",0);
        var run=runs.createRunningRun("DEPS_DEV");int count=0;
        try {
            PackageCoordinate coordinate=new PackageCoordinate((String)row.get("system"),(String)row.get("name"),(String)row.get("version"));
            for(JsonNode advisory:advisories) {
                String id=advisory.path("advisoryKey").path("id").asText();
                if(!id.matches("[A-Za-z0-9._:-]{1,200}")) continue;
                SortedSet<String> cves=new TreeSet<>();if(id.matches("CVE-[0-9]{4}-[0-9]{4,}")) cves.add(id);
                for(JsonNode alias:advisory.path("aliases")) if(alias.asText().matches("CVE-[0-9]{4}-[0-9]{4,}")) cves.add(alias.asText());
                String external=cves.size()==1?cves.first():id;
                String sourceRecord=id+":"+PackagePlatformStore.sha256(coordinate.key());
                Double score=advisory.path("cvss3Score").isNumber()?advisory.path("cvss3Score").doubleValue():null;
                if(score!=null && (!Double.isFinite(score) || score<0 || score>10)) throw new IllegalArgumentException("Invalid advisory score");
                String severity=score==null?"UNKNOWN":score>=9?"CRITICAL":score>=7?"HIGH":score>=4?"MEDIUM":score>0?"LOW":"NONE";
                String vector=advisory.path("cvss3Vector").asText(null);
                var request=new VulnerabilityIntelligenceService.ObservationUpsertRequest(external,"deps-dev",sourceRecord,
                        advisory.path("url").asText(null),advisory.path("title").asText(id),null,severity,score,vector,null,null,null,null,null,
                        "deps.dev / OSV",null,null,advisory.toString(),vector!=null && vector.startsWith("CVSS:3.0")?"3.0":vector!=null && vector.startsWith("CVSS:3.1")?"3.1":null);
                var vulnerability=staging.observation(request).vulnerability();
                if(cves.size()==1 && !id.equals(external)) {
                    var existing=jdbc.queryForList("select v.external_id from platform.intelligence_identifiers i join platform.vulnerabilities v on v.id=i.canonical_id where i.identifier=?",String.class,id.toUpperCase(Locale.ROOT));
                    boolean conflict=existing.stream().anyMatch(value->value.startsWith("CVE-") && !value.equals(external));
                    staging.append("ALIAS",external,vulnerability.getId(),"deps-dev",Map.of("identifier",id.toUpperCase(Locale.ROOT)),conflict?"AMBIGUOUS_ALIAS":"VALID");
                }
                if(cves.size()>1) staging.append("ALIAS_RELATIONSHIP",external,vulnerability.getId(),"deps-dev",Map.of("identifier",id,"canonicalIdentifiers",cves),"VALID");
                String ecosystem=switch(coordinate.system()){case "GO"->"golang";case "RUBYGEMS"->"gem";default->coordinate.system().toLowerCase(Locale.ROOT);};
                String namespace="",name=coordinate.name();
                if(coordinate.system().equals("MAVEN")){int colon=name.lastIndexOf(':');if(colon>0){namespace=name.substring(0,colon);name=name.substring(colon+1);}}
                else if(coordinate.system().equals("NPM") && name.startsWith("@")){int slash=name.lastIndexOf('/');if(slash>0){namespace=name.substring(0,slash);name=name.substring(slash+1);}}
                var target=new VulnerabilityTarget();target.setVulnerability(vulnerability);target.setTargetType(VulnerabilityTargetType.COORD);
                target.setNormalizedTargetKey(IdentityUtil.coordKey(ecosystem,namespace,name));target.setEcosystem(ecosystem);target.setNamespace(namespace);target.setPackageName(name);
                target.setVersionExact(coordinate.version());target.setConstraintType(VulnerabilityConstraintType.EXACT);target.setVersionScheme(VersionScheme.UNKNOWN);
                target.setRawTarget(coordinate.key());target.setSource("deps-dev");target.setKbVersion("deps-dev-v3");
                staging.entity("TARGET",vulnerability,"deps-dev",target);count++;
            }
            jdbc.update("insert into platform.package_advisory_staging(snapshot_id,run_id) values(?,?)",snapshot,run.getId());
            jdbc.update("insert into platform.package_intelligence_audit(action,actor,package_id,details) values('STAGE_ADVISORIES',?,?,jsonb_build_object('runId',?::text,'snapshotId',?::text))",actor,packageId,run.getId().toString(),snapshot.toString());
            runs.completeRun(run,"completed",count,count,0,0,null);
            return Map.of("runId",run.getId(),"staged",count,"status","STAGED_FOR_REVIEW");
        } finally {IntelligenceWriteContext.endRun(run.getId());}
    }
    private JsonNode parse(String json){try{return mapper.readTree(json);}catch(Exception e){throw new IllegalArgumentException("Invalid evidence snapshot",e);}}
}
