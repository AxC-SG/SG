package com.prototype.vulnwatch.service.cbom;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.*;
import com.prototype.vulnwatch.dto.CbomGovernanceDtos.*;
import com.prototype.vulnwatch.repo.*;
import com.prototype.vulnwatch.service.AuditEventService;
import com.prototype.vulnwatch.service.RequestActor;
import com.prototype.vulnwatch.service.RequestActorService;
import java.math.BigDecimal;
import java.time.Instant;
import java.time.LocalDate;
import java.time.temporal.ChronoUnit;
import java.util.*;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class CbomGovernanceService {
    private final CbomRuleConfigurationRepository configs;
    private final CbomComponentRepository components;
    private final CbomRiskFindingRepository findings;
    private final CbomAssessmentService assessments;
    private final RequestActorService actors;
    private final AuditEventService audit;
    private final ObjectMapper mapper;
    private CbomRulePackageRegistry registry;
    private CbomRulePackageService packages;
    private CbomRuleLifecycleStore lifecycle;

    public CbomGovernanceService(CbomRuleConfigurationRepository configs, CbomComponentRepository components,
            CbomRiskFindingRepository findings, CbomAssessmentService assessments, RequestActorService actors,
            AuditEventService audit, ObjectMapper mapper) {
        this.configs=configs;this.components=components;this.findings=findings;this.assessments=assessments;
        this.actors=actors;this.audit=audit;this.mapper=mapper;
    }

    private CbomRiskEngine riskEngine = new CbomRiskEngine(new ObjectMapper());
    private CbomIngestionService ingestion;
    private com.prototype.vulnwatch.repo.BomIngestionRecordRepository boms;

    @org.springframework.beans.factory.annotation.Autowired(required=false)
    public void setRuleEvaluation(CbomRiskEngine riskEngine,CbomIngestionService ingestion,com.prototype.vulnwatch.repo.BomIngestionRecordRepository boms){
        if(riskEngine!=null)this.riskEngine=riskEngine;this.ingestion=ingestion;this.boms=boms;
    }

    @org.springframework.beans.factory.annotation.Autowired
    public void setRulePackages(CbomRulePackageRegistry registry,CbomRulePackageService packages,CbomRuleLifecycleStore lifecycle){
        this.registry=registry;this.packages=packages;this.lifecycle=lifecycle;
    }

    private CbomFrameworkResults frameworks=CbomFrameworkResults.NONE;
    @org.springframework.beans.factory.annotation.Autowired(required=false)
    public void setPolicyCatalog(CbomPolicyCatalog catalog){if(catalog!=null)frameworks=catalog.frameworks();}

    private FindingRepository canonical;
    @org.springframework.beans.factory.annotation.Autowired(required=false)
    public void setCanonicalFindings(FindingRepository canonical){this.canonical=canonical;}

    @Transactional(readOnly=true)
    public RuleConfiguration configuration(Tenant tenant){return response(tenant,configs.findById(tenant.getId()).orElseGet(()->defaults(tenant)));}

    /** Impact of a proposed configuration: the switches and parameters that change, plus projected finding counts. */
    @Transactional(readOnly=true)
    public RuleImpactPreview preview(Tenant tenant, RuleConfigurationRequest request){
        CbomRulePackageRegistry.RulePackage live=packages.live();
        Map<String,Integer> p=validate(live,request);
        CbomRuleConfiguration config=configs.findById(tenant.getId()).orElseGet(()->defaults(tenant));
        Map<String,Integer> currentParameters=read(config);
        Set<String> offBefore=disabled(live,config),offAfter=disabled(live,request,config);
        List<CbomComponent> active=components.findByTenant_IdAndActiveTrueOrderByNameAsc(tenant.getId());
        int[] projected=counts(active,new CbomRiskEngine.RuleContext(CbomRiskEngine.RuleParameters.from(p),live,notRunning(live,offAfter)));
        int[] now=counts(active,new CbomRiskEngine.RuleContext(CbomRiskEngine.RuleParameters.from(currentParameters),live,notRunning(live,offBefore)));
        Map<String,List<Integer>> parameters=new LinkedHashMap<>();
        p.forEach((name,value)->{Integer previous=currentParameters.get(name);if(!java.util.Objects.equals(previous,value))parameters.put(name,java.util.Arrays.asList(previous,value));});
        List<String> turnedOff=without(offAfter,offBefore),turnedOn=without(offBefore,offAfter);
        return new RuleImpactPreview(active.size(),projected[0],projected[1],live.parameters().entrySet().stream()
                .map(v->v.getKey()+"="+v.getValue().min()+".."+v.getValue().max()).sorted().toList(),parameters,now[0],now[1],
                turnedOff,turnedOn,turnedOff.isEmpty()||canonical==null?0:canonical.countOpenCryptoFindingsOfRules(tenant,turnedOff));
    }

    /** The tenant's own switches plus the rules the platform paused. */
    private Set<String> notRunning(CbomRulePackageRegistry.RulePackage pkg,Set<String> off){
        Set<String> result=new java.util.LinkedHashSet<>(off);
        for(String id:packages.pausedRuleIds())if(pkg.rule(id).isPresent())result.add(id);
        return result;
    }

    private static List<String> without(Set<String> ids,Set<String> excluded){return ids.stream().filter(id->!excluded.contains(id)).sorted().toList();}

    /** Projected counts from the real engine, so the preview matches what activation will raise. */
    /** Activation applies at once: active CBOMs are re-evaluated with the new thresholds in this transaction. */
    private int reevaluateActiveCboms(Tenant tenant){
        if(ingestion==null||boms==null)return 0;
        configs.flush();
        int count=0;
        for(BomIngestionRecord bom:boms.findByTenant_IdAndStatus(tenant.getId(),BomStatus.ACTIVE)){
            if(bom.getBomType()!=BomType.CBOM)continue;
            ingestion.reevaluate(tenant,bom);count++;
        }
        return count;
    }

    /** Weak-key and expiring-certificate counts; both rules read only the component's own fields. */
    private int[] counts(List<CbomComponent> active,CbomRiskEngine.RuleContext context){
        int weakKey=0,expiring=0;
        for(CbomComponent c:active)for(var finding:riskEngine.evaluate(c,context).findings()){
            if("CBOM-WEAK-KEY".equals(finding.getRuleId()))weakKey++;
            if("CBOM-CERT-EXPIRING".equals(finding.getRuleId()))expiring++;}
        return new int[]{weakKey,expiring};
    }

    /** Rules a request switches off; a request that does not mention them keeps the tenant's switches. */
    private static Set<String> disabled(CbomRulePackageRegistry.RulePackage pkg,RuleConfigurationRequest request,CbomRuleConfiguration config){
        if(request==null||request.disabledRuleIds()==null)return disabled(pkg,config);
        Set<String> result=new java.util.LinkedHashSet<>();
        for(String id:request.disabledRuleIds()){
            if(pkg.rule(id).isEmpty())throw new IllegalArgumentException("Unknown rule: "+id);
            result.add(id);
        }
        return result;
    }

    private static Set<String> disabled(CbomRulePackageRegistry.RulePackage pkg,CbomRuleConfiguration config){
        Set<String> result=new java.util.LinkedHashSet<>();
        if(config.getDisabledRuleIds()!=null)for(String id:config.getDisabledRuleIds())
            if(pkg.rule(id).isPresent())result.add(id);
        return result;
    }

    @Transactional
    public RuleConfiguration update(Tenant tenant,RuleConfigurationRequest request){
        RequestActor actor=requireAdmin();
        String reason=required(request.reason(),"reason");
        lifecycle.lockRulesForChange(tenant.getId());
        CbomRuleConfiguration config=configs.findById(tenant.getId()).orElseGet(()->defaults(tenant));
        CbomRulePackageRegistry.RulePackage live=packages.live();
        Map<String,Integer> parameters=validate(live,request);
        Set<String> disabledBefore=disabled(live,config),disabledRules=disabled(live,request,config);
        List<String> turnedOff=without(disabledRules,disabledBefore),turnedOn=without(disabledBefore,disabledRules);
        config.setDisabledRuleIds(disabledRules.toArray(new String[0]));
        config.setParametersJson(write(parameters));config.setUpdatedBy(actor.userId());config.touch();configs.save(config);
        int reevaluated=reevaluateActiveCboms(tenant);
        lifecycle.recordHistory(tenant.getId(),config.getPackageId(),"TENANT_UPDATE",live.version(),live.version(),actor.userId(),reason,config.getParametersJson(),
                "{\"reevaluatedCboms\":"+reevaluated+",\"rulesTurnedOff\":"+write(turnedOff)+",\"rulesTurnedOn\":"+write(turnedOn)+"}");
        audit.record("cbom.rules.updated","tenant",tenant.getId().toString(),"{\"reason\":"+quote(reason)+",\"version\":"+quote(live.version())
                +",\"rulesTurnedOff\":"+write(turnedOff)+",\"rulesTurnedOn\":"+write(turnedOn)+"}");
        return response(tenant,config);
    }

    @Transactional(readOnly=true)
    public GateResult gate(Tenant tenant,GateRequest request){
        var run=assessments.get(tenant,request.assessmentRunId());List<String> reasons=new ArrayList<>();
        BigDecimal minimum=request.minimumCompleteness()==null?new BigDecimal("0.80"):request.minimumCompleteness();
        if(minimum.compareTo(BigDecimal.ZERO)<0||minimum.compareTo(BigDecimal.ONE)>0)throw new IllegalArgumentException("minimumCompleteness must be between 0 and 1");
        if(run.completenessScore()==null||run.completenessScore().compareTo(minimum)<0)reasons.add("Completeness is below "+minimum);
        if("INVALID".equals(run.validationOutcome()))reasons.add("CBOM validation failed");
        Set<String> severities=request.failOnSeverities()==null?Set.of("CRITICAL","HIGH"):request.failOnSeverities().stream().map(String::toUpperCase).collect(java.util.stream.Collectors.toSet());
        findings.findBySourceBomId(run.bomId()).stream().filter(v->v.getStatus()==CbomFindingStatus.OPEN)
                .filter(v->severities.contains(v.getSeverity().name())).findAny().ifPresent(v->reasons.add("Open "+v.getSeverity()+" cryptographic findings exist"));
        String outcome="INVALID".equals(run.validationOutcome())?"INDETERMINATE":reasons.isEmpty()?"PASS":"FAIL";
        return new GateResult(outcome,run.id(),reasons,run.rulePackageDigest(),run.artifactChecksum());
    }

    /** Validates against the immutable package parameter schema; tenant rows cannot exceed its hard bounds. */
    private Map<String,Integer> validate(CbomRulePackageRegistry.RulePackage pkg,RuleConfigurationRequest request){
        Map<String,Integer> result=pkg.defaults();
        if(request.parameters()!=null)for(var entry:request.parameters().entrySet()){
            var parameter=pkg.parameters().get(entry.getKey());if(parameter==null)throw new IllegalArgumentException("Unsupported parameter: "+entry.getKey());
            if(entry.getValue()==null||entry.getValue()<parameter.min()||entry.getValue()>parameter.max())throw new IllegalArgumentException(entry.getKey()+" is outside safety bounds");result.put(entry.getKey(),entry.getValue());}
        return result;
    }
    private CbomRuleConfiguration defaults(Tenant tenant){CbomRuleConfiguration c=new CbomRuleConfiguration();c.setTenantId(tenant.getId());return c;}
    private RuleConfiguration response(Tenant tenant,CbomRuleConfiguration c){
        CbomRulePackageRegistry.RulePackage live=packages.live();
        List<PackageVersion> versions=registry.all().stream().filter(p->p.packageId().equals(live.packageId())&&p.status()==CbomRulePackageRegistry.Status.RELEASED)
                .sorted(CbomRulePackageRegistry.VERSION_ORDER.reversed())
                .map(p->new PackageVersion(p.version(),p.releasedAt(),p.releaseNotes())).toList();
        List<SelectionHistory> history=lifecycle.history(tenant.getId(),20).stream()
                .map(h->new SelectionHistory(h.id(),h.action(),h.fromVersion(),h.toVersion(),h.actor(),h.reason(),h.impactJson(),h.createdAt())).toList();
        return new RuleConfiguration(live.packageId(),read(c),c.getVersion(),c.getUpdatedBy(),live.version(),versions,history,rules(tenant,c,live),
                c.getDisabledRuleIds()==null?List.of():List.of(c.getDisabledRuleIds()));
    }
    /** Rules of the live package, with this workspace's thresholds filled in and its open findings counted. */
    private List<PackageRule> rules(Tenant tenant,CbomRuleConfiguration c,CbomRulePackageRegistry.RulePackage pkg){
        CbomRiskEngine.RuleParameters parameters=packages.parameters(tenant);
        Map<String,String> values=Map.of("minimumRsaBits",String.valueOf(parameters.minimumRsaBits()),
                "certificateExpiryWarningDays",String.valueOf(parameters.certificateExpiryWarningDays()));
        Map<String,Long> open=new HashMap<>();
        for(Object[] row:findings.countOpenByRule(tenant.getId()))open.put((String)row[0],((Number)row[1]).longValue());
        Set<String> off=disabled(pkg,c),paused=packages.pausedRuleIds();
        return pkg.rules().stream().map(r->new PackageRule(r.id(),r.version(),r.mode(),r.title(),r.severity(),r.category(),
                fill(r.condition(),values),fill(r.recommendation(),values),open.getOrDefault(r.id(),0L),!off.contains(r.id()),paused.contains(r.id()),
                frameworks.forRule(r.id()))).toList();
    }

    private static String fill(String template,Map<String,String> values){
        if(template==null)return null;
        String out=template;
        for(var entry:values.entrySet())out=out.replace("{"+entry.getKey()+"}",entry.getValue());
        return out;
    }

    private Map<String,Integer> read(CbomRuleConfiguration c){
        try{Map<String,Integer> v=mapper.readValue(c.getParametersJson(),new TypeReference<>(){});
            return v.isEmpty()?packages.live().defaults():v;
        }catch(Exception e){throw new IllegalStateException("Invalid stored CBOM rule configuration",e);}
    }
    private String write(Object v){try{return mapper.writeValueAsString(v);}catch(Exception e){throw new IllegalStateException(e);}}
    private RequestActor requireAdmin(){RequestActor a=actors.currentActor();if(!a.hasDirectTenantMembership()||!a.hasRole("TENANT_ADMIN"))throw new SecurityException("Direct tenant administrator membership is required");return a;}
    private String required(String v,String name){if(v==null||v.isBlank())throw new IllegalArgumentException(name+" is required");return v.trim();}
    private String upper(String v){return v==null?"":v.toUpperCase(Locale.ROOT);}
    private String quote(String v){try{return mapper.writeValueAsString(v);}catch(Exception e){return "\"redacted\"";}}
}
