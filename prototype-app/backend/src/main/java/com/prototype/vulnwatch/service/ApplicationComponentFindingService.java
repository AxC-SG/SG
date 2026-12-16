package com.prototype.vulnwatch.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.*;
import com.prototype.vulnwatch.repo.*;
import jakarta.persistence.EntityManager;
import java.time.Instant;
import java.util.*;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Canonical application/package work item, backed by exact version/advisory exposures. */
@Service
public class ApplicationComponentFindingService {
    @org.springframework.beans.factory.annotation.Autowired
    private FindingRiskService risk;
    @org.springframework.beans.factory.annotation.Autowired
    private RiskPolicyService policies;
    @org.springframework.beans.factory.annotation.Autowired
    private CanonicalSuppressionMutationService suppressionMutations;
    private final FindingRepository findings;
    private final FindingExposureRepository exposures;
    private final ComponentVulnerabilityStateRepository states;
    @org.springframework.beans.factory.annotation.Autowired
    private FindingCreationService creation;
    private final ObjectMapper json;
    private final EntityManager em;
    private final FindingWorkflowService workflow;
    public ApplicationComponentFindingService(FindingRepository findings, FindingExposureRepository exposures,
            ComponentVulnerabilityStateRepository states, ObjectMapper json, EntityManager em,
            FindingWorkflowService workflow) {
        this.findings=findings;this.exposures=exposures;this.states=states;this.json=json;this.em=em;this.workflow=workflow;
    }
    public static boolean grouped(Finding finding) { return finding.getPackageIdentityKey()!=null; }
    public static boolean eligibleKind(Finding candidate) {
        return "VULNERABILITY".equals(candidate.getFindingKind()) && candidate.getComponent()!=null
            && candidate.getComponent().getAsset()!=null && candidate.getComponent().getAsset().getType()==AssetType.APPLICATION
            && !MaliciousAdvisories.isMalicious(candidate.getVulnerability());
    }
    public static String identity(InventoryComponent component) {
        String purl=component.getPurl();
        if(purl!=null && purl.startsWith("pkg:")) {
            int end=purl.length(); for(char separator:new char[]{'?','#'}) { int i=purl.indexOf(separator);if(i>=0)end=Math.min(end,i); }
            String coordinate=purl.substring(0,end); int version=coordinate.lastIndexOf('@');
            if(version>coordinate.lastIndexOf('/')) coordinate=coordinate.substring(0,version);
            return coordinate+purl.substring(end);
        }
        if(component.getSoftwareIdentity()!=null) return "identity:"+component.getSoftwareIdentity().getId();
        return "component:"+component.getId();
    }
    @Transactional
    public FindingCreationService.UpsertResult upsert(Finding candidate) {
        UUID tenant=candidate.getTenant().getId(), application=candidate.getComponent().getAsset().getId();
        String key=identity(candidate.getComponent());
        var identity=FindingIdentity.application(tenant,application,key);
        var resolved=creation.upsert(candidate.getTenant(),identity,()->{
            candidate.setAsset(candidate.getComponent().getAsset());candidate.setPackageIdentityKey(key);return candidate;
        },existing -> FindingCreationService.UpsertAction.UNCHANGED);
        Finding parent=resolved.finding();
        boolean created=resolved.action()==FindingCreationService.UpsertAction.CREATED;
        boolean newExposure=attach(parent,candidate);
        FindingStatus before=parent.getStatus();
        if(before==FindingStatus.RESOLVED || before==FindingStatus.AUTO_CLOSED || (before==FindingStatus.SUPPRESSED && newExposure)) {
            parent.setStatus(FindingStatus.OPEN); parent.setDecisionState(FindingDecisionState.AFFECTED);
            parent.setClosedAt(null);parent.setClosedBy(null);parent.setClosedReason(null);parent.setClosedRuleId(null);
            suppressionMutations.clearMetadata(parent,"system","SUPPRESSION_CLEARED_COMPONENT_EXPOSURE","Suppression cleared for a newly affected component exposure");
            workflow.appendEvent(parent,"REOPENED_BY_COMPONENT_EXPOSURE","system","An affected application/version advisory exposure was observed",Map.of("previousStatus",before.name()));
        }
        // Fold prior application/CVE records into the canonical work item, retaining their history.
        for(Finding previous:findings.findByAsset(candidate.getComponent().getAsset())) {
            if(previous.getId().equals(parent.getId()) || grouped(previous) || previous.getIntelligenceMergedIntoId()!=null || !eligibleKind(previous)) continue;
            if(!key.equals(identity(previous.getComponent())))continue;
            attach(parent,previous);
            var priorExposure=exposures.findByTenantIdAndFinding_Id(tenant,parent.getId()).stream().filter(e -> e.getComponent().getId().equals(previous.getComponent().getId()) && e.getVulnerability().getId().equals(previous.getVulnerability().getId())).findFirst().orElseThrow();
            var assessment=states.findByTenant_IdAndComponent_Id(tenant,previous.getComponent().getId()).stream().filter(e -> e.getVulnerability().getId().equals(previous.getVulnerability().getId())).findFirst().orElse(null);
            priorExposure.setState(assessment==null ? "UNKNOWN" : assessment.getApplicabilityState()==ApplicabilityState.APPLICABLE && assessment.isEligibleForFinding() ? "AFFECTED" : assessment.getApplicabilityState()==ApplicabilityState.NOT_APPLICABLE || assessment.getAnalystDisposition()==AnalystDisposition.NOT_IMPACTED ? "CLEARED" : "UNKNOWN");
            exposures.saveAndFlush(priorExposure);
            previous.setIntelligenceMergedIntoId(parent.getId());previous.setIntelligenceEligibility("INTELLIGENCE_WITHDRAWN");
            previous.setStatus(FindingStatus.AUTO_CLOSED);previous.setClosedAt(Instant.now());previous.setClosedBy("system");previous.setClosedReason(FindingCloseReason.AUTO_DUPLICATE);
            findings.save(previous);
            workflow.appendEvent(previous,"MERGED_INTO_APPLICATION_COMPONENT","system","Consolidated into the application/package finding",Map.of("findingId",parent.getId().toString()));
        }
        refresh(parent);
        return new FindingCreationService.UpsertResult(parent,created?FindingCreationService.UpsertAction.CREATED:
            before!=parent.getStatus()?FindingCreationService.UpsertAction.REOPENED:FindingCreationService.UpsertAction.UPDATED);
    }
    private boolean attach(Finding parent,Finding candidate) {
        List<FindingExposure> rows=exposures.findByTenantIdAndFinding_Id(parent.getTenant().getId(),parent.getId());
        FindingExposure row=rows.stream().filter(item -> item.getComponent().getId().equals(candidate.getComponent().getId()) && item.getVulnerability().getId().equals(candidate.getVulnerability().getId())).findFirst().orElse(null);
        boolean added=row==null;
        if(row==null) { row=new FindingExposure();row.setTenantId(parent.getTenant().getId());row.setFinding(parent);row.setComponent(candidate.getComponent());row.setVulnerability(candidate.getVulnerability());row.setFirstObservedAt(candidate.getFirstObservedAt()); }
        row.setState("AFFECTED");row.setLastObservedAt(Instant.now());row.setLastEvaluatedAt(Instant.now());
        row.setSeverity(candidate.getIntelligenceSeverity()!=null?candidate.getIntelligenceSeverity():candidate.getVulnerability().getSeverity());
        row.setRiskScore(candidate.getRiskScore());row.setConfidenceScore(candidate.getConfidenceScore());row.setRiskReasons(candidate.getRiskReasons());row.setEvidence(candidate.getEvidence());
        exposures.saveAndFlush(row);return added;
    }
    /** Called only after component assessment state writes have been flushed. */
    @Transactional
    public void reconcileComponent(Tenant tenant,InventoryComponent component) {
        em.flush();
        Set<UUID> parents=new LinkedHashSet<>();
        for(FindingExposure exposure:exposures.findByTenantIdAndComponent_Id(tenant.getId(),component.getId())) {
            parents.add(exposure.getFinding().getId());
            var state=states.findByTenant_IdAndComponent_Id(tenant.getId(),component.getId()).stream().filter(item -> item.getVulnerability().getId().equals(exposure.getVulnerability().getId())).findFirst().orElse(null);
            boolean observed=component.getComponentStatus()==InventoryComponentStatus.ACTIVE && component.getAsset().getState()==AssetState.ACTIVE;
            if(state==null || !observed || state.getLastEvaluatedAt()==null || "component_not_observed".equals(state.getApplicabilityReason())) exposure.setState("UNKNOWN");
            else if(state.getAnalystDisposition()==AnalystDisposition.NOT_IMPACTED || state.getImpactState()==ImpactState.NOT_IMPACTED) exposure.setState("CLEARED");
            else if(state.getApplicabilityState()==ApplicabilityState.APPLICABLE && state.isEligibleForFinding()) exposure.setState("AFFECTED");
            else if(state.getApplicabilityState()==ApplicabilityState.NOT_APPLICABLE || state.getAnalystDisposition()==AnalystDisposition.NOT_IMPACTED || state.getImpactState()==ImpactState.NOT_IMPACTED) exposure.setState("CLEARED");
            else exposure.setState("UNKNOWN");
            exposure.setLastEvaluatedAt(state==null?null:state.getLastEvaluatedAt());exposures.save(exposure);
        }
        exposures.flush();
        for(UUID id:parents) { Finding parent=findings.findById(id).orElseThrow();creation.lock(tenant,FindingIdentity.application(tenant.getId(),parent.getAsset().getId(),parent.getPackageIdentityKey())); refresh(parent); }
    }
    public void refresh(Finding parent) {
        var rows=exposures.findByTenantIdAndFinding_Id(parent.getTenant().getId(),parent.getId());
        var active=rows.stream().filter(row -> "AFFECTED".equals(row.getState())).toList();
        boolean unknown=rows.isEmpty() || rows.stream().anyMatch(row -> "UNKNOWN".equals(row.getState()));
        if(active.isEmpty() && !unknown && parent.getStatus()!=FindingStatus.RESOLVED && parent.getStatus()!=FindingStatus.AUTO_CLOSED) {
            parent.setStatus(FindingStatus.RESOLVED);parent.setDecisionState(FindingDecisionState.FIXED);parent.setClosedAt(Instant.now());parent.setClosedBy("system");
            workflow.appendEvent(parent,"RESOLVED_COMPONENT_EXPOSURES","system","All application/package exposures were conclusively cleared",Map.of());
        } else if(active.isEmpty() && unknown && parent.getStatus()==FindingStatus.OPEN) parent.setDecisionState(FindingDecisionState.UNDER_INVESTIGATION);
        if(!active.isEmpty()) {
            var strongest=active.stream().max(Comparator.comparingDouble(FindingExposure::getRiskScore)).orElseThrow();
            var highest=active.stream().max(Comparator.comparingInt(row -> severity(row.getSeverity()))).orElseThrow();
            parent.setComponent(strongest.getComponent());parent.setVulnerability(strongest.getVulnerability());
            parent.setIntelligenceSeverity(highest.getSeverity());
            parent.setConfidenceScore(active.stream().mapToDouble(FindingExposure::getConfidenceScore).max().orElse(0));
            parent.setIntelligenceInKev(active.stream().anyMatch(row -> row.getVulnerability().isInKev()));
            parent.setIntelligenceEpss(active.stream().map(FindingExposure::getVulnerability).map(Vulnerability::getEpssScore).filter(Objects::nonNull).max(Double::compareTo).orElse(null));
            parent.setIntelligenceEligibility("ELIGIBLE");parent.setDecisionState(FindingDecisionState.AFFECTED);
        }
        try {
            var prior=parent.getEvidence()==null?null:json.readTree(parent.getEvidence());
            var root=prior!=null && "APPLICATION_COMPONENT".equals(prior.path("scope").asText()) && prior.isObject() ? (com.fasterxml.jackson.databind.node.ObjectNode)prior : json.createObjectNode();root.put("scope","APPLICATION_COMPONENT");root.put("packageIdentity",parent.getPackageIdentityKey());
            root.put("applicationId",parent.getAsset().getId().toString());root.put("applicationName",parent.getAsset().getName());
            var values=root.putArray("exposures");
            for(var exposure:rows) { var value=values.addObject();value.put("componentId",exposure.getComponent().getId().toString());value.put("version",exposure.getComponent().getVersion());value.put("purl",exposure.getComponent().getPurl());value.put("vulnerabilityId",exposure.getVulnerability().getId().toString());value.put("externalId",exposure.getVulnerability().getExternalId());value.put("severity",exposure.getSeverity());value.put("state",exposure.getState());value.put("lastEvaluatedAt",Objects.toString(exposure.getLastEvaluatedAt(),null)); }
            parent.setEvidence(json.writeValueAsString(root));
        } catch(Exception error) { throw new IllegalStateException("Cannot serialize component finding exposures",error); }
        if (!active.isEmpty()) { parent.setLastObservedAt(Instant.now());risk.apply(parent,policies.getOrCreate(parent.getTenant()),Instant.now()); }
        parent.touch();findings.saveAndFlush(parent);
    }
    private static int severity(String value) { return List.of("NONE","LOW","MEDIUM","HIGH","CRITICAL").indexOf(Objects.toString(value,"")); }
}
