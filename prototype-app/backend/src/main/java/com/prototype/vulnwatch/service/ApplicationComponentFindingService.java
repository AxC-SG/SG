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
    /**
     * Upserts with the default lifecycle for callers that have none of their own: an analyst decision stands, a finding
     * the system closed reopens on observation, and any other finding is marked observed.
     */
    @Transactional
    public FindingCreationService.UpsertResult upsert(Finding candidate) {
        return upsert(candidate, existing -> {
            if (analystDecision(existing)) return FindingCreationService.UpsertAction.UNCHANGED;
            if (existing.getStatus() == FindingStatus.AUTO_CLOSED || existing.getStatus() == FindingStatus.RESOLVED) {
                workflow.reopenByObservation(existing, Instant.now(), null);
                return FindingCreationService.UpsertAction.REOPENED;
            }
            workflow.markObserved(existing, Instant.now(), null);
            return FindingCreationService.UpsertAction.UPDATED;
        });
    }

    /**
     * The caller's lifecycle runs on the existing application/package finding, as it would on a per-version finding:
     * reopening, observation and analyst overrides are the caller's, and a suppression stays until it expires.
     */
    @Transactional
    public FindingCreationService.UpsertResult upsert(Finding candidate, FindingCreationService.ExistingFindingMutator mutator) {
        UUID tenant=candidate.getTenant().getId(), application=candidate.getComponent().getAsset().getId();
        String key=identity(candidate.getComponent());
        var identity=FindingIdentity.application(tenant,application,key);
        var resolved=creation.upsert(candidate.getTenant(),identity,()->{
            candidate.setAsset(candidate.getComponent().getAsset());candidate.setPackageIdentityKey(key);return candidate;
        },mutator);
        Finding parent=resolved.finding();
        attach(parent,candidate);
        // Fold prior application/CVE records into the canonical work item, retaining their history. A record that
        // carries an analyst decision or belongs to a campaign that is still running keeps its own lifecycle.
        for(Finding previous:findings.findByAsset(candidate.getComponent().getAsset())) {
            if(previous.getId().equals(parent.getId()) || grouped(previous) || previous.getIntelligenceMergedIntoId()!=null || !eligibleKind(previous)) continue;
            if(!key.equals(identity(previous.getComponent())))continue;
            if(analystDecision(previous) || inRunningCampaign(previous)) continue;
            attach(parent,previous);
            var priorExposure=exposures.findByTenantIdAndFinding_Id(tenant,parent.getId()).stream().filter(e -> e.getComponent().getId().equals(previous.getComponent().getId()) && e.getVulnerability().getId().equals(previous.getVulnerability().getId())).findFirst().orElseThrow();
            var assessment=states.findByTenant_IdAndComponent_Id(tenant,previous.getComponent().getId()).stream().filter(e -> e.getVulnerability().getId().equals(previous.getVulnerability().getId())).findFirst().orElse(null);
            priorExposure.setState(assessment==null ? "UNKNOWN" : assessment.getApplicabilityState()==ApplicabilityState.APPLICABLE && assessment.isEligibleForFinding() ? "AFFECTED" : assessment.getApplicabilityState()==ApplicabilityState.NOT_APPLICABLE || assessment.getAnalystDisposition()==AnalystDisposition.NOT_IMPACTED ? "CLEARED" : "UNKNOWN");
            exposures.saveAndFlush(priorExposure);
            Map<String,Object> details=new LinkedHashMap<>();details.put("findingId",parent.getId().toString());
            // The ticket follows the work: a ticket left on the closed record would be closed by the next sync.
            if(previous.getIncidentId()!=null && parent.getIncidentId()==null) {
                parent.setIncidentId(previous.getIncidentId());parent.setIncidentStatus(previous.getIncidentStatus());parent.setIncidentProvider(previous.getIncidentProvider());
                parent.setIncidentPushedStatus(previous.getIncidentPushedStatus());parent.setIncidentPushedAt(previous.getIncidentPushedAt());
                details.put("incidentId",previous.getIncidentId());
                previous.setIncidentId(null);previous.setIncidentStatus(null);previous.setIncidentProvider(null);previous.setIncidentPushedStatus(null);previous.setIncidentPushedAt(null);
            }
            previous.setIntelligenceMergedIntoId(parent.getId());previous.setIntelligenceEligibility("INTELLIGENCE_WITHDRAWN");
            previous.setStatus(FindingStatus.AUTO_CLOSED);previous.setClosedAt(Instant.now());previous.setClosedBy("system");previous.setClosedReason(FindingCloseReason.AUTO_DUPLICATE);
            findings.save(previous);
            workflow.appendEvent(previous,"MERGED_INTO_APPLICATION_COMPONENT","system","Consolidated into the application/package finding",details);
        }
        refresh(parent);
        return new FindingCreationService.UpsertResult(parent,resolved.action());
    }

    /** Suppressed, excepted or closed by a person: the decision belongs to the record and is never overwritten here. */
    static boolean analystDecision(Finding finding) {
        if(finding.getStatus()==FindingStatus.SUPPRESSED || finding.getExceptionType()!=null)return true;
        boolean closed=finding.getStatus()==FindingStatus.RESOLVED || finding.getStatus()==FindingStatus.AUTO_CLOSED;
        return closed && (finding.getClosedBy()!=null && !"system".equals(finding.getClosedBy())
            || finding.getClosedReason()==FindingCloseReason.MANUAL_FIXED || finding.getClosedReason()==FindingCloseReason.MANUAL_FALSE_POSITIVE
            || finding.getClosedReason()==FindingCloseReason.MANUAL_ACCEPTED_RISK);
    }

    private boolean inRunningCampaign(Finding finding) {
        return ((Number)em.createNativeQuery("select count(*) from campaign_findings m join campaigns c on c.id=m.campaign_id"
            + " where m.finding_id=?1 and c.status not in ('CLOSED','CANCELLED')").setParameter(1,finding.getId()).getSingleResult()).longValue()>0;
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
            parent.setClosedReason(FindingCloseReason.AUTO_NOT_OBSERVED);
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
