package com.prototype.vulnwatch.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.prototype.vulnwatch.domain.*;
import com.prototype.vulnwatch.repo.*;
import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

@Service
public class ApplicationComponentFindingCommands {
    public record Request(UUID componentId,List<UUID> applicationIds,List<UUID> componentIds,String title,String priority,Instant dueAt,List<String> tags,String notes) { }
    public record ApplicationScope(UUID applicationId,String applicationName,List<String> observedVersions,List<String> affectedVersions,List<String> cves,int exposureCount,UUID existingFindingId,String skippedReason) { }
    public record Preview(String packageName,String packageIdentity,List<ApplicationScope> applications,int findingCount,int exposureCount) { }
    public record Result(int createdCount,int updatedCount,int reopenedCount,List<UUID> findingIds,List<ApplicationScope> skippedApplications) { }
    private record Scope(String identity,String name,List<InventoryComponent> components,List<ApplicationScope> applications,Map<UUID,List<ComponentVulnerabilityState>> eligible) { }
    @org.springframework.beans.factory.annotation.Autowired
    private FindingProjectionRefreshService projection;
    @org.springframework.beans.factory.annotation.Autowired
    private com.prototype.vulnwatch.service.ownership.FindingSubjectAdapterRegistry subjects;
    private final InventoryComponentRepository components;
    private final ComponentVulnerabilityStateRepository states;
    private final BomComponentContributionRepository contributions;
    private final FindingRepository findings;
    private final ApplicationComponentFindingService groups;
    private final RiskPolicyService policies;
    private final FindingRiskService risk;
    private final FindingWorkflowService workflow;
    private final TenantSchemaExecutionService schemas;
    private final ObjectMapper json;
    private final org.springframework.transaction.PlatformTransactionManager transactionManager;
    public ApplicationComponentFindingCommands(InventoryComponentRepository components,ComponentVulnerabilityStateRepository states,
            BomComponentContributionRepository contributions,FindingRepository findings,ApplicationComponentFindingService groups,
            RiskPolicyService policies,FindingRiskService risk,FindingWorkflowService workflow,TenantSchemaExecutionService schemas,ObjectMapper json,org.springframework.transaction.PlatformTransactionManager transactionManager) {
        this.components=components;this.states=states;this.contributions=contributions;this.findings=findings;this.groups=groups;this.policies=policies;this.risk=risk;this.workflow=workflow;this.schemas=schemas;this.json=json;this.transactionManager=transactionManager;
    }
    public Preview preview(Tenant tenant,Request request) { return inTenant(tenant,true,() -> {var scope=scope(tenant,request);return new Preview(scope.name,scope.identity,scope.applications,(int)scope.applications.stream().filter(app -> app.exposureCount>0).count(),scope.applications.stream().mapToInt(ApplicationScope::exposureCount).sum());}); }
    public Result create(Tenant tenant,Request request,String actor) {
        return inTenant(tenant,false,() -> {
            if(request.title==null || request.title.isBlank() || request.title.length()>512) throw bad("A finding title of at most 512 characters is required");
            if(request.priority!=null && !Set.of("LOW","MEDIUM","HIGH","CRITICAL").contains(request.priority)) throw bad("Invalid priority");
            Scope scope=scope(tenant,request);int created=0,updated=0,reopened=0;List<UUID> ids=new ArrayList<>();
            for(var app:scope.applications) {
                if(app.exposureCount==0)continue;
                Finding parent=null;boolean newFinding=false,wasReopened=false;
                for(var state:scope.eligible.getOrDefault(app.applicationId,List.of())) {
                    Finding candidate=new Finding();candidate.setTenant(tenant);candidate.setAsset(state.getComponent().getAsset());candidate.setComponent(state.getComponent());candidate.setVulnerability(state.getVulnerability());
                    candidate.setCreationSource(FindingCreationSource.MANUAL);candidate.setStatus(FindingStatus.OPEN);candidate.setDecisionState(FindingDecisionState.AFFECTED);
                    candidate.setTitle(request.title.trim());candidate.setMatchedBy("manual-application-component");candidate.setConfidenceScore(state.getConfidenceScore()==null?0:state.getConfidenceScore());
                    candidate.setFirstObservedAt(Instant.now());candidate.setLastObservedAt(Instant.now());candidate.setEvidence(state.getTraceJson());
                    if(request.dueAt!=null){candidate.setDueAt(request.dueAt);candidate.setDueAtManual(true);}
                    risk.apply(candidate,policies.getOrCreate(tenant),Instant.now());
                    var result=groups.upsert(candidate);parent=result.finding();newFinding|=result.action()==FindingCreationService.UpsertAction.CREATED;wasReopened|=result.action()==FindingCreationService.UpsertAction.REOPENED;
                }
                if(parent==null)continue;
                for (var component:scope.components) if (component.getAsset().getId().equals(app.applicationId)) groups.reconcileComponent(tenant,component);
                parent.setTitle(request.title.trim());if(request.dueAt!=null){parent.setDueAt(request.dueAt);parent.setDueAtManual(true);}
                try {ObjectNode evidence=(ObjectNode)json.readTree(parent.getEvidence());evidence.put("title",request.title.trim());evidence.put("priority",request.priority==null?"MEDIUM":request.priority);evidence.put("notes",Objects.toString(request.notes,""));evidence.set("tags",json.valueToTree(request.tags==null?List.of():request.tags));evidence.put("requestedBy",actor);parent.setEvidence(json.writeValueAsString(evidence));}catch(Exception error){throw new IllegalStateException(error);}
                findings.saveAndFlush(parent);ids.add(parent.getId());if(newFinding)created++;else if(wasReopened)reopened++;else updated++;
                workflow.appendEvent(parent,"APPLICATION_COMPONENT_FINDING_REQUESTED",actor,"Application/package finding created or updated",Map.of("applicationId",app.applicationId.toString(),"exposures",app.exposureCount));
            }
            if (!ids.isEmpty()) { subjects.linkFindings(ids); projection.refreshTenantWithSource(tenant); }
            return new Result(created,updated,reopened,ids,scope.applications.stream().filter(app -> app.exposureCount==0).toList());
        });
    }
    private <T> T inTenant(Tenant tenant,boolean readOnly,java.util.function.Supplier<T> work) {
        return schemas.run(tenant,() -> {
            var transaction=new org.springframework.transaction.support.TransactionTemplate(transactionManager);
            transaction.setReadOnly(readOnly);
            return transaction.execute(status -> work.get());
        });
    }
    private Scope scope(Tenant tenant,Request request) {
        if(request.componentId==null || request.applicationIds==null || request.applicationIds.isEmpty()
                || request.componentIds==null || request.componentIds.isEmpty())throw bad("Select at least one application/version record");
        InventoryComponent seed=components.findById(request.componentId).filter(item -> item.getTenant().getId().equals(tenant.getId()) && item.getAsset().getType()==AssetType.APPLICATION).orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND,"Component not found"));
        String key;try{key=ApplicationComponentFindingService.identity(seed);}catch(IllegalArgumentException error){throw bad(error.getMessage());}
        Set<UUID> selected=new LinkedHashSet<>(request.applicationIds);
        Set<UUID> selectedComponents=new LinkedHashSet<>(request.componentIds);
        var family=components.findActiveApplicationComponentsWithAsset(tenant.getId(),InventoryComponentStatus.ACTIVE).stream().filter(item -> selectedComponents.contains(item.getId())).filter(item -> selected.contains(item.getAsset().getId()) && item.getAsset().getState()==AssetState.ACTIVE).filter(item -> {try{return key.equals(ApplicationComponentFindingService.identity(item));}catch(IllegalArgumentException error){return false;}}).toList();
        if(!family.stream().map(InventoryComponent::getId).collect(Collectors.toSet()).equals(selectedComponents)
                || !family.stream().map(item -> item.getAsset().getId()).collect(Collectors.toSet()).equals(selected))
            throw bad("A selected application/version record is outside this active component scope");
        var claims=contributions.findByInventoryComponentIdIn(family.stream().map(InventoryComponent::getId).toList());
        Set<UUID> tracked=claims.stream().map(BomComponentContribution::getInventoryComponentId).collect(Collectors.toSet());
        Set<UUID> supported=claims.stream().filter(item -> item.getContributionState()==BomContributionState.SUPPORTED).map(BomComponentContribution::getInventoryComponentId).collect(Collectors.toSet());
        var eligible=states.findWithVulnerabilityByTenantIdAndComponentIds(tenant.getId(),family.stream().map(InventoryComponent::getId).toList()).stream()
            .filter(state -> state.getApplicabilityState()==ApplicabilityState.APPLICABLE && state.isEligibleForFinding() && state.getAnalystDisposition()!=AnalystDisposition.NOT_IMPACTED)
            .filter(state -> !tracked.contains(state.getComponent().getId()) || supported.contains(state.getComponent().getId()))
            .filter(state -> !MaliciousAdvisories.isMalicious(state.getVulnerability())).collect(Collectors.groupingBy(state -> state.getComponent().getAsset().getId()));
        List<ApplicationScope> apps=new ArrayList<>();
        for(UUID application:selected) {
            var observed=family.stream().filter(item -> item.getAsset().getId().equals(application)).toList();var affected=eligible.getOrDefault(application,List.of());
            var existing=findings.findByTenant_IdAndAsset_IdAndPackageIdentityKey(tenant.getId(),application,key);
            apps.add(new ApplicationScope(application,observed.get(0).getAsset().getName(),observed.stream().map(InventoryComponent::getVersion).filter(Objects::nonNull).distinct().sorted().toList(),affected.stream().map(state -> state.getComponent().getVersion()).filter(Objects::nonNull).distinct().sorted().toList(),affected.stream().map(state -> state.getVulnerability().getExternalId()).distinct().sorted().toList(),affected.size(),existing.map(Finding::getId).orElse(null),affected.isEmpty()?"No applicable vulnerability exposures":null));
        }
        return new Scope(key,seed.getPackageName(),family,apps,eligible);
    }
    private static ResponseStatusException bad(String message){return new ResponseStatusException(HttpStatus.BAD_REQUEST,message);}
}
