package com.prototype.vulnwatch.automation;

import com.prototype.vulnwatch.domain.*;
import com.prototype.vulnwatch.repo.*;
import com.prototype.vulnwatch.service.*;
import com.prototype.vulnwatch.dto.*;
import java.time.Instant;
import java.util.*;
import java.util.stream.Collectors;
import org.springframework.stereotype.Service;

@Service
public class FindingAutomationExecutor {
    public record Group(UUID assetId,String assetName,FindingAutomationPolicy.Scope scope,String packageIdentity,List<UUID> componentIds,int exposures) { }
    private final FindingAutomationStore store;
    private final FindingAutomationCandidates candidates;
    private final ComponentVulnerabilityStateRepository states;
    private final ApplicationComponentFindingService groups;
    private final FindingCreationService creation;
    private final FindingRepository findings;
    private final FindingRiskService risk;
    private final RiskPolicyService riskPolicies;
    private final FindingWorkflowService workflow;
    private final InvestigationAgentService investigations;
    private final com.prototype.vulnwatch.service.ownership.FindingSubjectAdapterRegistry subjects;
    private final FindingProjectionRefreshService projections;
    public FindingAutomationExecutor(FindingAutomationStore store,FindingAutomationCandidates candidates,
            ComponentVulnerabilityStateRepository states,ApplicationComponentFindingService groups,FindingCreationService creation,
            FindingRepository findings,FindingRiskService risk,RiskPolicyService riskPolicies,FindingWorkflowService workflow,
            InvestigationAgentService investigations,com.prototype.vulnwatch.service.ownership.FindingSubjectAdapterRegistry subjects,
            FindingProjectionRefreshService projections) {
        this.store=store;this.candidates=candidates;this.states=states;this.groups=groups;this.creation=creation;this.findings=findings;
        this.risk=risk;this.riskPolicies=riskPolicies;this.workflow=workflow;this.investigations=investigations;this.subjects=subjects;this.projections=projections;
    }
    private boolean confirmed(ComponentVulnerabilityState state) {
        return state.getApplicabilityState()==ApplicabilityState.APPLICABLE && state.isEligibleForFinding()
            && (state.getImpactState()==ImpactState.IMPACTED || state.getImpactState()==ImpactState.NO_PATCH);
    }
    private List<ComponentVulnerabilityState> eligible(Tenant tenant,FindingAutomationPolicy policy,UUID asset,String key) {
        List<UUID> ids=new ArrayList<>();candidates.visit(tenant,policy,asset,key,row->{
            if(ids.size()>=2000)throw new IllegalStateException("Automation group exceeds the bounded execution size; narrow the rule scope");
            ids.add(row.stateId());
        });
        if(ids.isEmpty())return List.of();
        Map<UUID,Boolean> patchAvailability=new HashMap<>();
        // Recheck hydrated decisions as well: an analyst or intelligence update can commit after candidate selection.
        return states.findByTenant_IdAndIdIn(tenant.getId(),ids).stream()
            .filter(s->s.getTenant().getId().equals(tenant.getId()) && s.getComponent().getTenant().getId().equals(tenant.getId()))
            .filter(s->s.getComponent().getComponentStatus()==InventoryComponentStatus.ACTIVE && s.getComponent().getAsset().getState()==AssetState.ACTIVE)
            .filter(s->asset==null || asset.equals(s.getComponent().getAsset().getId()))
            .filter(s->s.getLastEvaluatedAt()!=null && (policy.investigates()?s.getApplicabilityState()!=ApplicabilityState.NOT_APPLICABLE:confirmed(s)))
            .filter(s->s.getAnalystDisposition()!=AnalystDisposition.NOT_IMPACTED && s.getImpactState()!=ImpactState.FIXED)
            .filter(s->s.getConfidenceScore()!=null && s.getConfidenceScore()>=policy.minimumConfidence())
            .filter(s->policy.severities().contains(s.getVulnerability().getSeverity()))
            .filter(s->policy.conditions().stream().allMatch(condition->condition.matches(s.getVulnerability(),condition.field()==FindingAutomationCondition.Field.PATCH_AVAILABLE
                ?patchAvailability.computeIfAbsent(s.getVulnerability().getId(),candidates::patchAvailable):null)))
            .filter(s->!MaliciousAdvisories.isMalicious(s.getVulnerability())).toList();
    }
    public List<Group> preview(Tenant tenant,FindingAutomationPolicy policy) {return store.inTenant(tenant,()->{
        store.validateScope(tenant,policy);
        class Accumulator {
            FindingAutomationCandidates.Candidate first;Set<UUID> components=new LinkedHashSet<>();int count;
            Accumulator(FindingAutomationCandidates.Candidate row){first=row;}
            void add(FindingAutomationCandidates.Candidate row){components.add(row.componentId());count++;}
            Group group(){return new Group(first.assetId(),first.assetName(),first.scope(),first.key(),List.copyOf(components),count);}
        }
        Map<String,Accumulator> groups=new LinkedHashMap<>();
        candidates.visit(tenant,policy,null,null,row->groups.computeIfAbsent(row.assetId()+"|"+row.key(),ignored->new Accumulator(row)).add(row));
        return groups.values().stream().map(Accumulator::group).sorted(Comparator.comparing(Group::assetName).thenComparing(Group::packageIdentity)).toList();
    });}
    public List<Map<String,Object>> investigationInput(Tenant tenant,FindingAutomationPolicy policy,UUID asset,String key) {
        return store.inTenant(tenant,()->eligible(tenant,policy,asset,key).stream().map(s->{
            Map<String,Object> value=new LinkedHashMap<>();value.put("externalId",s.getVulnerability().getExternalId());value.put("componentId",s.getComponent().getId().toString());
            value.put("version",s.getComponent().getVersion());value.put("software",s.getComponent().getPackageName());value.put("vendor",null);value.put("evaluatedAt",s.getLastEvaluatedAt().toString());return value;
        }).toList());
    }
    /** Runs outside the finding transaction; lease fencing is rechecked before any finding is written. */
    public Map<String,Object> investigate(List<Map<String,Object>> input) {
        Map<String,Object> results=new LinkedHashMap<>();
        for(String cve:input.stream().map(v->(String)v.get("externalId")).distinct().toList()) {
            var criteria=input.stream().filter(v->cve.equals(v.get("externalId"))).map(v->new AssetCriterionDto((String)v.get("componentId"),(String)v.get("software"),(String)v.get("version"),(String)v.get("vendor"))).distinct().toList();
            AgentRunResponse result=investigations.runAgent(cve,new AgentRunRequest(criteria));
            if(result==null || result.completedTaskIds()==null || !result.completedTaskIds().contains("find-false-positive"))throw new IllegalStateException("INVESTIGATION_INCOMPLETE");
            results.put(cve,result);
        }
        return results;
    }
    public void executeItem(Tenant tenant,Map<String,Object> run,Map<String,Object> item,UUID claim,List<Map<String,Object>> input,Map<String,Object> investigation) {
        store.inTenant(tenant,()->{
            UUID runId=(UUID)run.get("id");
            // Lock the run row before checking the token: a recovered worker cannot commit stale work.
            var live=store.jdbc.queryForList("select r.id from finding_automation_runs r join finding_automation_policies p on p.id=r.policy_id and p.tenant_id=r.tenant_id where r.tenant_id=? and r.id=? and r.claim_token=? and r.status='RUNNING' and r.lease_until>now() and p.enabled and p.deleted_at is null and p.revision=r.policy_revision for update of r,p",tenant.getId(),runId,claim);
            if(live.isEmpty())return null;
            FindingAutomationPolicy policy=store.decode(run.get("snapshot"));UUID asset=(UUID)item.get("asset_id");String key=(String)item.get("package_identity");
            var rows=eligible(tenant,policy,asset,key);
            String reason=null;
            if(policy.mode()==FindingAutomationPolicy.Mode.INVESTIGATE_THEN_CREATE) {
                Set<String> assessed=input.stream().map(v->v.get("componentId")+"|"+v.get("externalId")+"|"+v.get("evaluatedAt")).collect(Collectors.toSet());
                rows=rows.stream().filter(s->assessed.contains(s.getComponent().getId()+"|"+s.getVulnerability().getExternalId()+"|"+s.getLastEvaluatedAt())).filter(s->{
                    var result=(AgentRunResponse)investigation.get(s.getVulnerability().getExternalId());
                    return result!=null && result.fpResults()!=null && result.fpResults().stream().anyMatch(fp->Objects.equals(fp.software(),s.getComponent().getPackageName()) && Objects.equals(fp.version(),s.getComponent().getVersion()) && !fp.falsePositive());
                }).toList();
            }
            boolean sbom=FindingAutomationPolicy.Scope.SBOM_APPLICATIONS.name().equals(item.get("inventory_scope"));
            if(policy.createsFindings())rows=rows.stream().filter(this::confirmed).toList();
            FindingIdentity identity=sbom?FindingIdentity.application(tenant.getId(),asset,key):rows.isEmpty()?null:
                FindingIdentity.software(tenant.getId(),asset,rows.get(0).getComponent().getId(),rows.get(0).getVulnerability().getId());
            Finding existing=!policy.createsFindings() || identity==null?null:creation.find(tenant,identity).orElse(null);
            if(existing!=null && protectedDecision(existing))reason="PROTECTED_ANALYST_DECISION";
            else if(rows.isEmpty())reason=policy.investigates()?"NO_CONFIRMED_INVESTIGATED_EXPOSURES":"NO_ELIGIBLE_EXPOSURES";
            Finding parent=null;FindingCreationService.UpsertAction action=FindingCreationService.UpsertAction.UNCHANGED;
            if(reason==null && policy.createsFindings()) {
                var riskPolicy=riskPolicies.getOrCreate(tenant);
                for(var state:rows) {
                    Finding candidate=new Finding();candidate.setTenant(tenant);candidate.setAsset(state.getComponent().getAsset());candidate.setComponent(state.getComponent());candidate.setVulnerability(state.getVulnerability());
                    candidate.setCreationSource(FindingCreationSource.AUTOMATIC);candidate.setStatus(FindingStatus.OPEN);candidate.setDecisionState(FindingDecisionState.AFFECTED);
                    candidate.setTitle(state.getComponent().getPackageName()+" remediation");candidate.setMatchedBy(state.getMatchedBy());candidate.setConfidenceScore(state.getConfidenceScore());
                    candidate.setFirstObservedAt(Instant.now());candidate.setLastObservedAt(Instant.now());candidate.setEvidence(store.encode(Map.of("automationPolicyId",run.get("policy_id"),"automationRunId",runId,"applicability",state.getApplicabilityState().name())));
                    risk.write(candidate,risk.evaluate(candidate,state.getVulnerability(),riskPolicy,Instant.now()),Instant.now());
                    FindingCreationService.ExistingFindingMutator mutator=current->{
                        if(protectedDecision(current))return FindingCreationService.UpsertAction.UNCHANGED;
                        boolean reopened=current.getStatus()==FindingStatus.AUTO_CLOSED;
                        if(reopened){current.setStatus(FindingStatus.OPEN);current.setDecisionState(FindingDecisionState.AFFECTED);current.setClosedAt(null);current.setClosedBy(null);current.setClosedReason(null);current.setClosedRuleId(null);}
                        current.setLastObservedAt(Instant.now());current.setConfidenceScore(candidate.getConfidenceScore());try {
                            var prior=current.getEvidence()==null?null:store.json.readTree(current.getEvidence());
                            var evidence=prior!=null && prior.isObject()?(com.fasterxml.jackson.databind.node.ObjectNode)prior:store.json.createObjectNode();
                            evidence.put("automationPolicyId",run.get("policy_id").toString());evidence.put("automationRunId",runId.toString());
                            current.setEvidence(store.encode(evidence));
                        }catch(Exception error){throw new IllegalStateException("Cannot update finding evidence",error);}
                        risk.write(current,risk.evaluate(current,state.getVulnerability(),riskPolicy,Instant.now()),Instant.now());current.touch();
                        return reopened?FindingCreationService.UpsertAction.REOPENED:FindingCreationService.UpsertAction.UPDATED;
                    };
                    var result=sbom?groups.upsert(candidate,mutator):creation.upsert(tenant,identity,()->candidate,mutator);parent=result.finding();
                    if(result.action()==FindingCreationService.UpsertAction.CREATED || (action!=FindingCreationService.UpsertAction.CREATED && result.action()==FindingCreationService.UpsertAction.REOPENED))action=result.action();
                    else if(action==FindingCreationService.UpsertAction.UNCHANGED)action=result.action();
                }
                workflow.appendEvent(parent,"FINDING_AUTOMATION_APPLIED","system","Tenant finding automation policy applied",Map.of("runId",runId.toString(),"policyId",run.get("policy_id").toString(),"revision",run.get("policy_revision"),"mode",policy.mode().name()));
                subjects.linkFindings(List.of(parent.getId()));projections.refreshTenantWithSource(tenant);
            }
            if(reason==null && parent!=null && policy.createServiceNowIncident()
                    && (action==FindingCreationService.UpsertAction.CREATED || action==FindingCreationService.UpsertAction.REOPENED)) {
                store.jdbc.update("insert into finding_automation_incidents(id,tenant_id,item_id,run_id,finding_id,action) values(?,?,?,?,?,?) on conflict(tenant_id,item_id) do nothing",
                    UUID.randomUUID(),tenant.getId(),item.get("id"),runId,parent.getId(),action.name());
            }
            store.jdbc.update("update finding_automation_items set status=?,finding_id=?,action=?,reason=?,investigation=?::jsonb,investigated=?,completed_at=now() where tenant_id=? and id=? and status='PENDING'",reason==null?"DONE":"SKIPPED",parent==null?null:parent.getId(),reason==null?(policy.createsFindings()?action.name():"INVESTIGATED"):null,reason,store.encode(investigation),investigation.size(),tenant.getId(),item.get("id"));
            return null;
        });
    }
    private boolean protectedDecision(Finding finding) {
        return finding.getStatus()==FindingStatus.SUPPRESSED || finding.getStatus()==FindingStatus.RESOLVED
            || finding.getDecisionState()==FindingDecisionState.NOT_AFFECTED
            || finding.getClosedReason()==FindingCloseReason.MANUAL_FIXED || finding.getClosedReason()==FindingCloseReason.MANUAL_FALSE_POSITIVE || finding.getClosedReason()==FindingCloseReason.MANUAL_ACCEPTED_RISK;
    }

}
