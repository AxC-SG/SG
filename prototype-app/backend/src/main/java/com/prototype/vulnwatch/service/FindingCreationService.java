package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.*;
import com.prototype.vulnwatch.repo.FindingRepository;
import java.util.*;
import java.util.function.Supplier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** The only create-if-missing path for canonical findings, shared by every discovery grid. */
@Service
public class FindingCreationService {
    private final FindingRepository findings;
    private final JdbcTemplate jdbc;
    public FindingCreationService(FindingRepository findings,JdbcTemplate jdbc){this.findings=findings;this.jdbc=jdbc;}

    @Transactional
    public UpsertResult upsert(Tenant tenant,FindingIdentity identity,Supplier<Finding> factory,ExistingFindingMutator mutator) {
        lock(tenant,identity);
        Finding existing=lookup(tenant,identity).orElse(null);
        if(existing!=null) {
            validate(tenant,identity,existing);
            FindingStatus previous=existing.getStatus();
            UpsertAction action=Objects.requireNonNull(mutator.apply(existing));
            if(previous!=FindingStatus.OPEN && existing.getStatus()==FindingStatus.OPEN)action=UpsertAction.REOPENED;
            validate(tenant,identity,existing);
            if(!Objects.equals(existing.getFingerprint(),identity.fingerprint())) {
                existing.setFingerprint(identity.fingerprint());existing.touch();
                if(action==UpsertAction.UNCHANGED)action=UpsertAction.UPDATED;
            }
            if(action==UpsertAction.CREATED)action=UpsertAction.UPDATED;
            if(action!=UpsertAction.UNCHANGED) existing=findings.saveAndFlush(existing);
            return new UpsertResult(existing,action);
        }
        Finding candidate=Objects.requireNonNull(factory.get());
        if(candidate.getId()!=null)throw new IllegalArgumentException("A finding factory must return a new record");
        candidate.setFingerprint(identity.fingerprint());
        validate(tenant,identity,candidate);
        return new UpsertResult(findings.saveAndFlush(candidate),UpsertAction.CREATED);
    }
    @Transactional
    public Optional<Finding> find(Tenant tenant,FindingIdentity identity) {
        lock(tenant,identity);
        return lookup(tenant,identity).map(finding->{validate(tenant,identity,finding);return finding;});
    }
    /** Held until the surrounding assessment/workflow transaction commits, including subject/exposure writes. */
    @Transactional
    public void lock(Tenant tenant,FindingIdentity identity) {
        requireTenant(tenant,identity);
        validateSubject(identity);
        jdbc.queryForObject("select pg_advisory_xact_lock(hashtextextended(?,0))",Object.class,
                identity.tenantId()+"|"+identity.scope()+"|"+identity.fingerprint());
    }
    private Optional<Finding> lookup(Tenant tenant,FindingIdentity identity) {
        return switch(identity.scope()) {
            case APPLICATION_COMPONENT -> findings.findByTenant_IdAndAsset_IdAndPackageIdentityKey(tenant.getId(),identity.assetId(),identity.packageIdentity());
            case SOFTWARE_VULNERABILITY -> findings.findSoftwareIdentity(tenant.getId(),identity.componentId(),identity.vulnerabilityId());
            case AI_POSTURE,AI_EXPOSURE -> {
                var exact=findings.findByTenant_IdAndFingerprint(tenant.getId(),identity.fingerprint());
                if(exact.isPresent())yield exact;
                // Subject links are authoritative for existing assessments, including AI exposure paths.
                List<UUID> ids=jdbc.queryForList("""
                    select distinct f.id from findings f join finding_subjects s on s.finding_id=f.id and s.tenant_id=f.tenant_id
                    where f.tenant_id=? and f.finding_kind=? and f.policy_id=? and s.subject_type=?
                      and s.subject_id=? and s.subject_role=? and f.intelligence_merged_into_id is null
                    """,UUID.class,tenant.getId(),identity.kind(),identity.policyId(),identity.subjectType(),identity.subjectId(),
                    identity.scope()==FindingIdentity.Scope.AI_POSTURE ? "PRIMARY" : "ROOT_CAUSE");
                if(ids.size()>1)throw new IllegalStateException("Multiple canonical findings for one subject/rule identity");
                yield ids.isEmpty()?Optional.empty():findings.findById(ids.get(0));
            }
            case CRYPTO -> findings.findByTenant_IdAndFingerprint(tenant.getId(),identity.fingerprint());
        };
    }
    private void validateSubject(FindingIdentity identity) {
        String table;UUID subject;
        switch(identity.scope()) {
            case AI_POSTURE,AI_EXPOSURE -> {table="ai_security_artifacts";subject=identity.subjectId();}
            case CRYPTO -> {table="cbom_risk_findings";subject=identity.subjectId();}
            case SOFTWARE_VULNERABILITY -> {table="inventory_components";subject=identity.componentId();}
            case APPLICATION_COMPONENT -> {table="assets";subject=identity.assetId();}
            default -> throw new IllegalArgumentException("Unsupported finding scope");
        }
        Boolean owned=jdbc.queryForObject("select exists(select 1 from "+table+" where id=? and tenant_id=?)",Boolean.class,subject,identity.tenantId());
        if(!Boolean.TRUE.equals(owned))throw new IllegalArgumentException("Finding subject is outside the requested tenant");
    }
    private void requireTenant(Tenant tenant,FindingIdentity identity) {
        if(tenant==null || !Objects.equals(tenant.getId(),identity.tenantId()))throw new IllegalArgumentException("Finding identity belongs to a different tenant");
        UUID active=TenantContext.getCurrentTenantId();
        if(active!=null && !active.equals(tenant.getId()))throw new IllegalStateException("Finding creation cannot switch tenant context");
    }
    private void validate(Tenant tenant,FindingIdentity identity,Finding finding) {
        if(finding.getTenant()==null || !tenant.getId().equals(finding.getTenant().getId()))throw new IllegalArgumentException("Finding belongs to a different tenant");
        if(!identity.kind().equals(finding.getFindingKind()))throw new IllegalArgumentException("Finding kind does not match identity");
        if(finding.getAsset()!=null && (finding.getAsset().getTenant()==null || !tenant.getId().equals(finding.getAsset().getTenant().getId())))throw new IllegalArgumentException("Finding asset belongs to a different tenant");
        if(finding.getComponent()!=null && (finding.getComponent().getTenant()==null || !tenant.getId().equals(finding.getComponent().getTenant().getId())))throw new IllegalArgumentException("Finding component belongs to a different tenant");
        if(identity.assetId()!=null && (finding.getAsset()==null || !identity.assetId().equals(finding.getAsset().getId())))throw new IllegalArgumentException("Finding asset does not match identity");
        if(identity.componentId()!=null && (finding.getComponent()==null || !identity.componentId().equals(finding.getComponent().getId())))throw new IllegalArgumentException("Finding component does not match identity");
        if(identity.vulnerabilityId()!=null && (finding.getVulnerability()==null || !identity.vulnerabilityId().equals(finding.getVulnerability().getId())))throw new IllegalArgumentException("Finding vulnerability does not match identity");
        if(identity.packageIdentity()!=null && !identity.packageIdentity().equals(finding.getPackageIdentityKey()))throw new IllegalArgumentException("Finding package does not match identity");
        if(identity.policyId()!=null && !identity.policyId().equals(finding.getPolicyId()))throw new IllegalArgumentException("Finding policy does not match identity");
    }
    @FunctionalInterface public interface ExistingFindingMutator {UpsertAction apply(Finding finding);}
    public enum UpsertAction {CREATED,REOPENED,UPDATED,UNCHANGED}
    public record UpsertResult(Finding finding,UpsertAction action){}
}
