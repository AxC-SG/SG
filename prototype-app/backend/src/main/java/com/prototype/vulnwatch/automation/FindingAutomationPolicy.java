package com.prototype.vulnwatch.automation;

import com.prototype.vulnwatch.ticketing.TicketingSystem;
import java.util.List;
import java.util.UUID;

public record FindingAutomationPolicy(String name, boolean enabled, Mode mode, List<UUID> applicationIds,
        List<String> packageNames, List<String> severities, double minimumConfidence, List<Trigger> triggers,
        Integer scheduleHours, List<Scope> scopes, List<UUID> assetIds, List<UUID> softwareIdentityIds,
        List<UUID> bomSourceIds, List<FindingAutomationCondition> conditions, TicketingSystem ticketTarget) {
    public enum Mode { CREATE_FINDINGS, INVESTIGATE_THEN_CREATE, INVESTIGATE_ONLY }
    public enum Scope { SOFTWARE_ASSETS, SBOM_APPLICATIONS }
    public enum Trigger { MANUAL, SBOM_EVALUATED, INVENTORY_EVALUATED, INTELLIGENCE_UPDATED, SCHEDULE }
    public FindingAutomationPolicy {
        if(name==null || name.isBlank() || name.length()>200)throw new IllegalArgumentException("A policy name of at most 200 characters is required");
        name=name.trim();
        if(ticketTarget!=null && mode==Mode.INVESTIGATE_ONLY)throw new IllegalArgumentException("Tickets require finding creation");
        if(mode==null)throw new IllegalArgumentException("Choose an execution mode");
        scopes=scopes==null?List.of(Scope.SBOM_APPLICATIONS):scopes.stream().distinct().toList();
        assetIds=assetIds==null?List.of():List.copyOf(assetIds);
        softwareIdentityIds=softwareIdentityIds==null?List.of():List.copyOf(softwareIdentityIds);
        bomSourceIds=bomSourceIds==null?List.of():List.copyOf(bomSourceIds);
        conditions=conditions==null?List.of():List.copyOf(conditions);
        if(scopes.isEmpty())throw new IllegalArgumentException("Choose at least one inventory scope");
        if(assetIds.size()>1000 || softwareIdentityIds.size()>1000 || bomSourceIds.size()>1000 || conditions.size()>30)throw new IllegalArgumentException("Policy scope is too large");
        if(!scopes.contains(Scope.SOFTWARE_ASSETS) && !assetIds.isEmpty())throw new IllegalArgumentException("Asset selection requires software asset scope");
        if(!scopes.contains(Scope.SBOM_APPLICATIONS) && ((applicationIds!=null && !applicationIds.isEmpty()) || !bomSourceIds.isEmpty()))throw new IllegalArgumentException("Application and SBOM selection require SBOM scope");
        applicationIds=applicationIds==null?List.of():List.copyOf(applicationIds);
        packageNames=packageNames==null?List.of():packageNames.stream().map(String::trim).filter(s->!s.isEmpty()).distinct().toList();
        severities=severities==null?List.of():severities.stream().distinct().toList();
        triggers=triggers==null?List.of():triggers.stream().distinct().toList();
        if(applicationIds.size()>1000 || packageNames.size()>200)throw new IllegalArgumentException("Policy scope is too large");
        if(severities.isEmpty() || !List.of("CRITICAL","HIGH","MEDIUM","LOW").containsAll(severities))throw new IllegalArgumentException("Choose supported severity levels");
        if(!Double.isFinite(minimumConfidence) || minimumConfidence<0 || minimumConfidence>1)throw new IllegalArgumentException("Confidence must be between 0 and 1");
        if(triggers.isEmpty())throw new IllegalArgumentException("Choose at least one trigger");
        if(triggers.contains(Trigger.SCHEDULE) && (scheduleHours==null || scheduleHours<1 || scheduleHours>8760))throw new IllegalArgumentException("Schedule must be between 1 and 8760 hours");
        if(!triggers.contains(Trigger.SCHEDULE))scheduleHours=null;
    }
    public boolean investigates(){return mode!=Mode.CREATE_FINDINGS;}
    public boolean createsFindings(){return mode!=Mode.INVESTIGATE_ONLY;}
    /** The ticket system chosen for findings this policy creates or reopens; null when it raises no tickets. */
    public boolean createsTickets(){return ticketTarget!=null;}
    public FindingAutomationPolicy(String name,boolean enabled,Mode mode,List<UUID> applicationIds,List<String> packageNames,
            List<String> severities,double minimumConfidence,List<Trigger> triggers,Integer scheduleHours,List<Scope> scopes,
            List<UUID> assetIds,List<UUID> softwareIdentityIds,List<UUID> bomSourceIds,List<FindingAutomationCondition> conditions) {
        this(name,enabled,mode,applicationIds,packageNames,severities,minimumConfidence,triggers,scheduleHours,scopes,assetIds,softwareIdentityIds,bomSourceIds,conditions,null);
    }
    public FindingAutomationPolicy(String name,boolean enabled,Mode mode,List<UUID> applicationIds,List<String> packageNames,
            List<String> severities,double minimumConfidence,List<Trigger> triggers,Integer scheduleHours) {
        this(name,enabled,mode,applicationIds,packageNames,severities,minimumConfidence,triggers,scheduleHours,List.of(Scope.SBOM_APPLICATIONS),List.of(),List.of(),List.of(),List.of());
    }

}
