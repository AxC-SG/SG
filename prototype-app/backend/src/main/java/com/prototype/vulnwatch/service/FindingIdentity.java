package com.prototype.vulnwatch.service;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;
import java.util.Objects;
import java.util.UUID;

/** Stable workflow identities. Assessment revisions, CVE membership and originating grids are not identities. */
public record FindingIdentity(UUID tenantId, Scope scope, String fingerprint, UUID assetId,
                              UUID componentId, UUID vulnerabilityId, String packageIdentity,
                              String policyId, String subjectType, UUID subjectId) {
    public enum Scope { SOFTWARE_VULNERABILITY, APPLICATION_COMPONENT, AI_POSTURE, AI_EXPOSURE, CRYPTO }
    public FindingIdentity {
        Objects.requireNonNull(tenantId,"tenantId");Objects.requireNonNull(scope,"scope");
        if(fingerprint==null || fingerprint.isBlank())throw new IllegalArgumentException("Finding fingerprint is required");
    }
    public String kind() { return switch(scope) {case SOFTWARE_VULNERABILITY,APPLICATION_COMPONENT -> "VULNERABILITY"; default -> scope.name();}; }
    public static FindingIdentity software(UUID tenant,UUID asset,UUID component,UUID vulnerability) {
        Objects.requireNonNull(asset,"asset");Objects.requireNonNull(component,"component");Objects.requireNonNull(vulnerability,"vulnerability");
        return new FindingIdentity(tenant,Scope.SOFTWARE_VULNERABILITY,hash(tenant+"|VULNERABILITY|"+asset+"|"+component+"|"+vulnerability),asset,component,vulnerability,null,null,null,null);
    }
    public static FindingIdentity application(UUID tenant,UUID application,String identity) {
        Objects.requireNonNull(application,"application");if(identity==null || identity.isBlank())throw new IllegalArgumentException("Package identity is required");
        return new FindingIdentity(tenant,Scope.APPLICATION_COMPONENT,hash(tenant+"|"+application+"|"+identity),application,null,null,identity,null,null,null);
    }
    public static FindingIdentity posture(UUID tenant,String policy,String subjectType,UUID subject) {
        requireRule(policy);Objects.requireNonNull(subject,"subject");
        if(!"ARTIFACT".equals(subjectType))throw new IllegalArgumentException("Unsupported AI posture subject: "+subjectType);
        return new FindingIdentity(tenant,Scope.AI_POSTURE,hash(tenant+"|AI_POSTURE|"+policy+"|"+subjectType+"|"+subject),null,null,null,null,policy,subjectType,subject);
    }
    public static FindingIdentity exposure(UUID tenant,String correlation,UUID root) {
        requireRule(correlation);Objects.requireNonNull(root,"root cause");
        return new FindingIdentity(tenant,Scope.AI_EXPOSURE,hash(tenant+"|AI_EXPOSURE|"+correlation+"|"+root),null,null,null,null,correlation,"ARTIFACT",root);
    }
    /** A CBOM assessment identity already includes its cryptographic subject, rule and evidence scope. */
    public static FindingIdentity crypto(UUID tenant,UUID assessment) {
        Objects.requireNonNull(assessment,"crypto assessment");
        return new FindingIdentity(tenant,Scope.CRYPTO,"cbom:"+assessment,null,null,null,null,null,null,assessment);
    }
    private static void requireRule(String rule){if(rule==null || rule.isBlank())throw new IllegalArgumentException("Rule identity is required");}
    private static String hash(String value){try{return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));}catch(Exception error){throw new IllegalStateException(error);}}
}
