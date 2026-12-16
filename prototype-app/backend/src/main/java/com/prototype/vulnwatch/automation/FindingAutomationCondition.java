package com.prototype.vulnwatch.automation;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.Vulnerability;
import java.util.*;

/** A typed condition evaluator: policy values are never interpolated into SQL. */
public record FindingAutomationCondition(Field field, Operator operator, String value) {
    public enum Field { DESCRIPTION, SEVERITY, CVSS, EPSS, EXPLOIT_AVAILABLE, KEV, PATCH_AVAILABLE, ATTACK_VECTOR, ATTACK_COMPLEXITY, CVE_ID, SOURCE }
    public enum Operator { EQ, NE, GTE, LTE, CONTAINS }
    private static final ObjectMapper JSON=new ObjectMapper();
    public static boolean booleanField(Field field){return Set.of(Field.KEV,Field.EXPLOIT_AVAILABLE,Field.PATCH_AVAILABLE).contains(field);}
    public static String attackVector(String value) {
        if(value==null)return null;
        return switch(value.toUpperCase(Locale.ROOT)){case "N"->"NETWORK";case "A","ADJACENT_NETWORK"->"ADJACENT";case "L"->"LOCAL";case "P"->"PHYSICAL";default->value.toUpperCase(Locale.ROOT);};
    }
    public static String attackComplexity(String value) {
        if(value==null)return null;
        return switch(value.toUpperCase(Locale.ROOT)){case "L"->"LOW";case "M"->"MEDIUM";case "H"->"HIGH";default->value.toUpperCase(Locale.ROOT);};
    }
    public FindingAutomationCondition {
        if(field==null || operator==null || value==null || value.isBlank() || value.length()>200)throw new IllegalArgumentException("Complete each CVE condition");
        value=value.trim();
        boolean numeric=field==Field.CVSS || field==Field.EPSS;
        if(numeric) {
            if(!Set.of(Operator.EQ,Operator.NE,Operator.GTE,Operator.LTE).contains(operator))throw new IllegalArgumentException("Unsupported numeric operator");
            double number;try{number=Double.parseDouble(value);}catch(NumberFormatException e){throw new IllegalArgumentException("Condition must be numeric");}
            if(!Double.isFinite(number) || number<0 || number>(field==Field.CVSS?10:1))throw new IllegalArgumentException("Condition number is outside the supported range");
        } else if(booleanField(field)) {
            if(!Set.of(Operator.EQ,Operator.NE).contains(operator) || !Set.of("true","false").contains(value))throw new IllegalArgumentException("Availability and KEV conditions require true/false and equals/not equals");
        } else if(field==Field.ATTACK_VECTOR || field==Field.ATTACK_COMPLEXITY) {
            if(!Set.of(Operator.EQ,Operator.NE).contains(operator))throw new IllegalArgumentException("Attack metrics require equals/not equals");
            value=field==Field.ATTACK_VECTOR?attackVector(value):attackComplexity(value);
            if(!(field==Field.ATTACK_VECTOR?Set.of("NETWORK","ADJACENT","LOCAL","PHYSICAL"):Set.of("LOW","MEDIUM","HIGH")).contains(value))throw new IllegalArgumentException("Invalid attack metric value");
        } else if(!Set.of(Operator.EQ,Operator.NE,Operator.CONTAINS).contains(operator))throw new IllegalArgumentException("Unsupported text operator");
        if(field==Field.SEVERITY && !Set.of("CRITICAL","HIGH","MEDIUM","LOW","UNKNOWN").contains(value))throw new IllegalArgumentException("Invalid severity condition");
    }
    public static boolean exploitAvailable(Vulnerability vulnerability) {
        if(vulnerability.isInKev())return true;
        try {
            var references=JSON.readTree(vulnerability.getReferencesJson()==null?"[]":vulnerability.getReferencesJson());
            if(references.isArray())for(var reference:references)if(reference.path("tags").isArray())for(var tag:reference.path("tags"))
                if(tag.isTextual() && "exploit".equalsIgnoreCase(tag.asText()))return true;
        }catch(Exception ignored){ /* Malformed references provide no exploit evidence. */ }
        return false;
    }
    public boolean matches(Vulnerability vulnerability) {return matches(vulnerability,null);}
    public boolean matches(Vulnerability vulnerability,Boolean patchAvailable) {
        if(field==Field.CVSS || field==Field.EPSS) {
            Double actual=field==Field.CVSS?vulnerability.getCvssScore():vulnerability.getEpssScore();
            if(actual==null || !Double.isFinite(actual))return false;
            int comparison=Double.compare(actual,Double.parseDouble(value));
            return switch(operator){case EQ->comparison==0;case NE->comparison!=0;case GTE->comparison>=0;case LTE->comparison<=0;default->false;};
        }
        String actual=switch(field){
            case DESCRIPTION->vulnerability.getDescription();case CVE_ID->vulnerability.getExternalId();case SEVERITY->vulnerability.getSeverity();
            case KEV->Boolean.toString(vulnerability.isInKev());case EXPLOIT_AVAILABLE->Boolean.toString(exploitAvailable(vulnerability));
            case PATCH_AVAILABLE->patchAvailable==null?null:patchAvailable.toString();
            case ATTACK_VECTOR->attackVector(vulnerability.getAttackVector());case ATTACK_COMPLEXITY->attackComplexity(vulnerability.getAttackComplexity());
            case SOURCE->vulnerability.getSource()==null?null:vulnerability.getSource().name();default->null;
        };
        if(actual==null)return false;
        return switch(operator){case EQ->actual.equalsIgnoreCase(value);case NE->!actual.equalsIgnoreCase(value);case CONTAINS->actual.toLowerCase(Locale.ROOT).contains(value.toLowerCase(Locale.ROOT));default->false;};
    }
}
