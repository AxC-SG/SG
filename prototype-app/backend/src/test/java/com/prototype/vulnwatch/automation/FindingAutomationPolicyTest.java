package com.prototype.vulnwatch.automation;
import java.util.*;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
class FindingAutomationPolicyTest {
    FindingAutomationPolicy make(double confidence,List<String> severities,List<FindingAutomationPolicy.Trigger> triggers,Integer hours){return new FindingAutomationPolicy(" Test ",true,FindingAutomationPolicy.Mode.CREATE_FINDINGS,List.of(),List.of(" lib ","lib"),severities,confidence,triggers,hours);}
    @Test void rejectsInvalidEligibilityAndSchedules(){
        assertThrows(IllegalArgumentException.class,()->make(Double.NaN,List.of("HIGH"),List.of(FindingAutomationPolicy.Trigger.MANUAL),null));
        assertThrows(IllegalArgumentException.class,()->make(.9,List.of("BAD"),List.of(FindingAutomationPolicy.Trigger.MANUAL),null));
        assertThrows(IllegalArgumentException.class,()->make(.9,List.of("HIGH"),List.of(FindingAutomationPolicy.Trigger.SCHEDULE),0));
        assertThrows(IllegalArgumentException.class,()->make(.9,List.of("HIGH"),List.of(),null));
    }
    @Test void normalizesScopeAndDoesNotStoreClientScheduleWithoutTrigger(){var p=make(.9,List.of("HIGH","HIGH"),List.of(FindingAutomationPolicy.Trigger.MANUAL),24);assertEquals("Test",p.name());assertEquals(List.of("lib"),p.packageNames());assertEquals(List.of("HIGH"),p.severities());assertNull(p.scheduleHours());}
    @Test void conditionsAreTypedAndMissingScoresNeverMatch(){
        var v=new com.prototype.vulnwatch.domain.Vulnerability();v.setCvssScore(9.8);v.setEpssScore(null);v.setInKev(true);
        assertTrue(new FindingAutomationCondition(FindingAutomationCondition.Field.CVSS,FindingAutomationCondition.Operator.GTE,"9").matches(v));
        assertTrue(new FindingAutomationCondition(FindingAutomationCondition.Field.KEV,FindingAutomationCondition.Operator.EQ,"true").matches(v));
        assertFalse(new FindingAutomationCondition(FindingAutomationCondition.Field.EPSS,FindingAutomationCondition.Operator.NE,"0").matches(v));
        assertThrows(IllegalArgumentException.class,()->new FindingAutomationCondition(FindingAutomationCondition.Field.EPSS,FindingAutomationCondition.Operator.GTE,"2"));
        assertThrows(IllegalArgumentException.class,()->new FindingAutomationCondition(FindingAutomationCondition.Field.KEV,FindingAutomationCondition.Operator.GTE,"true"));
    }

    @Test void descriptionAndAvailabilityUseEvidenceAndMetricsNormalizeAliases(){
        var v=new com.prototype.vulnwatch.domain.Vulnerability();v.setDescription("A remote CODE execution issue");v.setEpssScore(.99);
        assertTrue(new FindingAutomationCondition(FindingAutomationCondition.Field.DESCRIPTION,FindingAutomationCondition.Operator.CONTAINS,"code execution").matches(v));
        var exploit=new FindingAutomationCondition(FindingAutomationCondition.Field.EXPLOIT_AVAILABLE,FindingAutomationCondition.Operator.EQ,"true");
        assertFalse(exploit.matches(v));v.setReferencesJson("[{\"tags\":[\"Exploit\"]}]");assertTrue(exploit.matches(v));
        v.setReferencesJson("invalid json");assertFalse(exploit.matches(v));v.setInKev(true);assertTrue(exploit.matches(v));
        var patch=new FindingAutomationCondition(FindingAutomationCondition.Field.PATCH_AVAILABLE,FindingAutomationCondition.Operator.EQ,"true");assertFalse(patch.matches(v));assertTrue(patch.matches(v,true));assertFalse(patch.matches(v,false));
        v.setAttackVector("A");v.setAttackComplexity("M");assertTrue(new FindingAutomationCondition(FindingAutomationCondition.Field.ATTACK_VECTOR,FindingAutomationCondition.Operator.EQ,"ADJACENT_NETWORK").matches(v));
        assertTrue(new FindingAutomationCondition(FindingAutomationCondition.Field.ATTACK_COMPLEXITY,FindingAutomationCondition.Operator.EQ,"MEDIUM").matches(v));
        v.setAttackVector(null);assertFalse(new FindingAutomationCondition(FindingAutomationCondition.Field.ATTACK_VECTOR,FindingAutomationCondition.Operator.NE,"NETWORK").matches(v));
        assertThrows(IllegalArgumentException.class,()->new FindingAutomationCondition(FindingAutomationCondition.Field.ATTACK_VECTOR,FindingAutomationCondition.Operator.EQ,"INVALID"));
    }

    @Test void ticketsNeedFindingCreation(){
        assertThrows(IllegalArgumentException.class,()->new FindingAutomationPolicy("p",true,FindingAutomationPolicy.Mode.INVESTIGATE_ONLY,List.of(),List.of(),List.of("HIGH"),.9,
            List.of(FindingAutomationPolicy.Trigger.MANUAL),null,List.of(FindingAutomationPolicy.Scope.SBOM_APPLICATIONS),List.of(),List.of(),List.of(),List.of(),com.prototype.vulnwatch.ticketing.TicketingSystem.JIRA));
    }
}
