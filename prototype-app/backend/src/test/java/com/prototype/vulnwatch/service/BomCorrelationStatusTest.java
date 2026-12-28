package com.prototype.vulnwatch.service;
import com.prototype.vulnwatch.domain.ApplicabilityState;
import java.util.List;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
class BomCorrelationStatusTest {
  final String purl="pkg:npm/abort-controller@3.0.0";
  @Test void noCheckpointIsNotEvaluated(){assertEquals("NOT_EVALUATED",BomCorrelationStatus.resolve(List.of(),null,purl));}
  @Test void completedZeroCandidateCheckIsNoMatch(){assertEquals("NO_MATCH",BomCorrelationStatus.resolve(List.of(),"NO_MATCH",purl));}
  @Test void legacyUnknownZeroCandidateCheckIsNoMatch(){assertEquals("NO_MATCH",BomCorrelationStatus.resolve(List.of(),"UNKNOWN",purl));}
  @Test void missingExactIdentityStaysUnknown(){assertEquals("UNKNOWN",BomCorrelationStatus.resolve(List.of(),"UNKNOWN",null));}
  @Test void inconclusiveAssessmentIsNotMaskedByRuledOutCandidate(){assertEquals("UNKNOWN",BomCorrelationStatus.resolve(List.of(ApplicabilityState.NOT_APPLICABLE,ApplicabilityState.UNKNOWN),"UNKNOWN",purl));}
  @Test void applicableCandidateTakesPrecedence(){assertEquals("APPLICABLE",BomCorrelationStatus.resolve(List.of(ApplicabilityState.APPLICABLE,ApplicabilityState.UNKNOWN),"UNKNOWN",purl));}
  @Test void reviewedSourceWrapperIsNotAnIndependentRegistryPackage(){assertEquals("NOT_APPLICABLE",BomCorrelationStatus.resolve(List.of(),"SOURCE_PACKAGE_RESOLVED","pkg:generic/example/integration@source"));}
  @Test void sourceReviewCannotOverrideInconclusiveAdvisoryEvidence(){assertEquals("UNKNOWN",BomCorrelationStatus.resolve(List.of(ApplicabilityState.UNKNOWN),"SOURCE_PACKAGE_RESOLVED",purl));}
  @Test void explicitRuledOutCandidatesRemainNotApplicable(){assertEquals("NOT_APPLICABLE",BomCorrelationStatus.resolve(List.of(ApplicabilityState.NOT_APPLICABLE),null,purl));}
}
