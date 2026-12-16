package com.prototype.vulnwatch.domain;

import jakarta.persistence.*;
import lombok.Data;
import java.time.Instant;
import java.util.UUID;

/** A version/advisory observation beneath one application/package workflow finding. */
@Entity @Table(name="finding_exposures", uniqueConstraints=@UniqueConstraint(columnNames={"tenant_id","finding_id","component_id","vulnerability_id"}))
@Data
public class FindingExposure {
    @Id private UUID id=UUID.randomUUID();
    @Column(name="tenant_id",nullable=false) private UUID tenantId;
    @ManyToOne(optional=false) @JoinColumn(name="finding_id") private Finding finding;
    @ManyToOne(optional=false) @JoinColumn(name="component_id") private InventoryComponent component;
    @ManyToOne(optional=false) @JoinColumn(name="vulnerability_id") private Vulnerability vulnerability;
    @Column(nullable=false) private String state="AFFECTED";
    private String severity;
    @Column(name="risk_score",nullable=false) private double riskScore;
    @Column(name="confidence_score",nullable=false) private double confidenceScore;
    @Column(name="risk_reasons",columnDefinition="text") private String riskReasons;
    @Column(columnDefinition="text") private String evidence;
    @Column(name="first_observed_at",nullable=false) private Instant firstObservedAt=Instant.now();
    @Column(name="last_observed_at",nullable=false) private Instant lastObservedAt=Instant.now();
    @Column(name="last_evaluated_at") private Instant lastEvaluatedAt;
}
