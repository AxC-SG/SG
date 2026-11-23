package com.prototype.vulnwatch.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.IdClass;
import jakarta.persistence.Table;
import java.io.Serializable;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;

/** A tenant override of the built-in exception policy for one finding kind and severity (tenant V83). */
@Entity
@Table(name = "finding_exception_policy")
@IdClass(FindingExceptionPolicyRow.Key.class)
public class FindingExceptionPolicyRow {

    @Id
    @Column(name = "tenant_id", nullable = false)
    private UUID tenantId;

    @Id
    @Column(name = "finding_kind", nullable = false, length = 24)
    private String findingKind;

    @Id
    @Column(nullable = false, length = 16)
    private String severity;

    @Column(name = "max_days", nullable = false)
    private int maxDays;

    @Column(name = "request_required", nullable = false)
    private boolean requestRequired;

    @Column(name = "distinct_approver", nullable = false)
    private boolean distinctApprover;

    @Column(name = "updated_by", nullable = false, length = 255)
    private String updatedBy = "system";

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt = Instant.now();

    public UUID getTenantId() { return tenantId; }
    public void setTenantId(UUID tenantId) { this.tenantId = tenantId; }
    public String getFindingKind() { return findingKind; }
    public void setFindingKind(String findingKind) { this.findingKind = findingKind; }
    public String getSeverity() { return severity; }
    public void setSeverity(String severity) { this.severity = severity; }
    public int getMaxDays() { return maxDays; }
    public void setMaxDays(int maxDays) { this.maxDays = maxDays; }
    public boolean isRequestRequired() { return requestRequired; }
    public void setRequestRequired(boolean requestRequired) { this.requestRequired = requestRequired; }
    public boolean isDistinctApprover() { return distinctApprover; }
    public void setDistinctApprover(boolean distinctApprover) { this.distinctApprover = distinctApprover; }
    public String getUpdatedBy() { return updatedBy; }
    public void setUpdatedBy(String updatedBy) { this.updatedBy = updatedBy; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }

    public static class Key implements Serializable {
        private UUID tenantId;
        private String findingKind;
        private String severity;

        public Key() { }

        public Key(UUID tenantId, String findingKind, String severity) {
            this.tenantId = tenantId;
            this.findingKind = findingKind;
            this.severity = severity;
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof Key key && Objects.equals(tenantId, key.tenantId)
                    && Objects.equals(findingKind, key.findingKind) && Objects.equals(severity, key.severity);
        }

        @Override
        public int hashCode() {
            return Objects.hash(tenantId, findingKind, severity);
        }
    }
}
