package com.prototype.vulnwatch.domain;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.UUID;

@Entity @Table(name="cbom_rule_configurations")
public class CbomRuleConfiguration {
    @Id @Column(name="tenant_id") private UUID tenantId;
    @Column(name="package_id",nullable=false,length=120) private String packageId="scoutgrid-baseline";
    @org.hibernate.annotations.JdbcTypeCode(org.hibernate.type.SqlTypes.JSON)
    @Column(name="parameters_json",nullable=false,columnDefinition="jsonb") private String parametersJson="{}";
    @Column(name="updated_by",nullable=false,length=255) private String updatedBy="system";
    @Column(name="updated_at",nullable=false) private Instant updatedAt=Instant.now();
    @org.hibernate.annotations.JdbcTypeCode(org.hibernate.type.SqlTypes.ARRAY)
    @Column(name="disabled_rule_ids",nullable=false,columnDefinition="text[]") private String[] disabledRuleIds=new String[0];
    @Version private long version;
    public UUID getTenantId(){return tenantId;} public void setTenantId(UUID v){tenantId=v;} public String getPackageId(){return packageId;} public void setPackageId(String v){packageId=v;}
    public String getParametersJson(){return parametersJson;} public void setParametersJson(String v){parametersJson=v;} public String getUpdatedBy(){return updatedBy;} public void setUpdatedBy(String v){updatedBy=v;}
    public String[] getDisabledRuleIds(){return disabledRuleIds==null?null:disabledRuleIds.clone();}
    public void setDisabledRuleIds(String[] v){disabledRuleIds=v==null?new String[0]:v.clone();}
    public Instant getUpdatedAt(){return updatedAt;} public void touch(){updatedAt=Instant.now();} public long getVersion(){return version;}
}
