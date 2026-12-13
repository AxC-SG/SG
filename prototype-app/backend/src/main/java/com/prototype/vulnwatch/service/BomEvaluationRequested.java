package com.prototype.vulnwatch.service;
import com.prototype.vulnwatch.domain.Tenant;
import java.util.UUID;
/** Published inside ingestion's transaction, so durable work becomes visible only after commit. */
public record BomEvaluationRequested(Tenant tenant,UUID bomId) { }
