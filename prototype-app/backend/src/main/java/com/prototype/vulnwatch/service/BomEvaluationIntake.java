package com.prototype.vulnwatch.service;
import org.springframework.context.event.EventListener;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
@Service
public class BomEvaluationIntake {
    private final BomEvaluationService evaluations;
    private final boolean enabled;
    @jakarta.persistence.PersistenceContext
    private jakarta.persistence.EntityManager entityManager;
    public BomEvaluationIntake(BomEvaluationService evaluations,@Value("${app.bom.evaluation.auto-on-ingest:true}") boolean enabled) {
        this.evaluations=evaluations;this.enabled=enabled;
    }
    @EventListener public void requested(BomEvaluationRequested event) {
        if(enabled) {
            // Publish a complete work snapshot, including unflushed document/contribution writes.
            if(org.springframework.transaction.support.TransactionSynchronizationManager.isActualTransactionActive()) entityManager.flush();
            evaluations.enqueue(event.tenant(),event.bomId(),"ALL","ingestion","INGESTION");
        }
    }
}
