package com.prototype.vulnwatch.service.cbom;

import com.prototype.vulnwatch.domain.Asset;
import com.prototype.vulnwatch.domain.BomIngestionRecord;
import com.prototype.vulnwatch.domain.CbomComponent;
import com.prototype.vulnwatch.domain.CbomFindingStatus;
import com.prototype.vulnwatch.domain.BomEvidenceState;
import com.prototype.vulnwatch.domain.CbomRiskFinding;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.repo.CbomComponentRepository;
import com.prototype.vulnwatch.repo.CbomRiskFindingRepository;
import java.io.IOException;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.springframework.stereotype.Service;

@Service
public class CbomIngestionService {

    private final CbomComponentParser parser;
    private final CbomRiskEngine riskEngine;
    private final CbomRiskScorer riskScorer;
    private final CbomPostureService postureService;
    private final CbomComponentRepository componentRepository;
    private final CbomRiskFindingRepository findingRepository;
    private final CbomFindingMirrorService findingMirror;
    private CbomSecretDetector secretDetector = new CbomSecretDetector();
    private CbomRelationshipExtractor relationshipExtractor;
    private com.prototype.vulnwatch.repo.CbomRelationshipRepository relationshipRepository;
    private com.prototype.vulnwatch.service.IngestionJobService ingestionJobService;
    private com.prototype.vulnwatch.service.FindingDeltaQueueService deltaQueue;
    private jakarta.persistence.EntityManager entityManager;
    private CbomOperationsMetrics metrics;
    private int maxComponents = DEFAULT_MAX_COMPONENTS;

    /** The per-document component cap ({@code app.cbom.max-components}). */
    public static final int DEFAULT_MAX_COMPONENTS = 100_000;
    /**
     * What the reader keeps of a document. Raise it when the reader starts to store something it discarded before.
     * 2: TLS groups and signature schemes, IKEv2 transforms.
     */
    public static final int EXTRACTOR_VERSION = 2;
    /** JDBC batch size for one document's component and finding writes. */
    static final int WRITE_BATCH_SIZE = 500;

    @jakarta.persistence.PersistenceContext
    public void setEntityManager(jakarta.persistence.EntityManager value) { this.entityManager = value; }

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setMetrics(CbomOperationsMetrics value) { this.metrics = value; }

    private PqcPolicyProfileService profiles;
    private CbomApplicationReadinessService readiness;

    /** Application PQC readiness is recomputed whenever an application's CBOM evidence changes. */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setReadiness(CbomApplicationReadinessService value) { this.readiness = value; }

    /**
     * Recomputes the application's PQC readiness inside the caller's transaction. Pending JPA writes are flushed
     * first because the readiness service reads through JDBC.
     */
    public void refreshReadiness(Tenant tenant, java.util.UUID assetId) {
        if (readiness == null || assetId == null) return;
        flushPending();
        readiness.recompute(tenant, assetId);
    }

    /** After an SBOM or AI-BOM of the asset changes: recomputed only for an application or an asset already tracked. */
    public void refreshSoftwareReadiness(Tenant tenant, java.util.UUID assetId) {
        if (readiness == null || assetId == null) return;
        flushPending();
        readiness.recomputeIfTracked(tenant, assetId);
    }

    private void flushPending() {
        if (entityManager == null) return;
        try {
            entityManager.flush();
        } catch (RuntimeException outsideTransaction) {
            // Nothing is pending outside a transaction.
        }
    }

    /** Findings are stamped with deadlines and replacements under the tenant's PQC policy profile. */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setProfiles(PqcPolicyProfileService value) { this.profiles = value; }

    @org.springframework.beans.factory.annotation.Value("${app.cbom.max-components:" + DEFAULT_MAX_COMPONENTS + "}")
    public void setMaxComponents(int value) {
        if (value < 1) throw new IllegalArgumentException("app.cbom.max-components must be positive");
        this.maxComponents = value;
    }

    /** Batches this session's inserts and updates; a no-op outside a JPA session (unit tests). */
    private void enableBatching() {
        if (entityManager == null) return;
        try {
            entityManager.unwrap(org.hibernate.Session.class).setJdbcBatchSize(WRITE_BATCH_SIZE);
        } catch (RuntimeException outsideTransaction) {
            // Without a bound session the writes simply run unbatched.
        }
    }

    /** Mirror changes are published as CBOM_DELTA in the ingest transaction instead of a tenant scan. */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setDeltaQueue(com.prototype.vulnwatch.service.FindingDeltaQueueService value) {
        this.deltaQueue = value;
    }

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setIngestionJobService(com.prototype.vulnwatch.service.IngestionJobService value) {
        this.ingestionJobService = value;
    }

    @org.springframework.beans.factory.annotation.Autowired
    public void setSecretDetector(CbomSecretDetector value) { this.secretDetector = value; }

    private com.prototype.vulnwatch.service.AuditEventService audit;
    private CbomRulePackageService rulePackages;

    /** Rules evaluate with the tenant's rule context; without the package service the packaged baseline applies. */
    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setRulePackages(CbomRulePackageService value) { this.rulePackages = value; }

    private CbomRuleLifecycleStore ruleLifecycle;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setRuleLifecycle(CbomRuleLifecycleStore value) { this.ruleLifecycle = value; }

    private CbomRiskEngine.RuleContext context(Tenant tenant) {
        if (ruleLifecycle != null) ruleLifecycle.lockRulesForEvaluation(tenant.getId());
        return rulePackages == null ? CbomRiskEngine.baseline() : rulePackages.context(tenant);
    }

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setAuditEventService(com.prototype.vulnwatch.service.AuditEventService value) { this.audit = value; }

    @org.springframework.beans.factory.annotation.Autowired
    public void setRelationshipSupport(CbomRelationshipExtractor extractor,
            com.prototype.vulnwatch.repo.CbomRelationshipRepository repository) {
        this.relationshipExtractor=extractor;this.relationshipRepository=repository;
    }

    public CbomIngestionService(
            CbomComponentParser parser,
            CbomRiskEngine riskEngine,
            CbomRiskScorer riskScorer,
            CbomPostureService postureService,
            CbomComponentRepository componentRepository,
            CbomRiskFindingRepository findingRepository,
            CbomFindingMirrorService findingMirror
    ) {
        this.parser = parser;
        this.riskEngine = riskEngine;
        this.riskScorer = riskScorer;
        this.postureService = postureService;
        this.componentRepository = componentRepository;
        this.findingRepository = findingRepository;
        this.findingMirror = findingMirror;
    }

    public void validateContent(byte[] content) throws IOException {
        secretDetector.rejectSecretBearing(content);
        if (parser.parse(content).isEmpty()) {
            throw new IOException("No CBOM cryptographic assets could be extracted from the submitted document");
        }
    }

    public CbomIngestionResult ingest(Tenant tenant, Asset asset, BomIngestionRecord sourceBom, byte[] content) throws IOException {
        return ingestPrepared(tenant, asset, sourceBom, prepare(content));
    }

    public PreparedContent prepare(byte[] content) throws IOException {
        CbomSecretDetector.ScanResult secrets = secretDetector.rejectSecretBearing(content);
        List<CbomParsedComponent> parsedComponents = parser.parse(content);
        if (parsedComponents.size() > maxComponents) {
            throw new CbomTooManyComponentsException(parsedComponents.size(), maxComponents);
        }
        var relationships = relationshipExtractor == null ? List.<CbomRelationshipExtractor.DeclaredRelationship>of()
                : relationshipExtractor.extract(content);
        return new PreparedContent(secrets, List.copyOf(parsedComponents), List.copyOf(relationships));
    }

    public CbomIngestionResult ingestPrepared(Tenant tenant, Asset asset, BomIngestionRecord sourceBom,
                                              PreparedContent content) {
        recordSecretWarnings(sourceBom, content.secrets());
        sourceBom.setCbomExtraction(EXTRACTOR_VERSION, Instant.now());
        List<CbomParsedComponent> parsedComponents = content.components();
        CbomRiskEngine.RuleContext ruleContext = context(tenant);
        List<java.util.UUID> touchedComponents = new java.util.ArrayList<>();
        List<CbomComponent> saved = new java.util.ArrayList<>();
        java.util.Map<String, CbomComponent> savedByRef = new java.util.HashMap<>();
        java.util.Map<CbomComponent, String> referencing = new java.util.LinkedHashMap<>();
        // One query preloads any rows a retried ingest already wrote; every write below is batched.
        java.util.Map<String, CbomComponent> existing = new java.util.HashMap<>();
        for (CbomComponent row : componentRepository.findByTenant_IdAndSourceBom_IdOrderByNameAsc(tenant.getId(), sourceBom.getId())) {
            existing.put(row.getComponentFingerprint(), row);
        }
        enableBatching();
        // A fingerprint repeated within the document updates one row, as the per-row lookup used to.
        java.util.Map<String, CbomComponent> byFingerprint = new java.util.LinkedHashMap<>();
        for (CbomParsedComponent parsed : parsedComponents) {
            CbomComponent component = byFingerprint.computeIfAbsent(parsed.componentFingerprint(),
                    fingerprint -> existing.getOrDefault(fingerprint, new CbomComponent()));
            applyParsed(component, tenant, asset, sourceBom, parsed);
            if (parsed.bomRef() != null) {
                savedByRef.put(parsed.bomRef(), component);
            }
            if (parsed.algorithmRefBomRef() != null) {
                referencing.put(component, parsed.algorithmRefBomRef());
            }
        }
        // Inside the ingest transaction saveAll persists or updates these same managed instances.
        saved.addAll(componentRepository.saveAll(byFingerprint.values()));
        // References resolve only after every component of the document has an id.
        for (java.util.Map.Entry<CbomComponent, String> entry : referencing.entrySet()) {
            entry.getKey().setAlgorithmRef(savedByRef.get(entry.getValue()));
        }
        List<com.prototype.vulnwatch.domain.CbomRelationship> edges =
                persistDeclaredRelationships(tenant,sourceBom,asset,content.relationships(),ruleContext.identity());
        // Classification follows the references, so the rules run once the whole graph is stored.
        int findingCount = evaluate(tenant, saved, CbomComponentGraph.of(saved, edges), ruleContext, touchedComponents);
        postureService.rollUp(tenant, asset, sourceBom);
        publishMirrorDeltas(tenant, touchedComponents.isEmpty() ? List.of() : findingRepository
                .findByTenant_IdAndComponent_IdIn(tenant.getId(), touchedComponents).stream()
                .map(CbomRiskFinding::getId).toList(), "cbom-ingest");
        if (ingestionJobService != null) {
            ingestionJobService.enqueueCbomAssessmentJob(tenant, sourceBom.getId(), "cbom-ingestion");
        }
        refreshReadiness(tenant, asset.getId());
        return new CbomIngestionResult(parsedComponents.size(), findingCount);
    }

    public record PreparedContent(CbomSecretDetector.ScanResult secrets, List<CbomParsedComponent> components,
                                  List<CbomRelationshipExtractor.DeclaredRelationship> relationships) { }

    private int evaluate(Tenant tenant, List<CbomComponent> components, CbomComponentGraph graph,
            CbomRiskEngine.RuleContext ruleContext, List<java.util.UUID> touched) {
        long started = System.nanoTime();
        enableBatching();
        java.util.Map<java.util.UUID, List<CbomRiskFinding>> stored = new java.util.HashMap<>();
        List<java.util.UUID> ids = components.stream().map(CbomComponent::getId).filter(java.util.Objects::nonNull).toList();
        if (!ids.isEmpty()) {
            for (CbomRiskFinding finding : findingRepository.findByTenant_IdAndComponent_IdIn(tenant.getId(), ids)) {
                stored.computeIfAbsent(finding.getComponent().getId(), key -> new java.util.ArrayList<>()).add(finding);
            }
        }
        int findings = 0;
        List<CbomRiskFinding> writes = new java.util.ArrayList<>();
        PqcPolicyProfileService.Profile profile = profiles == null ? null : profiles.effective(tenant);
        for (CbomComponent component : components) {
            CbomRiskEngine.Evaluation evaluation = riskEngine.evaluate(component, graph, ruleContext);
            boolean classified = CbomRiskEngine.classified(component.getAssetType());
            component.setQuantumClass(classified ? evaluation.classification().quantumClass().name() : null);
            component.setCryptoFunctionClass(classified && evaluation.classification().function() != null
                    ? evaluation.classification().function().name() : null);
            component.setRiskScore(riskScorer.scoreComponent(component, evaluation.findings()));
            component.touch();
            CbomDeadlineService.stamp(evaluation.findings(), evaluation.classification().function(), profile);
            reconcileFindings(tenant, component, evaluation.findings(),
                    stored.getOrDefault(component.getId(), List.of()), writes, evaluation.classification().conflicting(),
                    ruleContext.disabledRuleIds());
            touched.add(component.getId());
            findings += evaluation.findings().size();
        }
        componentRepository.saveAll(components);
        findingRepository.saveAll(writes);
        if (metrics != null) metrics.recordEvaluation(components.size(), System.nanoTime() - started);
        return findings;
    }

    private List<com.prototype.vulnwatch.domain.CbomRelationship> persistDeclaredRelationships(Tenant tenant,BomIngestionRecord sourceBom,Asset asset,
            List<CbomRelationshipExtractor.DeclaredRelationship> relationships,CbomAlgorithmIdentity identity){
        if(relationshipExtractor==null||relationshipRepository==null)return List.of();
        java.util.Map<String,CbomComponent> byRef=new java.util.HashMap<>();
        List<CbomComponent> active=componentRepository.findByTenant_IdAndSourceBom_IdAndActiveTrue(tenant.getId(),sourceBom.getId());
        for(CbomComponent component:active)if(component.getBomRef()!=null)byRef.put(component.getBomRef(),component);
        relationshipRepository.deleteBySourceBom_Id(sourceBom.getId());
        // Hibernate flushes inserts before deletes, so a re-ingest of the same document would insert its edges while
        // the old ones still exist; the removals are flushed first.
        if(entityManager!=null)entityManager.flush();
        java.util.List<com.prototype.vulnwatch.domain.CbomRelationship> declared=new java.util.ArrayList<>();
        // A document may state one edge twice (a protocol's cryptoRefArray and one of its cipher suites naming the same
        // algorithm); the edge is stored once, with the first statement as its evidence.
        java.util.Set<String> seen=new java.util.HashSet<>();
        for(var pair:relationships){CbomComponent source=byRef.get(pair.sourceRef()),target=byRef.get(pair.targetRef());
            if(source==null||target==null)continue;
            if(!seen.add(source.getId()+"|"+target.getId()+"|"+pair.relationshipType()))continue;
            declared.add(relationship(tenant,sourceBom,"COMPONENT",source.getId(),"COMPONENT",target.getId(),pair.relationshipType(),pair.evidenceSummary()));}
        // Application relationship: the owning asset uses every cryptographic asset its CBOM declares, except those the
        // CBOM shows only as something a library could provide.
        java.util.Set<String> assetRefs=new java.util.HashSet<>();
        for(CbomComponent component:byRef.values())if(component.getAssetType()!=com.prototype.vulnwatch.domain.CbomAssetType.LIBRARY)assetRefs.add(component.getBomRef());
        java.util.Set<String> capability=CbomRelationshipExtractor.capabilityOnly(assetRefs,
                CbomRelationshipExtractor.usedWhereProviderIs(byRef,relationships),relationships);
        java.util.Set<String> hybrids=new java.util.HashSet<>();
        for(String ref:assetRefs)if(CbomQuantumClassifier.classifyOwn(byRef.get(ref),identity).quantumClass()==com.prototype.vulnwatch.domain.CbomQuantumClass.HYBRID)hybrids.add(ref);
        CbomRelationshipExtractor.hybridParts(assetRefs,hybrids,relationships).forEach((part,hybrid)->{
            CbomComponent half=byRef.get(part),whole=byRef.get(hybrid);
            // A half found somewhere the hybrid is not found may be used there on its own.
            if(CbomSourceLocations.within(half.getSourceLocations(),whole.getSourceLocations()))
                declared.add(relationship(tenant,sourceBom,"COMPONENT",whole.getId(),"COMPONENT",half.getId(),
                        CbomRelationshipExtractor.HYBRID_PART,"The CBOM refers to this algorithm only as one half of the hybrid"));});
        if(asset!=null&&asset.getId()!=null)for(CbomComponent component:active){
            boolean unused=component.getBomRef()!=null&&capability.contains(component.getBomRef());
            declared.add(relationship(tenant,sourceBom,"ASSET",asset.getId(),"COMPONENT",component.getId(),
                    unused?CbomRelationshipExtractor.LIBRARY_CAPABILITY:CbomRelationshipExtractor.APPLICATION_USES,
                    unused?"A library in the application's CBOM provides this asset; the CBOM shows no use of it"
                            :"The application's CBOM declares this cryptographic asset"));}
        return relationshipRepository.saveAll(declared);
    }

    private static com.prototype.vulnwatch.domain.CbomRelationship relationship(Tenant tenant,BomIngestionRecord sourceBom,String sourceType,
            java.util.UUID sourceId,String targetType,java.util.UUID targetId,String type,String summary){
        var relationship=new com.prototype.vulnwatch.domain.CbomRelationship();relationship.setTenant(tenant);relationship.setSourceBom(sourceBom);
        relationship.setSourceType(sourceType);relationship.setSourceId(sourceId);relationship.setTargetType(targetType);relationship.setTargetId(targetId);
        relationship.setRelationshipType(type);relationship.setEvidenceKind("DECLARED");relationship.setEvidenceSummary(summary);return relationship;
    }

    /**
     * Re-runs the rules over an active CBOM's stored components without re-parsing the document,
     * for time-dependent rules (certificate and key expiry). Findings reconcile by fingerprint and
     * are published as CBOM_DELTA; the assessment is queued again. Callers own the transaction.
     */
    public int reevaluate(Tenant tenant, BomIngestionRecord sourceBom) {
        return reevaluateComponents(tenant, sourceBom, null);
    }

    /** Bounded evaluation entry point; a null scope preserves the legacy full-document call. */
    public int reevaluateComponents(Tenant tenant, BomIngestionRecord sourceBom, java.util.Collection<java.util.UUID> ids) {
        // The whole document is loaded so references outside the scope still classify the scoped components.
        List<CbomComponent> document = componentRepository.findByTenant_IdAndSourceBom_IdAndActiveTrue(tenant.getId(), sourceBom.getId());
        java.util.Set<java.util.UUID> scope = ids == null ? null : new java.util.HashSet<>(ids);
        List<CbomComponent> active = scope == null ? document
                : document.stream().filter(c -> scope.contains(c.getId())).toList();
        CbomComponentGraph graph = CbomComponentGraph.of(document, relationshipRepository == null ? List.of()
                : relationshipRepository.findComponentEdges(tenant.getId(), sourceBom.getId()));
        List<java.util.UUID> touched = new java.util.ArrayList<>();
        int findings = evaluate(tenant, active, graph, context(tenant), touched);
        if (!active.isEmpty() && active.get(0).getAsset() != null) postureService.rollUp(tenant, active.get(0).getAsset(), sourceBom);
        publishMirrorDeltas(tenant, touched.isEmpty() ? List.of() : findingRepository
                .findByTenant_IdAndComponent_IdIn(tenant.getId(), touched).stream().map(CbomRiskFinding::getId).toList(), "cbom-evidence-expiry");
        refreshReadiness(tenant, sourceBom.getAssetId());
        return findings;
    }

    /**
     * Retires a superseded or deleted CBOM document's components and withdraws the evidence
     * behind its findings.
     *
     * <p>Status and resolvedAt are deliberately untouched. A document going away is not the
     * risk being remediated, and flipping its findings to RESOLVED here would report a
     * still-weak algorithm as fixed. The next evaluation decides resolution.
     */
    public int deactivateBySourceBomId(java.util.UUID sourceBomId) {
        Instant now = Instant.now();
        List<CbomRiskFinding> reported = findingRepository.findBySourceBomId(sourceBomId);
        List<CbomRiskFinding> withdrawn = new java.util.ArrayList<>();
        for (CbomRiskFinding finding : reported) {
            if (finding.getEvidenceState() == BomEvidenceState.WITHDRAWN) {
                continue;
            }
            finding.setEvidenceState(BomEvidenceState.WITHDRAWN);
            finding.setWithdrawnAt(now);
            // lastSeenAt is left alone: withdrawal is not an observation.
            withdrawn.add(finding);
        }
        if (!withdrawn.isEmpty()) {
            findingRepository.saveAll(withdrawn);
        }
        int retired = componentRepository.softDeleteBySourceBomId(sourceBomId);
        if (!reported.isEmpty()) {
            publishMirrorDeltas(reported.get(0).getTenant(),
                    reported.stream().map(CbomRiskFinding::getId).toList(), "cbom-withdrawal");
        }
        return retired;
    }

    private void publishMirrorDeltas(Tenant tenant, List<java.util.UUID> cbomFindingIds, String sourceTag) {
        if (deltaQueue == null) {
            // Unit-test and minimal contexts without the queue keep the inline mirror.
            findingMirror.syncTenant(tenant);
            return;
        }
        deltaQueue.enqueueCbomDeltas(tenant.getId(), cbomFindingIds, sourceTag);
    }

    private void applyParsed(CbomComponent component, Tenant tenant, Asset asset, BomIngestionRecord sourceBom, CbomParsedComponent parsed) {
        component.setTenant(tenant);
        component.setAsset(asset);
        component.setSourceBom(sourceBom);
        component.setBomRef(parsed.bomRef());
        component.setComponentFingerprint(parsed.componentFingerprint());
        component.setName(parsed.name());
        component.setDescription(parsed.description());
        component.setAssetType(parsed.assetType());
        component.setComponentType(parsed.componentType());
        component.setPrimitive(parsed.primitive());
        component.setParameterSetIdentifier(parsed.parameterSetIdentifier());
        component.setKeySize(parsed.keySize());
        component.setCurve(parsed.curve());
        component.setMode(parsed.mode());
        component.setPadding(parsed.padding());
        component.setOid(parsed.oid());
        component.setCryptoFunctions(parsed.cryptoFunctions().toArray(new String[0]));
        component.setClassicalSecurityLevel(parsed.classicalSecurityLevel());
        component.setNistQuantumSecurityLevel(parsed.nistQuantumSecurityLevel());
        component.setAlgorithmFamily(parsed.algorithmFamily());
        component.setCertificateFormat(parsed.certificateFormat());
        component.setCipherSuites(parsed.cipherSuitesJson());
        component.setIkev2TransformTypes(parsed.ikev2TransformTypesJson());
        component.setSourceLocations(parsed.sourceLocations());
        component.setLibraryPurl(parsed.libraryPurl());
        component.setLibraryVersion(parsed.libraryVersion());
        component.setExecutionEnvironment(parsed.executionEnvironment());
        component.setImplementationPlatform(parsed.implementationPlatform());
        component.setCertificationLevels(parsed.certificationLevels().toArray(new String[0]));
        component.setMaterialId(parsed.materialId());
        component.setSerialNumber(parsed.serialNumber());
        component.setProtocolVersion(parsed.protocolVersion());
        component.setState(parsed.state());
        component.setFormat(parsed.format());
        component.setStorageLocation(parsed.storageLocation());
        component.setTransmission(parsed.transmission());
        component.setSensitivity(parsed.sensitivity());
        component.setUsedIn(parsed.usedIn());
        component.setNotBefore(parsed.notBefore());
        component.setNotAfter(parsed.notAfter());
        component.setIssuer(parsed.issuer());
        component.setSubject(parsed.subject());
        component.setActive(true);
    }

    private void reconcileFindings(Tenant tenant, CbomComponent component, List<CbomRiskFinding> evaluated,
            List<CbomRiskFinding> stored, List<CbomRiskFinding> writes, boolean conflicting, Set<String> rulesOff) {
        java.util.Map<String, CbomRiskFinding> byFingerprint = new java.util.HashMap<>();
        for (CbomRiskFinding finding : stored) byFingerprint.put(finding.getFindingFingerprint(), finding);
        Set<String> currentFingerprints = new HashSet<>();
        Instant now = Instant.now();
        for (CbomRiskFinding incoming : evaluated) {
            currentFingerprints.add(incoming.getFindingFingerprint());
            CbomRiskFinding persisted = byFingerprint.get(incoming.getFindingFingerprint());
            if (persisted == null) persisted = sameTransition(stored, incoming);
            // Switching a rule on again is not a new observation, so a finding a person closed stays closed.
            boolean switchedOn = persisted.getStatus() == CbomFindingStatus.RULE_OFF;
            if (switchedOn || persisted.getId() != null && persisted.getStatus() == CbomFindingStatus.RESOLVED) {
                persisted.setStatus(CbomFindingStatus.OPEN);
                persisted.setResolvedAt(null);
            }
            persisted.setTenant(tenant);
            persisted.setComponent(component);
            persisted.setRuleId(incoming.getRuleId());
            persisted.setRuleVersion(incoming.getRuleVersion());
            persisted.setRiskClass(incoming.getRiskClass());
            persisted.setSeverity(incoming.getSeverity());
            persisted.setTitle(incoming.getTitle());
            persisted.setDetail(incoming.getDetail());
            persisted.setEvidence(CbomSourceLocations.appendEvidence(incoming.getEvidence(), component.getSourceLocations()));
            persisted.setRecommendation(incoming.getRecommendation());
            persisted.setDueDate(incoming.getDueDate());
            persisted.setProfileId(incoming.getProfileId());
            persisted.setRecommendedReplacement(incoming.getRecommendedReplacement());
            persisted.setFindingFingerprint(incoming.getFindingFingerprint());
            if (!switchedOn) persisted.setLastSeenAt(now);
            // Reported again by a live document, so any earlier withdrawal is retracted.
            persisted.setEvidenceState(BomEvidenceState.SUPPORTED);
            persisted.setWithdrawnAt(null);
            writes.add(persisted);
        }

        for (CbomRiskFinding existing : stored) {
            boolean switchedOff = existing.getStatus() == CbomFindingStatus.RULE_OFF;
            if (currentFingerprints.contains(existing.getFindingFingerprint())
                    || !switchedOff && existing.getStatus() != CbomFindingStatus.OPEN) continue;
            if (rulesOff.contains(existing.getRuleId())) {
                if (switchedOff) continue;
                existing.setStatus(CbomFindingStatus.RULE_OFF);
                writes.add(existing);
            } else if (conflicting) {
                // Evidence that contradicts itself does not show that a risk was fixed, so its findings stay open.
                if (!switchedOff) continue;
                existing.setStatus(CbomFindingStatus.OPEN);
                writes.add(existing);
            } else {
                existing.setStatus(CbomFindingStatus.RESOLVED);
                existing.setResolvedAt(now);
                existing.setLastSeenAt(now);
                writes.add(existing);
            }
        }
    }

    /**
     * A protocol has one transition finding, whose evidence names one hybrid it offers as an example. When another
     * hybrid becomes the example, the finding a person may be working on continues instead of closing beside a new one.
     */
    private static CbomRiskFinding sameTransition(List<CbomRiskFinding> stored, CbomRiskFinding incoming) {
        if (!"CBOM-PQC-TRANSITION".equals(incoming.getRuleId())) return incoming;
        return stored.stream().filter(finding -> incoming.getRuleId().equals(finding.getRuleId())
                && (finding.getStatus() == CbomFindingStatus.OPEN || finding.getStatus() == CbomFindingStatus.RULE_OFF))
                .findFirst().orElse(incoming);
    }

    /** Warning-only heuristic detections are kept as an audit record: codes and pointers, never values. */
    private void recordSecretWarnings(BomIngestionRecord sourceBom, CbomSecretDetector.ScanResult secrets) {
        if (audit == null || secrets == null || secrets.warnings().isEmpty()) return;
        StringBuilder json = new StringBuilder("{\"mode\":\"WARN\",\"detections\":[");
        for (int index = 0; index < secrets.warnings().size(); index++) {
            CbomSecretDetector.Detection detection = secrets.warnings().get(index);
            if (index > 0) json.append(',');
            json.append("{\"code\":\"").append(detection.code()).append("\",\"jsonPointer\":")
                    .append(detection.jsonPointer() == null ? "null" : jsonString(detection.jsonPointer())).append('}');
        }
        json.append("]}");
        audit.record("cbom.secret_detection.warning", "bom", sourceBom.getId() == null ? null : sourceBom.getId().toString(), json.toString());
    }

    private static String jsonString(String value) {
        StringBuilder out = new StringBuilder("\"");
        for (char c : value.toCharArray()) {
            if (c == '"' || c == '\\') out.append('\\').append(c);
            else if (c < 0x20) out.append(String.format("\\u%04x", (int) c));
            else out.append(c);
        }
        return out.append('"').toString();
    }
}
