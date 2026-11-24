package com.prototype.vulnwatch.service;

import static com.prototype.vulnwatch.support.AuthRequest.authedGet;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.prototype.vulnwatch.aisecurity.service.AiGridApiService;
import com.prototype.vulnwatch.aisecurity.service.AiGridOwnerAssignmentService;
import com.prototype.vulnwatch.aisecurity.service.AiGridOwnershipService;
import com.prototype.vulnwatch.aisecurity.service.AiOwnershipReadService;
import com.prototype.vulnwatch.aisecurity.service.AiSecurityApiService;
import com.prototype.vulnwatch.config.TenantAuthenticationDetails;
import com.prototype.vulnwatch.domain.BomWorkflowStatus;
import com.prototype.vulnwatch.domain.FindingExceptionType;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.dto.CampaignDtos.CampaignCreateRequest;
import com.prototype.vulnwatch.dto.CampaignDtos.CampaignPreviewResponse;
import com.prototype.vulnwatch.dto.FindingSuppressionDecisionRequest;
import com.prototype.vulnwatch.dto.FindingSuppressionRequestCreate;
import com.prototype.vulnwatch.repo.FindingRepository;
import com.prototype.vulnwatch.security.tenantkey.TenantKeyRegistry;
import com.prototype.vulnwatch.service.CveNotificationService.NotificationPreview;
import com.prototype.vulnwatch.service.CveNotificationService.NotificationRecipient;
import com.prototype.vulnwatch.service.CveOwnershipCoverageService.CoverageBucket;
import com.prototype.vulnwatch.service.CveOwnershipCoverageService.CveOwnershipCoverage;
import com.prototype.vulnwatch.service.ownership.AiGridOwnershipProducer;
import com.prototype.vulnwatch.service.ownership.AiGridOwnershipProducer.PublishResult;
import com.prototype.vulnwatch.service.ownership.AiSubjectAdapter;
import com.prototype.vulnwatch.service.ownership.FindingSubjectAdapterRegistry;
import com.prototype.vulnwatch.service.ownership.FindingSubjectAdapterRegistry.Outcome;
import com.prototype.vulnwatch.service.ownership.InventorySubjectAdapter;
import com.prototype.vulnwatch.service.ownership.OwnershipAuthorityService.Domain;
import com.prototype.vulnwatch.service.ownership.OwnershipAuthorityService.State;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService;
import com.prototype.vulnwatch.service.ownership.OwnershipClaimService.ClaimRequest;
import com.prototype.vulnwatch.service.ownership.OwnershipCutoverService;
import com.prototype.vulnwatch.service.ownership.OwnershipCutoverService.Qualification;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter;
import com.prototype.vulnwatch.service.ownership.OwnershipReadAdapter.Consumer;
import com.prototype.vulnwatch.service.ownership.OwnershipResolutionService;
import com.prototype.vulnwatch.service.ownership.OwnershipSubjectService;
import com.prototype.vulnwatch.service.ownership.TeamNamespaceService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresControllerIntegrationTest;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.ticketing.TicketRoutingService.Batch;
import com.prototype.vulnwatch.ticketing.TicketRoutingService.Choice;
import com.prototype.vulnwatch.ticketing.TicketRoutingService.Preview;
import com.prototype.vulnwatch.ticketing.TicketingService;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.util.AopTestUtils;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.server.ResponseStatusException;

/**
 * Ownership Release 3 F7: the MVP section 17.3 end-to-end journeys that no earlier test proved whole, each against real
 * PostgreSQL through the production services (journeys 14, 15 with 17, 18, 19, 21 and 22). Journeys 4, 16, 17 and 20
 * are proved elsewhere; the scorecard names those tests. The campaigns, tickets and AI read waves are on for every
 * tenant here; journey 22 empties the AI wave at runtime to prove the consumer rollback.
 */
@PostgresControllerIntegrationTest
class Release3JourneysPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("release3_journeys");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
        registry.add("app.ownership.read-waves.campaigns", () -> "*");
        registry.add("app.ownership.read-waves.tickets", () -> "*");
        registry.add("app.ownership.read-waves.ai", () -> "*");
    }

    @Autowired private MockMvc mvc;
    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService migrations;
    @Autowired private TenantKeyRegistry keys;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private TeamNamespaceService teams;
    @Autowired private InventorySubjectAdapter inventory;
    @Autowired private OwnershipSubjectService subjects;
    @Autowired private OwnershipClaimService claims;
    @Autowired private OwnershipResolutionService resolution;
    @Autowired private OwnershipCutoverService cutover;
    @Autowired private OwnershipReadAdapter reads;
    @Autowired private FindingSubjectAdapterRegistry findingSubjects;
    @Autowired private AiSubjectAdapter aiSubjects;
    @Autowired private AiGridOwnershipProducer aiProducer;
    @Autowired private AiGridOwnerAssignmentService aiOwners;
    @Autowired private AiGridOwnershipService aiLegacyOwnership;
    @Autowired private AiSecurityApiService aiArtifacts;
    @Autowired private AiOwnershipReadService aiReads;
    @Autowired private AiGridApiService aiGrid;
    @Autowired private FindingSuppressionRequestService suppressionRequests;
    @Autowired private FindingRepository findings;
    @Autowired private CampaignLedger ledger;
    @Autowired private CveOwnershipCoverageService coverage;
    @Autowired private CveNotificationService notifications;
    @Autowired private CampaignService campaigns;
    @Autowired private TicketingService ticketing;

    private Tenant tenant;
    private UUID payments;
    private UUID platform;
    private UUID identity;
    private UUID vulnerability;
    private String cve;
    private final Map<UUID, UUID> componentOf = new HashMap<>();

    @BeforeEach
    void setUp() {
        String slug = "r3j-" + UUID.randomUUID().toString().substring(0, 8);
        Tenant created = tenantService.createTenant(slug, slug, "ENTERPRISE", null);
        migrations.provisionNewTenant(created);
        tenant = tenantService.resolveTenantUuid(created.getId());
        keys.provision(tenant.getId());
        authority("CORE", "CANONICAL");
        payments = teams.createTeam("Payments", null, "grp-payments", "admin").id();
        platform = teams.createTeam("Platform", null, "grp-platform", "admin").id();
        identity = teams.createTeam("Identity", null, "grp-identity", "admin").id();
        vulnerability = UUID.randomUUID();
        cve = "CVE-2026-" + (10000 + (int) (Math.random() * 89999));
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.vulnerabilities (id, external_id, source, title, severity, in_kev, created_at, updated_at)
                VALUES (?, ?, 'NVD', 'Journey fixture', 'HIGH', false, now(), now())""", vulnerability, cve));
        enter();
        tenantAdmin();
    }

    @AfterEach
    void clear() {
        SecurityContextHolder.clearContext();
        TenantContext.clear();
        TenantContext.runAsPlatform(() -> jdbc.update("DELETE FROM platform.ownership_domain_authority WHERE tenant_id = ?", tenant.getId()));
    }

    // ----- journey 14 ---------------------------------------------------------------------------------------------

    /**
     * Journey 14: an AI posture finding resolves to its PRIMARY artifact, an AI exposure finding to its AFFECTED system
     * (never its entry point), and a posture finding with two differently owned PRIMARY targets reads CONFLICT to the
     * AI readers, not UNOWNED. The runtime APIs stay HTTP 410.
     */
    @Test
    void journey14_aiFindingsResolveTheirIntendedTargetConflictOnDifferentlyOwnedPrimariesAndRuntimeIsGone() throws Exception {
        authority("AI_GRID", "CANONICAL");
        UUID paymentsAgent = aiArtifact("payments-agent");
        UUID platformAgent = aiArtifact("platform-agent");
        UUID system = aiSystem("journey14-system");
        registerAi();
        claims.recordClaim(serviceNow(artifactSubject(paymentsAgent), payments, "ai-pay"));
        claims.recordClaim(serviceNow(artifactSubject(platformAgent), platform, "ai-plat"));
        claims.recordClaim(serviceNow(systemSubject(system), identity, "ai-sys"));

        UUID posture = aiFinding("AI_POSTURE");
        subjectRow(posture, "ARTIFACT", paymentsAgent, "PRIMARY");
        UUID exposure = aiFinding("AI_EXPOSURE");
        subjectRow(exposure, "EXPOSURE_PATH", UUID.randomUUID(), "PRIMARY");
        subjectRow(exposure, "AI_SYSTEM", system, "AFFECTED");
        subjectRow(exposure, "ARTIFACT", paymentsAgent, "ENTRY_POINT");
        subjectRow(exposure, "ARTIFACT", platformAgent, "ROOT_CAUSE");
        UUID conflicted = aiFinding("AI_POSTURE");
        subjectRow(conflicted, "ARTIFACT", paymentsAgent, "PRIMARY");
        subjectRow(conflicted, "ARTIFACT", platformAgent, "PRIMARY");

        assertThat(findingSubjects.linkFindings(List.of(posture, exposure, conflicted))).isEqualTo(2);
        assertThat(subjectOf(posture)).isEqualTo(artifactSubject(paymentsAgent));
        assertThat(subjectOf(exposure)).as("the AFFECTED system, not the entry point or root cause").isEqualTo(systemSubject(system));
        assertThat(subjectOf(conflicted)).isNull();
        assertThat(findingSubjects.select(conflicted).outcome()).isEqualTo(Outcome.CONFLICT);

        Map<UUID, String> labels = aiReads.findingOwnerLabels(List.of(posture, exposure, conflicted));
        assertThat(labels).containsEntry(posture, "Payments").containsEntry(exposure, "Identity")
                .as("differently owned primary targets read CONFLICT, not UNOWNED").containsEntry(conflicted, "CONFLICT");
        assertThat(reads.forFindings(Consumer.AI, List.of(conflicted))).singleElement()
                .satisfies(s -> assertThat(s.ownershipStatus()).isEqualTo("CONFLICT"));

        // Runtime execution APIs are out of scope for this release: 410 before any tenant or entitlement work.
        UUID execution = UUID.randomUUID();
        mvc.perform(authedGet("/api/ai-security/executions")).andExpect(status().isGone());
        mvc.perform(authedGet("/api/ai-security/executions/{id}/timeline", execution)).andExpect(status().isGone());
        mvc.perform(authedGet("/api/ai-security/executions/{id}/relationships", execution)).andExpect(status().isGone());
        mvc.perform(authedGet("/api/ai-runtime-telemetry-readiness")).andExpect(status().isGone());
    }

    // ----- journeys 15 and 17 --------------------------------------------------------------------------------------

    /**
     * Journey 15 (and 17 for every type): a direct deferral, a requested-and-approved deferral, a direct false positive
     * and a requested accepted risk leave the finding's canonical subject and assignment untouched and record the owner
     * at decision (and at request). A later owner change moves the effective owner read of every one of them and
     * changes no exception state and no snapshot.
     */
    @Test
    void journey15_everyExceptionPathRetainsOwnershipAndRecordsTheOwnerAtDecision() {
        UUID host = ownedHost(payments);
        UUID subject = inventory.subjectForAsset(host).orElseThrow();
        UUID direct = vulnerabilityFinding(host, null);
        UUID requested = vulnerabilityFinding(host, null);
        UUID falsePositive = vulnerabilityFinding(host, null);
        UUID acceptedRisk = vulnerabilityFinding(host, null);
        List<UUID> all = List.of(direct, requested, falsePositive, acceptedRisk);
        UUID assignment = jdbc.queryForObject("SELECT id FROM ownership_assignment WHERE subject_id = ? AND team_id = ?", UUID.class, subject, payments);
        int claimsBefore = count("ownership_claim");
        int assignmentsBefore = count("ownership_assignment");
        Instant in30Days = Instant.now().plus(30, ChronoUnit.DAYS);

        suppressionRequests.suppressDirectly(direct, new FindingSuppressionRequestCreate("Patch window", null, in30Days, FindingExceptionType.DEFERRED));
        UUID deferral = suppressionRequests.create(requested, new FindingSuppressionRequestCreate("Vendor fix pending", null, in30Days,
                FindingExceptionType.DEFERRED)).id();
        suppressionRequests.decide(deferral, new FindingSuppressionDecisionRequest("APPROVE", "agreed"));
        suppressionRequests.suppressDirectly(falsePositive, new FindingSuppressionRequestCreate("Not reachable", null, null,
                FindingExceptionType.FALSE_POSITIVE));
        // An accepted risk without a compensating control is refused before anything is written.
        assertThatThrownBy(() -> suppressionRequests.create(acceptedRisk, new FindingSuppressionRequestCreate("Accept", null, in30Days,
                FindingExceptionType.ACCEPTED_RISK))).isInstanceOf(IllegalArgumentException.class);
        UUID risk = suppressionRequests.create(acceptedRisk, new FindingSuppressionRequestCreate("Accept", "WAF rule 42", in30Days,
                FindingExceptionType.ACCEPTED_RISK)).id();
        suppressionRequests.decide(risk, new FindingSuppressionDecisionRequest("APPROVE", "compensated"));
        enter();

        assertThat(exceptionStates(all)).containsExactly("SUPPRESSED|DEFERRED", "SUPPRESSED|DEFERRED", "SUPPRESSED|FALSE_POSITIVE",
                "SUPPRESSED|ACCEPTED_RISK");
        assertThat(jdbc.queryForObject("SELECT compensating_control FROM findings WHERE id = ?", String.class, acceptedRisk)).isEqualTo("WAF rule 42");
        for (UUID finding : all) {
            assertThat(subjectOf(finding)).as("the canonical subject is retained").isEqualTo(subject);
            assertThat(suppressedEvent(finding)).as("owner at decision").containsEntry("owner_team_id", payments)
                    .containsEntry("ownership_assignment_id", assignment);
            assertThat(ledger.ownerNow(finding).teamId()).isEqualTo(payments);
        }
        for (UUID request : List.of(deferral, risk)) {
            assertThat(requestSnapshot(request)).containsEntry("status", "APPROVED")
                    .containsEntry("owner_team_id_at_request", payments).containsEntry("owner_team_id_at_decision", payments)
                    .containsEntry("ownership_assignment_id_at_decision", assignment);
        }
        assertThat(count("ownership_claim")).as("an exception never writes ownership").isEqualTo(claimsBefore);
        assertThat(count("ownership_assignment")).isEqualTo(assignmentsBefore);
        assertThat(jdbc.queryForObject("SELECT team_id FROM ownership_assignment WHERE id = ?", UUID.class, assignment)).isEqualTo(payments);

        // Journey 17: the owner changes while every finding is excepted.
        List<Map<String, Object>> exceptionRows = exceptionRows(all);
        claims.recordClaim(new ClaimRequest(subject, identity, null, "MANUAL", "MANUAL", null, "manual:" + subject, "v1", "manual",
                Instant.now(), null, null, "Moved to Identity", "admin"));
        enter();
        for (UUID finding : all) {
            assertThat(ledger.ownerNow(finding).teamId()).as("the effective owner read moves").isEqualTo(identity);
            assertThat(suppressedEvent(finding)).as("the decision snapshot does not").containsEntry("owner_team_id", payments);
        }
        assertThat(exceptionRows(all)).as("no exception state changes").isEqualTo(exceptionRows);
        for (UUID request : List.of(deferral, risk)) {
            assertThat(requestSnapshot(request)).containsEntry("owner_team_id_at_decision", payments);
        }
    }

    // ----- journey 18 ---------------------------------------------------------------------------------------------

    /**
     * Journey 18: the AI exposure false positive, the CBOM (CRYPTO) deferral and the software BOM accepted risk each
     * apply their own type-specific gate first, and once applied keep the finding on its canonical target (AI system,
     * cryptographic occurrence, component occurrence) with that target's owner at decision.
     */
    @Test
    void journey18_aiAndBomExceptionWorkflowsKeepTheirCanonicalTargetsAndTypeSpecificGates() {
        authority("CLOUD_BOM", "CANONICAL");
        authority("AI_GRID", "CANONICAL");

        // AI: an exposure finding on a Payments-owned AI system.
        UUID system = aiSystem("journey18-system");
        UUID entry = aiArtifact("entry-agent");
        registerAi();
        claims.recordClaim(serviceNow(systemSubject(system), payments, "ai-sys-18"));
        UUID aiFinding = aiFinding("AI_EXPOSURE");
        UUID exposure = exposurePath(aiFinding, entry);
        subjectRow(aiFinding, "EXPOSURE_PATH", exposure, "PRIMARY");
        subjectRow(aiFinding, "AI_SYSTEM", system, "AFFECTED");
        subjectRow(aiFinding, "ARTIFACT", entry, "ENTRY_POINT");
        assertThat(findingSubjects.linkFindings(List.of(aiFinding))).isEqualTo(1);
        List<String> aiTargets = findingSubjectRows(aiFinding);

        jdbc.update("INSERT INTO finding_exception_policy (tenant_id, finding_kind, severity, max_days, request_required) VALUES (?, 'AI_EXPOSURE', 'UNKNOWN', 30, true)",
                tenant.getId());
        assertThatThrownBy(() -> aiGrid.dispositionExposure(tenant, exposure, "FALSE_POSITIVE", "analyst", "scanner misread"))
                .as("the AI_EXPOSURE policy row requires a request").isInstanceOf(ExceptionPolicyConflictException.class);
        enter();
        assertThat(exceptionStates(List.of(aiFinding))).containsExactly("OPEN|null");
        jdbc.update("DELETE FROM finding_exception_policy");
        aiGrid.dispositionExposure(tenant, exposure, "FALSE_POSITIVE", "analyst", "scanner misread");
        enter();
        assertThat(exceptionStates(List.of(aiFinding))).containsExactly("SUPPRESSED|FALSE_POSITIVE");
        assertThat(subjectOf(aiFinding)).isEqualTo(systemSubject(system));
        assertThat(findingSubjectRows(aiFinding)).as("the AI targets are untouched").isEqualTo(aiTargets);
        assertThat(suppressedEvent(aiFinding)).containsEntry("owner_team_id", payments);

        // CBOM: a CRYPTO finding on its cryptographic occurrence, owned by Platform.
        UUID cryptoHost = ownedHost(identity);
        UUID cbomComponent = cbomComponent(cryptoHost);
        UUID cbomOccurrence = subjects.register("COMPONENT_OCCURRENCE", "crypto:fp-" + cbomComponent, "asset:" + cryptoHost).id();
        jdbc.update("UPDATE cbom_components SET ownership_subject_id = ? WHERE id = ?", cbomOccurrence, cbomComponent);
        claims.recordClaim(serviceNow(cbomOccurrence, platform, "cbom-" + cbomComponent));
        UUID crypto = cryptoFinding(cryptoHost, cbomComponent, "HIGH");
        assertThat(findingSubjects.linkFindings(List.of(crypto))).isEqualTo(1);
        assertThat(subjectOf(crypto)).isEqualTo(cbomOccurrence);

        assertThatThrownBy(() -> suppressionRequests.suppressDirectly(crypto, new FindingSuppressionRequestCreate("Rotate later", null, null)))
                .isInstanceOfSatisfying(CryptoSuppressionPolicyException.class, ex -> assertThat(ex.getMessage()).contains("future expiry"));
        assertThatThrownBy(() -> suppressionRequests.suppressDirectly(crypto, new FindingSuppressionRequestCreate("Rotate later", null,
                Instant.now().plus(120, ChronoUnit.DAYS)))).as("HIGH CRYPTO maximum is 90 days").isInstanceOf(CryptoSuppressionPolicyException.class);
        enter();
        assertThat(exceptionStates(List.of(crypto))).containsExactly("OPEN|null");
        suppressionRequests.suppressDirectly(crypto, new FindingSuppressionRequestCreate("Rotate in the next window", null,
                Instant.now().plus(30, ChronoUnit.DAYS)));
        enter();
        assertThat(exceptionStates(List.of(crypto))).containsExactly("SUPPRESSED|DEFERRED");
        assertThat(subjectOf(crypto)).as("still the cryptographic occurrence, not the host").isEqualTo(cbomOccurrence);
        assertThat(suppressedEvent(crypto)).containsEntry("owner_team_id", platform);

        // Software BOM: a vulnerability on its component occurrence (v2), owned through the host by Payments.
        UUID bomHost = ownedHost(payments);
        UUID component = component(bomHost);
        subjects.registerOccurrences(100);
        UUID occurrence = jdbc.queryForObject("SELECT ownership_subject_id FROM inventory_components WHERE id = ?", UUID.class, component);
        UUID bomFinding = vulnerabilityFinding(bomHost, component);
        assertThat(subjectOf(bomFinding)).as("linked to its component occurrence (v2)").isEqualTo(occurrence);

        Instant in30Days = Instant.now().plus(30, ChronoUnit.DAYS);
        assertThatThrownBy(() -> suppressionRequests.suppressDirectly(bomFinding, new FindingSuppressionRequestCreate("Accept", null, in30Days,
                FindingExceptionType.ACCEPTED_RISK))).as("an accepted risk needs a compensating control").isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> suppressionRequests.suppressDirectly(bomFinding, new FindingSuppressionRequestCreate("Accept", "WAF", null,
                FindingExceptionType.ACCEPTED_RISK))).as("and a finite expiry").isInstanceOf(IllegalArgumentException.class);
        suppressionRequests.suppressDirectly(bomFinding, new FindingSuppressionRequestCreate("Accept", "WAF rule 7", in30Days,
                FindingExceptionType.ACCEPTED_RISK));
        enter();
        assertThat(exceptionStates(List.of(bomFinding))).containsExactly("SUPPRESSED|ACCEPTED_RISK");
        assertThat(subjectOf(bomFinding)).as("still the component occurrence").isEqualTo(occurrence);
        assertThat(suppressedEvent(bomFinding)).containsEntry("owner_team_id", payments);
        assertThat(BomWorkflowExceptionStatus.fromFindings(List.of(findings.findById(bomFinding).orElseThrow())))
                .as("the BOM workflow derives its status from the finding's exception type").isEqualTo(BomWorkflowStatus.ACCEPTED_RISK);
    }

    // ----- journey 19 ---------------------------------------------------------------------------------------------

    /**
     * Journey 19: one CVE on assets of three teams plus an unowned and a conflicted asset shows a bucket per team ID and
     * separate Unowned and Conflict buckets; reading it assigns no owner to anything, the CVE included.
     */
    @Test
    void journey19_oneCveShowsEveryTeamBucketPlusUnownedAndConflictWithoutOwningTheCve() {
        UUID paymentsA = ownedHost(payments);
        UUID paymentsB = ownedHost(payments);
        vulnerabilityFinding(paymentsA, null);
        vulnerabilityFinding(paymentsB, null);
        vulnerabilityFinding(ownedHost(platform), null);
        vulnerabilityFinding(ownedHost(identity), null);
        vulnerabilityFinding(host(), null);
        vulnerabilityFinding(conflictHost(), null);
        int subjectsBefore = count("ownership_subject");
        int claimsBefore = count("ownership_claim");
        int assignmentsBefore = count("ownership_assignment");

        CveOwnershipCoverage result = coverage.coverage(tenant, cve);

        assertThat(result.canonical()).isTrue();
        assertThat(result.buckets()).extracting(b -> b.bucket() + "|" + b.teamId() + "|" + b.openFindings())
                .containsExactlyInAnyOrder("TEAM|" + payments + "|2", "TEAM|" + platform + "|1", "TEAM|" + identity + "|1",
                        "UNOWNED|null|1", "CONFLICT|null|1");
        CoverageBucket paymentsBucket = result.buckets().stream().filter(b -> payments.equals(b.teamId())).findFirst().orElseThrow();
        assertThat(paymentsBucket.assets()).isEqualTo(2);

        assertThat(count("ownership_subject")).as("the CVE is not an ownership subject").isEqualTo(subjectsBefore);
        assertThat(count("ownership_claim")).isEqualTo(claimsBefore);
        assertThat(count("ownership_assignment")).isEqualTo(assignmentsBefore);
        assertThat(jdbc.queryForObject("SELECT count(*) FROM ownership_subject WHERE source_object_id IN (?, ?)", Integer.class,
                vulnerability.toString(), cve)).isZero();
        assertThat(jdbc.queryForObject("SELECT count(*) FROM findings WHERE vulnerability_id = ? AND (owner_group IS NOT NULL OR assignee_principal_id IS NOT NULL)",
                Integer.class, vulnerability)).isZero();
    }

    // ----- journey 21 ---------------------------------------------------------------------------------------------

    /**
     * Journey 21: the CVE notification preview, campaign launch and mixed-team ticket preview group the same findings by
     * the same stable team IDs (also across a team rename) and leave an existing false positive exactly as decided.
     */
    @Test
    void journey21_notificationCampaignAndTicketPreviewsUseStableIdsAndPreserveExceptionDecisions() {
        UUID paymentsOpen = vulnerabilityFinding(ownedHost(payments), true);
        UUID paymentsFalsePositive = vulnerabilityFinding(ownedHost(payments), true);
        UUID identityOpen = vulnerabilityFinding(ownedHost(identity), true);
        UUID unowned = vulnerabilityFinding(host(), true);
        UUID conflict = vulnerabilityFinding(conflictHost(), true);
        suppressionRequests.suppressDirectly(paymentsFalsePositive, new FindingSuppressionRequestCreate("Not reachable", null, null,
                FindingExceptionType.FALSE_POSITIVE));
        enter();
        Map<String, Object> decided = exceptionRows(List.of(paymentsFalsePositive)).get(0);
        int eventsBefore = count("finding_events WHERE finding_id = '" + paymentsFalsePositive + "'");

        NotificationPreview notification = notifications.preview(tenant, cve);
        assertThat(notification.recipients()).extracting(r -> r.teamId() + "|" + r.openFindings())
                .containsExactlyInAnyOrder(payments + "|1", identity + "|1");
        assertThat(notification.excludedUnowned()).isEqualTo(1);
        assertThat(notification.excludedConflict()).isEqualTo(1);

        teams.renameTeam(payments, "Payments Engineering", teams.team(payments).orElseThrow().version(), "admin");
        enter();
        NotificationPreview renamed = notifications.preview(tenant, cve);
        assertThat(renamed.recipients()).extracting(NotificationRecipient::teamId).containsExactlyInAnyOrderElementsOf(
                notification.recipients().stream().map(NotificationRecipient::teamId).toList());
        assertThat(renamed.recipients()).filteredOn(r -> payments.equals(r.teamId())).singleElement()
                .satisfies(r -> assertThat(r.teamName()).isEqualTo("Payments Engineering"));

        CampaignCreateRequest campaignRequest = new CampaignCreateRequest("Journey 21", null, List.of(cve), null,
                Instant.now().plusSeconds(86_400), null, null, false, List.of(), List.of(), null, null, null);
        CampaignPreviewResponse campaignPreview = campaigns.preview(tenant, campaignRequest);
        assertThat(campaignPreview.excluded()).as("excluded under its exception type").containsEntry("FALSE_POSITIVE", 1L);
        UUID campaign = campaigns.create(tenant, campaignRequest, "analyst").summary().id();
        enter();
        assertThat(jdbc.queryForList("SELECT finding_id || '|' || ownership_status_at_add || '|' || coalesce(owner_team_id_at_add::text, 'null')"
                + " FROM campaign_findings WHERE campaign_id = ?", String.class, campaign)).containsExactlyInAnyOrder(
                paymentsOpen + "|OWNED|" + payments, identityOpen + "|OWNED|" + identity, unowned + "|UNOWNED|null", conflict + "|CONFLICT|null");

        Preview tickets = ticketing.previewForCve(tenant, cve, components(paymentsOpen, paymentsFalsePositive, identityOpen, unowned, conflict),
                Choice.none());
        enter();
        assertThat(tickets.canonical()).isTrue();
        assertThat(tickets.batches()).filteredOn(b -> "TEAM".equals(b.bucket()))
                .extracting(b -> b.teamId() + "|" + b.assignmentGroup() + "|" + b.findingIds().stream().sorted().toList())
                .containsExactlyInAnyOrder(payments + "|grp-payments|" + List.of(paymentsOpen, paymentsFalsePositive).stream().sorted().toList(),
                        identity + "|grp-identity|" + List.of(identityOpen));
        assertThat(tickets.unroutable()).extracting(u -> u.findingId() + "|" + u.bucket())
                .containsExactlyInAnyOrder(unowned + "|UNOWNED", conflict + "|CONFLICT");
        Preview again = ticketing.previewForCve(tenant, cve, components(paymentsOpen, paymentsFalsePositive, identityOpen, unowned, conflict),
                Choice.none());
        enter();
        assertThat(again.batches()).as("the same findings and teams give the same plan").isEqualTo(tickets.batches());
        List<UUID> teamIds = new ArrayList<>(tickets.batches().stream().map(Batch::teamId).toList());
        assertThat(teamIds).containsExactlyInAnyOrder(payments, identity);

        assertThat(exceptionRows(List.of(paymentsFalsePositive)).get(0)).as("the false positive is exactly as decided").isEqualTo(decided);
        assertThat(count("finding_events WHERE finding_id = '" + paymentsFalsePositive + "'")).isEqualTo(eventsBefore);
        assertThat(exceptionStates(List.of(paymentsOpen, identityOpen, unowned, conflict))).containsOnly("OPEN|null");
    }

    // ----- journey 22 ---------------------------------------------------------------------------------------------

    /**
     * Journey 22 for AI_GRID: before the switch only the legacy AI owner writer is effective (producer claims are
     * evidence); after a qualified switch only the canonical writer is; emptying the AI read wave rolls the readers back
     * to the legacy shape without discarding a claim or an assignment, and refilling it restores the canonical read.
     */
    @Test
    void journey22_aiGridSwitchKeepsOneWriterAndTheAiReadWaveRollsBackWithoutDiscardingClaims() {
        UUID run = UUID.randomUUID();
        UUID artifact = taggedArtifact("{\"tags\":{\"owner\":\"Payments\"}}", run);
        UUID finding = aiFinding("AI_POSTURE");
        subjectRow(finding, "ARTIFACT", artifact, "PRIMARY");

        // LEGACY: the legacy writer writes the owner text; the producer publishes nothing.
        aiOwners.putOwner(tenant, artifact, "Payments Legacy", null, "legacy confirm", null, "admin");
        enter();
        assertThat(legacyOwner(artifact)).isEqualTo("Payments Legacy");
        assertThat(aiProducer.publish(run)).isEqualTo(new PublishResult(0, 0, 0));
        assertThat(count("ownership_claim")).isZero();

        // DARK: the producer's claim is evidence only, so the legacy writer is still the one effective writer.
        cutover.transition(Domain.AI_GRID, State.DARK, null, "admin");
        enter();
        aiSubjects.registerArtifacts(100);
        UUID subject = artifactSubject(artifact);
        assertThat(aiProducer.publish(run).claims()).isEqualTo(1);
        resolution.resolveSubject(subject, "test");
        assertThat(assignedTeam(subject)).as("AI_GRID claims are paused before the switch").isNull();
        aiOwners.putOwner(tenant, artifact, "Payments Dark", null, "still legacy", null, "admin");
        enter();
        assertThat(legacyOwner(artifact)).isEqualTo("Payments Dark");

        // The qualified switch.
        findingSubjects.linkAiBatch(100);
        Qualification ready = cutover.qualify(Domain.AI_GRID);
        assertThat(ready.passed()).as(String.valueOf(ready.blockers())).isTrue();
        cutover.transition(Domain.AI_GRID, State.CANONICAL, ready.reportHash(), "approver");
        enter();
        resolution.resolveSubject(subject, "test");
        assertThat(assignedTeam(subject)).as("the canonical writer is now effective").isEqualTo(payments);
        int historyAfterSwitch = count("ai_grid_owner_history");

        // CANONICAL: the legacy writers write nothing; the legacy-shaped request is refused.
        aiLegacyOwnership.confirm(tenant, artifact, "Somebody Else", "admin", "legacy call");
        enter();
        assertThatThrownBy(() -> aiOwners.putOwner(tenant, artifact, "Somebody Else", null, "legacy body", null, "admin"))
                .isInstanceOfSatisfying(ResponseStatusException.class, ex -> assertThat(ex.getStatusCode().value()).isEqualTo(400));
        enter();
        assertThat(legacyOwner(artifact)).isEqualTo("Payments Dark");
        assertThat(count("ai_grid_owner_history")).isEqualTo(historyAfterSwitch);

        var canonicalRead = aiArtifacts.artifact(tenant, artifact).ownership();
        enter();
        assertThat(canonicalRead.authorityState()).isEqualTo("CANONICAL");
        assertThat(canonicalRead.ownerTeamId()).isEqualTo(payments);
        assertThat(aiReads.findingOwnerLabels(List.of(finding))).containsEntry(finding, "Payments");
        List<Map<String, Object>> claimsBeforeRollback = jdbc.queryForList("SELECT id, team_id, status FROM ownership_claim ORDER BY id");

        // Consumer rollback: app.ownership.read-waves.ai emptied (a configuration change and restart, simulated here).
        Map<Consumer, Set<String>> waves = readWaves();
        try {
            Map<Consumer, Set<String>> rolledBack = new EnumMap<>(waves);
            rolledBack.put(Consumer.AI, Set.of());
            setReadWaves(rolledBack);

            var legacyRead = aiArtifacts.artifact(tenant, artifact).ownership();
            enter();
            assertThat(legacyRead).isEqualTo(new AiSecurityApiService.OwnershipEnvelope("LEGACY_PENDING_MIGRATION", "AI_GRID", null, null, null));
            assertThat(aiReads.findingOwnerLabels(List.of(finding))).as("readers keep the legacy owner_group").isEmpty();
            assertThat(jdbc.queryForList("SELECT id, team_id, status FROM ownership_claim ORDER BY id"))
                    .as("no canonical claim is discarded").isEqualTo(claimsBeforeRollback);
            assertThat(assignedTeam(subject)).isEqualTo(payments);
            // The domain switch stays in force: the legacy writer is still off while the readers are rolled back.
            aiLegacyOwnership.confirm(tenant, artifact, "Somebody Else", "admin", "legacy call during rollback");
            enter();
            assertThat(legacyOwner(artifact)).isEqualTo("Payments Dark");
            assertThat(cutover.qualify(Domain.AI_GRID).state()).isEqualTo("CANONICAL");
            enter();
        } finally {
            setReadWaves(waves);
        }

        // Refilling the wave restores the canonical read from the same claims, with no resync.
        var restored = aiArtifacts.artifact(tenant, artifact).ownership();
        enter();
        assertThat(restored.authorityState()).isEqualTo("CANONICAL");
        assertThat(restored.ownerTeamId()).isEqualTo(payments);
        assertThatThrownBy(() -> cutover.transition(Domain.AI_GRID, State.LEGACY, null, "admin"))
                .as("authority rollback is closed after acceptance").isInstanceOf(ResponseStatusException.class);
    }

    // ----- helpers ------------------------------------------------------------------------------------------------

    // Reflection returns Object; the field is declared Map<Consumer, Set<String>> in OwnershipReadAdapter.
    @SuppressWarnings("unchecked")
    private Map<Consumer, Set<String>> readWaves() {
        return (Map<Consumer, Set<String>>) ReflectionTestUtils.getField((Object) AopTestUtils.getUltimateTargetObject(reads), "readWaves");
    }

    private void setReadWaves(Map<Consumer, Set<String>> waves) {
        ReflectionTestUtils.setField((Object) AopTestUtils.getUltimateTargetObject(reads), "readWaves", Map.copyOf(waves));
    }

    /** A direct-membership tenant administrator of the journey tenant, as the suppression services require. */
    private void tenantAdmin() {
        UsernamePasswordAuthenticationToken token = new UsernamePasswordAuthenticationToken("admin-1", "n/a",
                List.of(new SimpleGrantedAuthority("ROLE_TENANT_ADMIN")));
        token.setDetails(new TenantAuthenticationDetails(tenant.getId(), tenant.getName(), "admin-1", "admin@example.test", "Admin",
                Set.of("TENANT_ADMIN"), TenantAccessMode.TENANT_MEMBERSHIP, null, null));
        SecurityContextHolder.getContext().setAuthentication(token);
    }

    private UUID host() {
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO assets (id, business_criticality, created_at, identifier, name, state, type) VALUES (?, 'HIGH', now(), ?, ?, 'ACTIVE', 'HOST')",
                id, "host-" + id, "host-" + id.toString().substring(0, 8));
        inventory.subjectForAsset(id).orElseThrow();
        return id;
    }

    private UUID ownedHost(UUID team) {
        UUID id = host();
        claims.recordClaim(serviceNow(inventory.subjectForAsset(id).orElseThrow(), team, "ci-" + id));
        return id;
    }

    private UUID conflictHost() {
        UUID id = ownedHost(payments);
        claims.recordClaim(serviceNow(inventory.subjectForAsset(id).orElseThrow(), identity, "other-" + id));
        return id;
    }

    private UUID component(UUID asset) {
        UUID upload = UUID.randomUUID();
        jdbc.update("INSERT INTO sbom_uploads (id, asset_id, format, status, original_filename, uploaded_at) VALUES (?, ?, 'CYCLONEDX', 'SUCCESS', 'b.json', now())",
                upload, asset);
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO inventory_components (id, component_status, ecosystem, ingested_at, last_observed_at, package_name, purl, version, asset_id, sbom_upload_id)
                VALUES (?, 'ACTIVE', 'npm', now(), now(), 'lodash', 'pkg:npm/lodash@1.0.0', '1.0.0', ?, ?)""", id, asset, upload);
        return id;
    }

    /** An OPEN VULNERABILITY finding of the journey CVE, linked to its canonical subject; optionally on a new component. */
    private UUID vulnerabilityFinding(UUID asset, boolean onComponent) {
        return vulnerabilityFinding(asset, onComponent ? component(asset) : null);
    }

    private UUID vulnerabilityFinding(UUID asset, UUID component) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by, risk_score, confidence_score,
                    status, finding_kind, vulnerability_id, asset_id, component_id)
                VALUES (?, ?, now(), now(), 'AUTOMATIC', ?, 'CPE', 7.0, 0.9, 'OPEN', 'VULNERABILITY', ?, ?, ?)""",
                id, tenant.getId(), "J-" + id.toString().substring(0, 8), vulnerability, asset, component);
        if (component != null) componentOf.put(id, component);
        findingSubjects.subjectForFinding(id);
        return id;
    }

    private List<String> components(UUID... findingIds) {
        List<String> ids = new ArrayList<>();
        for (UUID f : findingIds) ids.add(componentOf.get(f).toString());
        return ids;
    }

    private UUID cbomComponent(UUID asset) {
        UUID record = UUID.randomUUID();
        jdbc.update("INSERT INTO bom_ingestion_records (id, bom_type) VALUES (?, 'CBOM')", record);
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO cbom_components (id, source_bom_id, component_fingerprint, name, asset_type, asset_id)
                VALUES (?, ?, ?, 'TLS key', 'KEY', ?)""", id, record, "fp-" + id, asset);
        return id;
    }

    private UUID cryptoFinding(UUID asset, UUID cbomComponent, String severity) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by, risk_score, confidence_score, status,
                    finding_kind, asset_id, severity_override, evidence)
                VALUES (?, ?, now(), now(), 'AUTOMATIC', ?, 'CBOM_RULE', 5.0, 1.0, 'OPEN', 'CRYPTO', ?, ?, ?::jsonb)""",
                id, tenant.getId(), "C-" + id.toString().substring(0, 8), asset, severity, "{\"cbomComponentId\":\"" + cbomComponent + "\"}");
        return id;
    }

    private void registerAi() {
        aiSubjects.registerArtifacts(1000);
        aiSubjects.registerSystems(1000);
    }

    private UUID aiArtifact(String name) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO ai_security_artifacts (id, provider, provider_resource_id, artifact_type, native_kind, name, account_id, region,
                    first_observed_at, last_observed_at)
                VALUES (?, 'AWS', ?, 'AGENT', 'bedrock-agent', ?, '111111111111', 'us-east-1', now(), now())""", id, "arn:" + id, name);
        return id;
    }

    private UUID taggedArtifact(String attributes, UUID run) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO ai_security_artifacts (id, provider, provider_resource_id, artifact_type, native_kind, name, account_id, region,
                    first_observed_at, last_observed_at, attributes_json)
                VALUES (?, 'AWS', ?, 'AGENT', 'bedrock-agent', ?, '111111111111', 'us-east-1', now(), now(), ?::jsonb)""",
                id, "arn:" + id, "agent-" + id.toString().substring(0, 6), attributes);
        jdbc.update("INSERT INTO ai_security_artifact_sources (id, artifact_id, scope_key, run_id, observed_at, evidence_hash) VALUES (?, ?, 'scope', ?, now(), 'hash')",
                UUID.randomUUID(), id, run);
        return id;
    }

    private UUID aiSystem(String stableKey) {
        UUID id = UUID.randomUUID();
        jdbc.update("INSERT INTO ai_grid_systems (id, stable_key, name, current_revision) VALUES (?, ?, ?, 1)", id, stableKey + "-" + id, stableKey);
        return id;
    }

    private UUID aiFinding(String kind) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO findings (id, tenant_id, created_at, updated_at, creation_source, display_id, matched_by, risk_score, confidence_score, status,
                    finding_kind, fingerprint, title)
                VALUES (?, ?, now(), now(), 'AI_SECURITY', ?, 'AI_GRID', 5.0, 1.0, 'OPEN', ?, ?, 'AI journey finding')""",
                id, tenant.getId(), "A-" + id.toString().substring(0, 8), kind, String.format("%064x", Math.abs(id.hashCode())));
        return id;
    }

    private UUID exposurePath(UUID finding, UUID rootCause) {
        UUID id = UUID.randomUUID();
        jdbc.update("""
                INSERT INTO ai_grid_exposure_paths
                    (id, tenant_id, fingerprint, correlation_id, correlation_version, root_cause_artifact_id, canonical_path_signature, state, status,
                     severity, title, impact, root_cause, breakpoint, confidence_method, confidence_method_version, confidence, first_observed_at,
                     last_observed_at, last_complete_run_id, finding_id)
                VALUES (?, ?, ?, 'R2_TEST', '1.0.0', ?, ?, 'VALIDATED_EXPOSURE', 'OPEN', 'HIGH', 'Exposure', 'impact', 'cause', 'breakpoint',
                        'TEST', '1.0.0', 0.9, now(), now(), ?, ?)""",
                id, tenant.getId(), String.format("%064x", Math.abs(id.hashCode())), rootCause, String.format("%064x", Math.abs(id.hashCode())),
                UUID.randomUUID(), finding);
        return id;
    }

    private void subjectRow(UUID finding, String type, UUID subjectId, String role) {
        jdbc.update("INSERT INTO finding_subjects (id, tenant_id, finding_id, subject_type, subject_id, subject_role) VALUES (?, ?, ?, ?, ?, ?)",
                UUID.randomUUID(), tenant.getId(), finding, type, subjectId, role);
    }

    private List<String> findingSubjectRows(UUID finding) {
        return jdbc.queryForList("SELECT subject_type || '|' || subject_id || '|' || subject_role FROM finding_subjects WHERE finding_id = ? ORDER BY 1",
                String.class, finding);
    }

    private UUID artifactSubject(UUID artifact) {
        return jdbc.queryForObject("SELECT ownership_subject_id FROM ai_security_artifacts WHERE id = ?", UUID.class, artifact);
    }

    private UUID systemSubject(UUID system) {
        return jdbc.queryForObject("SELECT ownership_subject_id FROM ai_grid_systems WHERE id = ?", UUID.class, system);
    }

    private String legacyOwner(UUID artifact) {
        return jdbc.queryForObject("SELECT owner_name FROM ai_security_artifacts WHERE id = ?", String.class, artifact);
    }

    private UUID assignedTeam(UUID subject) {
        return jdbc.query("SELECT team_id FROM ownership_assignment WHERE subject_id = ?", rs -> rs.next() ? rs.getObject(1, UUID.class) : null, subject);
    }

    private UUID subjectOf(UUID finding) {
        return jdbc.queryForObject("SELECT ownership_subject_id FROM findings WHERE id = ?", UUID.class, finding);
    }

    private Map<String, Object> suppressedEvent(UUID finding) {
        return jdbc.queryForMap("SELECT owner_team_id, ownership_assignment_id FROM finding_events WHERE finding_id = ? AND event_type = 'SUPPRESSED'"
                + " ORDER BY created_at DESC LIMIT 1", finding);
    }

    private Map<String, Object> requestSnapshot(UUID request) {
        return jdbc.queryForMap("SELECT status, owner_team_id_at_request, owner_team_id_at_decision, ownership_assignment_id_at_decision"
                + " FROM finding_suppression_requests WHERE id = ?", request);
    }

    private List<String> exceptionStates(List<UUID> ids) {
        return ids.stream().map(id -> jdbc.queryForObject("SELECT status || '|' || coalesce(exception_type, 'null') FROM findings WHERE id = ?",
                String.class, id)).collect(Collectors.toList());
    }

    private List<Map<String, Object>> exceptionRows(List<UUID> ids) {
        return ids.stream().map(id -> jdbc.queryForMap("SELECT status, exception_type, suppression_reason, suppressed_until, compensating_control"
                + " FROM findings WHERE id = ?", id)).collect(Collectors.toList());
    }

    private int count(String tableAndWhere) {
        return jdbc.queryForObject("SELECT count(*) FROM " + tableAndWhere, Integer.class);
    }

    private ClaimRequest serviceNow(UUID subject, UUID team, String ref) {
        return new ClaimRequest(subject, team, null, "SERVICENOW", "SERVICENOW", null, "servicenow:cmdb_ci:" + ref + ":support_group", "v1",
                "servicenow-cmdb-1", Instant.now(), null, null, null, "test");
    }

    private void authority(String domain, String state) {
        boolean canonical = "CANONICAL".equals(state);
        TenantContext.runAsPlatform(() -> jdbc.update("""
                INSERT INTO platform.ownership_domain_authority (tenant_id, domain, state, accepted_by, accepted_at, updated_by)
                VALUES (?, ?, ?, ?, CASE WHEN ? THEN now() END, 'test')
                ON CONFLICT (tenant_id, domain) DO UPDATE SET state = EXCLUDED.state, accepted_by = EXCLUDED.accepted_by,
                       accepted_at = EXCLUDED.accepted_at""", tenant.getId(), domain, state, canonical ? "test" : null, canonical));
        enter();
    }

    private void enter() {
        TenantContext.clear();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
    }
}
