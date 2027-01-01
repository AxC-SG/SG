package com.prototype.vulnwatch.controller;

import static com.prototype.vulnwatch.support.AuthRequest.asPlatformOwner;
import static com.prototype.vulnwatch.support.AuthRequest.authedGet;
import static com.prototype.vulnwatch.support.AuthRequest.authedPost;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.AppUser;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.domain.TenantMembership;
import com.prototype.vulnwatch.repo.AppUserRepository;
import com.prototype.vulnwatch.repo.TenantMembershipRepository;
import com.prototype.vulnwatch.service.TenantContext;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.service.cbom.CbomAssessmentService;
import com.prototype.vulnwatch.service.cbom.CbomFindingMirrorService;
import com.prototype.vulnwatch.service.cbom.CbomPolicyRefreshService;
import com.prototype.vulnwatch.service.cbom.CbomPolicyStateStore;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresControllerIntegrationTest;
import com.prototype.vulnwatch.support.PostgresITSupport;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.function.Supplier;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCrypt;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

/** Switching a crypto rule off defers its findings and switching it on checks again; nothing is reported as fixed. */
@PostgresControllerIntegrationTest
class CbomRuleSwitchPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("cbom_rule_switch");
    private static final String PASSWORD = "password-123";
    private static final String PASSWORD_HASH = BCrypt.hashpw(PASSWORD, BCrypt.gensalt(4));
    private static final String WEAK = "CBOM-WEAK-ALGORITHM";
    private static final String COMPROMISED = "CBOM-MATERIAL-COMPROMISED";
    private static final String EXPIRED = "CBOM-CERT-EXPIRED";

    @DynamicPropertySource
    static void registerDatabaseProperties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
        registry.add("app.ingestion.admission.max-accepted-jobs-per-window", () -> "1000");
        registry.add("APP_JWT_HMAC_SECRET", () -> "cbom-rule-switch-regression-secret-32-bytes");
        registry.add("app.security.jwt.keycloak-client-id", () -> "scout-ui");
    }

    @Autowired private MockMvc mockMvc;
    @Autowired private ObjectMapper mapper;
    @Autowired private JdbcTemplate jdbc;
    @Autowired private AppUserRepository users;
    @Autowired private TenantMembershipRepository memberships;
    @Autowired private TenantService tenants;
    @Autowired private CbomFindingMirrorService mirror;
    @Autowired private CbomAssessmentService assessments;
    @Autowired private com.prototype.vulnwatch.repo.CbomRiskFindingRepository cbomFindings;

    @Autowired private CbomPolicyRefreshService refresh;
    @Autowired private CbomPolicyStateStore states;

    private String admin;

    @BeforeEach
    void setUp() throws Exception { admin = tokenFor("TENANT_ADMIN"); }

    @AfterEach
    void everyRuleRunsAgain() throws Exception { switchOff(); }

    @Test
    void offDefersOpenFindingsAndOnRestoresExactlyThose() throws Exception {
        String bom = push(name(), algorithm("MD5"), algorithm("RC4"), algorithm("DES"), COMPROMISED_KEY);
        List<UUID> weak = findings(bom, WEAK);
        assertEquals(3, weak.size());
        UUID byRule = weak.get(0), deferredByPerson = weak.get(1), closedByPerson = weak.get(2);
        inTenant(() -> jdbc.update("update findings set status='SUPPRESSED', exception_type='DEFERRED', suppression_reason='person',"
                + " suppressed_until=now()+interval '20 days' where id=?", deferredByPerson));
        inTenant(() -> jdbc.update("update findings set status='RESOLVED' where id=?", closedByPerson));
        UUID critical = findings(bom, COMPROMISED).get(0);
        assertEquals("CRITICAL", finding(critical).get("severity_override"));
        String readiness = readiness(bom);
        assertEquals("FAIL", gate(bom));

        switchOff(WEAK, COMPROMISED);

        for (UUID id : List.of(byRule, critical)) {
            assertEquals("SUPPRESSED", finding(id).get("status"));
            assertNotNull(finding(id).get("suppressed_by_policy_id"));
        }
        assertEquals("person", finding(deferredByPerson).get("suppression_reason"));
        assertEquals(null, finding(deferredByPerson).get("suppressed_by_policy_id"));
        assertEquals("RESOLVED", finding(closedByPerson).get("status"));
        assertEquals(4, sources(bom, "RULE_OFF"));
        assertEquals("PASS", gate(bom));
        assertEquals(readiness, readiness(bom), "a switched-off rule does not make weak cryptography ready");
        inTenant(() -> mirror.syncTenant(tenants.getDefaultTenant()));
        assertEquals("SUPPRESSED", finding(critical).get("status"), "a critical finding stays deferred when the mirror repeats");
        assertEquals(List.of(), inTenant(() -> cbomFindings.findMirrorRepairCandidates(100)));

        switchOff();

        assertEquals("OPEN", finding(byRule).get("status"));
        assertEquals("OPEN", finding(critical).get("status"));
        assertEquals(null, finding(critical).get("suppressed_by_policy_id"));
        assertEquals("SUPPRESSED", finding(deferredByPerson).get("status"));
        assertEquals("RESOLVED", finding(closedByPerson).get("status"));
        assertEquals("FAIL", gate(bom));
    }

    @Test
    void aRiskFixedWhileTheRuleWasOffCloses() throws Exception {
        String bom = push(name(), EXPIRED_CERTIFICATE);
        UUID id = findings(bom, EXPIRED).get(0);
        switchOff(EXPIRED);
        assertEquals("SUPPRESSED", finding(id).get("status"));
        inTenant(() -> jdbc.update("update cbom_components set not_after=current_date+400 where source_bom_id=?::uuid", bom));
        switchOff();
        assertEquals("AUTO_CLOSED", finding(id).get("status"));
        assertEquals(null, finding(id).get("suppressed_by_policy_id"));
    }

    @Test
    void conflictingEvidenceIsDeferredTooAndReopensUnresolved() throws Exception {
        String bom = push(name(), algorithm("MD5"));
        UUID id = findings(bom, WEAK).get(0);
        // The name and the OID now identify different algorithms, so the classifier cannot decide.
        inTenant(() -> jdbc.update("update cbom_components set name='AES-256-GCM', oid='1.2.840.113549.2.5' where source_bom_id=?::uuid", bom));
        switchOff(WEAK);
        assertEquals("SUPPRESSED", finding(id).get("status"));
        switchOff();
        assertEquals("OPEN", finding(id).get("status"));
    }

    @Test
    void aNewUploadWhileOffIsNotReportedAsFixedAndIsCheckedWhenTheRuleRunsAgain() throws Exception {
        String application = name();
        String first = push(application, algorithm("MD5"));
        UUID old = findings(first, WEAK).get(0);
        switchOff(WEAK);
        String second = push(application, algorithm("MD5"), algorithm("AES-256-GCM"));
        assertEquals("AUTO_CLOSED", finding(old).get("status"), "its document was replaced");
        assertEquals("AUTO_COMPONENT_REMOVED", finding(old).get("closed_reason"));
        assertEquals(List.of(), findings(second, WEAK));
        JsonNode diff = json(get("/api/bom/inventory/" + second + "/diff"));
        assertEquals(1, diff.path("findingSummary").path("RULE_OFF").asInt(), diff.toString());
        assertEquals(0, diff.path("findingSummary").path("REMEDIATED").asInt());
        switchOff();
        assertEquals("OPEN", finding(findings(second, WEAK).get(0)).get("status"));
    }

    @Test
    void theRepairSweepFindsAMissedDeferralAndAMissedReopening() throws Exception {
        String bom = push(name(), algorithm("MD5"));
        UUID source = inTenant(() -> jdbc.queryForObject("select f.id from cbom_risk_findings f join cbom_components c on c.id=f.cbom_component_id"
                + " where c.source_bom_id=?::uuid and f.rule_id=?", UUID.class, bom, WEAK));
        configure(admin, List.of(WEAK), "off").andExpect(status().isOk());
        assertTrue(inTenant(() -> cbomFindings.findMirrorRepairCandidates(100)).contains(source));
        inTenant(() -> mirror.syncTenant(tenants.getDefaultTenant()));
        configure(admin, List.of(), "on").andExpect(status().isOk());
        assertTrue(inTenant(() -> cbomFindings.findMirrorRepairCandidates(100)).contains(source));
    }

    @Test
    void uploadsDuringASwitchLeaveNoOpenFindingOfTheRule() throws Exception {
        var pool = Executors.newFixedThreadPool(4);
        try {
            List<Future<String>> uploads = new ArrayList<>();
            for (int i = 0; i < 12; i++) uploads.add(pool.submit(() -> upload(name(), algorithm("MD5"))));
            configure(admin, List.of(WEAK), "off").andExpect(status().isOk());
            for (Future<String> upload : uploads) upload.get();
        } finally {
            pool.shutdown();
        }
        assertEquals(0, inTenant(() -> jdbc.queryForObject("select count(*) from cbom_risk_findings where rule_id=? and status='OPEN'"
                + " and evidence_state<>'WITHDRAWN'", Integer.class, WEAK)));
    }

    @Test
    void onlyAnAdminWithAReasonSwitchesAKnownRuleAndTheChangeIsRecorded() throws Exception {
        configure(tokenFor("SECURITY_ANALYST"), List.of(WEAK), "off").andExpect(status().isForbidden());
        configure(admin, List.of(WEAK), " ").andExpect(status().is4xxClientError());
        configure(admin, List.of("CBOM-NOPE"), "off").andExpect(status().is4xxClientError());
        configure(admin, List.of(WEAK), "Tracked elsewhere").andExpect(status().isOk());
        JsonNode rules = json(get("/api/bom/cbom/governance/rules"));
        assertEquals("Tracked elsewhere", rules.path("history").get(0).path("reason").asText());
        assertTrue(rules.path("history").get(0).path("impactJson").asText().contains(WEAK));
        // A change that does not mention the switches keeps them.
        configure(admin, null, "threshold").andExpect(status().isOk());
        assertEquals(WEAK, json(get("/api/bom/cbom/governance/rules")).path("disabledRuleIds").get(0).asText());
    }

    @Test
    void aPlatformPauseDefersForEveryTenantAndATenantsOwnOffSurvivesTheResume() throws Exception {
        String bom = push(name(), algorithm("MD5"), EXPIRED_CERTIFICATE);
        UUID weak = findings(bom, WEAK).get(0), expired = findings(bom, EXPIRED).get(0);
        switchOff(EXPIRED);
        platform(WEAK, "pause", "Wrong for one algorithm");
        // Only the rule that was still running changes; the other keeps its reason and gets no second audit entry.
        platform(List.of(WEAK, EXPIRED), "pause", "Same incident");
        String uploadedWhilePaused = push(name(), algorithm("MD5"));
        assertEquals(List.of(), findings(uploadedWhilePaused, WEAK), "a new upload is checked without the paused rule at once");
        refreshAndMirror();
        assertEquals("SUPPRESSED", finding(weak).get("status"));
        assertEquals("Crypto rule paused by the platform", finding(weak).get("suppression_reason"));
        JsonNode rules = json(get("/api/bom/cbom/governance/rules"));
        assertEquals(List.of("false:true", "true:true"), List.of(ownAndPaused(rules, EXPIRED), ownAndPaused(rules, WEAK)));
        org.junit.jupiter.api.Assertions.assertFalse(refresh.refresh(tenants.getDefaultTenant(), 200).refreshed(), "a second run finds nothing to do");

        platform(List.of(WEAK, EXPIRED), "resume", "Fixed");
        refreshAndMirror();
        assertEquals("OPEN", finding(weak).get("status"));
        assertEquals("OPEN", finding(findings(uploadedWhilePaused, WEAK).get(0)).get("status"));
        assertEquals("SUPPRESSED", finding(expired).get("status"), "the tenant's own switch is still off");
        List<String> audited = jdbc.queryForList("select details_json::text from audit_events where action in ('cbom.rule.paused','cbom.rule.resumed')", String.class);
        assertEquals(4, audited.size());
        assertTrue(audited.stream().anyMatch(details -> details.contains("Wrong for one algorithm")));
    }

    @Test
    void aPauseAndResumeBetweenTwoRunsStillChecksWhatWasUploadedMeanwhile() throws Exception {
        platform(WEAK, "pause", "Mistake");
        String bom = push(name(), algorithm("MD5"));
        platform(WEAK, "resume", "Undo");
        refreshAndMirror();
        assertEquals("OPEN", finding(findings(bom, WEAK).get(0)).get("status"));
    }

    @Test
    void onlyOneWorkerRefreshesATenantAtATime() throws Exception {
        UUID tenant = tenants.getDefaultTenant().getId();
        platform(WEAK, "pause", "Claim");
        assertTrue(inTenant(() -> states.claim(tenant)));
        org.junit.jupiter.api.Assertions.assertFalse(refresh.refresh(tenants.getDefaultTenant(), 200).refreshed());
        inTenant(() -> { states.release(tenant); return null; });
        assertTrue(refresh.refresh(tenants.getDefaultTenant(), 200).refreshed());
        platform(WEAK, "resume", "Claim");
        refreshAndMirror();
    }

    @Test
    void onlyAPlatformOwnerWithAReasonPausesAKnownRule() throws Exception {
        String url = "/api/platform/cbom/rules/pause";
        mockMvc.perform(rules(asPlatformOwner(authedPost(url)), List.of(WEAK), " ")).andExpect(status().isBadRequest());
        mockMvc.perform(rules(asPlatformOwner(authedPost(url)), List.of(), "x")).andExpect(status().isBadRequest());
        mockMvc.perform(rules(asPlatformOwner(authedPost(url)), List.of(WEAK, "CBOM-NOPE"), "x")).andExpect(status().isNotFound());
        mockMvc.perform(rules(authedPost(url), List.of(WEAK), "x")).andExpect(status().isForbidden());
        mockMvc.perform(rules(post(url).header("Authorization", "Bearer " + admin), List.of(WEAK), "x")).andExpect(status().isForbidden());
        JsonNode rules = mapper.readTree(mockMvc.perform(asPlatformOwner(authedGet("/api/platform/cbom/rules")))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString());
        assertEquals(13, rules.size());
        for (JsonNode rule : rules) org.junit.jupiter.api.Assertions.assertFalse(rule.path("paused").asBoolean());
    }

    @Test
    void theSelectedProfileDecidesWhatIsNotAcceptedAndChangingItChecksAgain() throws Exception {
        String rule = "CBOM-PROFILE-NOT-ACCEPTED";
        String bom = push(name(), algorithm("Kyber768"), algorithm("ML-KEM-768"), algorithm("AES-128-GCM"), algorithm("ML-KEM"));
        try {
            List<UUID> nist = findings(bom, rule);
            assertEquals(1, nist.size(), "only the draft version is off the NIST list");
            assertEquals("MEDIUM", finding(nist.get(0)).get("severity_override"));
            selectProfile("CNSA-2.0");
            List<UUID> cnsa = findings(bom, rule);
            assertEquals(3, cnsa.size(), "AES-128 and ML-KEM-768 are not CNSA algorithms; ML-KEM without a size stays undecided");
            assertTrue(cnsa.contains(nist.get(0)), "the same finding continues");
            selectProfile("NIST-IR-8547");
            for (UUID id : cnsa) assertEquals(id.equals(nist.get(0)) ? "OPEN" : "AUTO_CLOSED", finding(id).get("status"));
        } finally {
            selectProfile("NIST-IR-8547");
        }
    }

    @Test
    void aTransitionFindingContinuesWhenItNamesAnotherHybrid() throws Exception {
        String rule = "CBOM-PQC-TRANSITION";
        String bom = push(name(), """
                {"type":"cryptographic-asset","bom-ref":"tls","name":"TLS","cryptoProperties":{"assetType":"protocol",
                 "protocolProperties":{"type":"tls","version":"1.3","cryptoRefArray":["X25519MLKEM768","X25519"]}}}""",
                algorithm("X25519MLKEM768"), algorithm("X25519"));
        List<UUID> before = findings(bom, rule);
        assertEquals(1, before.size());
        // As an earlier version stored it, with another hybrid as the example.
        inTenant(() -> jdbc.update("update cbom_risk_findings set finding_fingerprint='sha256:older' where rule_id=? and cbom_component_id in"
                + " (select id from cbom_components where source_bom_id=?::uuid)", rule, bom));
        selectProfile("NIST-IR-8547");
        assertEquals(before, findings(bom, rule));
        assertEquals("OPEN", finding(before.get(0)).get("status"));
    }

    private void selectProfile(String id) throws Exception {
        mockMvc.perform(put("/api/bom/cbom/policy-profile").header("Authorization", "Bearer " + admin)
                .contentType(MediaType.APPLICATION_JSON).content("{\"profileId\":\"" + id + "\"}")).andExpect(status().isOk());
        inTenant(() -> mirror.syncTenant(tenants.getDefaultTenant()));
    }

    private void platform(String rule, String action, String why) throws Exception {
        platform(List.of(rule), action, why);
    }

    private void platform(List<String> rules, String action, String why) throws Exception {
        mockMvc.perform(rules(asPlatformOwner(authedPost("/api/platform/cbom/rules/" + action)), rules, why)).andExpect(status().isOk());
    }

    private MockHttpServletRequestBuilder rules(MockHttpServletRequestBuilder request, List<String> rules, String why) throws Exception {
        return request.contentType(MediaType.APPLICATION_JSON).content(mapper.writeValueAsString(Map.of("ruleIds", rules, "reason", why)));
    }

    private void refreshAndMirror() {
        refresh.refresh(tenants.getDefaultTenant(), 200);
        inTenant(() -> mirror.syncTenant(tenants.getDefaultTenant()));
    }

    private static String ownAndPaused(JsonNode rules, String id) {
        for (JsonNode rule : rules.path("rules")) if (id.equals(rule.path("id").asText())) {
            return rule.path("enabled").asBoolean() + ":" + rule.path("paused").asBoolean();
        }
        return "missing";
    }

    private static final String COMPROMISED_KEY = """
            {"type":"cryptographic-asset","bom-ref":"key","name":"signing key","cryptoProperties":{"assetType":"related-crypto-material",
             "relatedCryptoMaterialProperties":{"type":"private-key","state":"compromised"}}}""";
    private static final String EXPIRED_CERTIFICATE = """
            {"type":"cryptographic-asset","bom-ref":"cert","name":"edge","cryptoProperties":{"assetType":"certificate",
             "certificateProperties":{"subjectName":"CN=edge","notValidAfter":"2020-01-01T00:00:00Z"}}}""";

    private static String algorithm(String name) {
        return "{\"type\":\"cryptographic-asset\",\"bom-ref\":\"" + name + "\",\"name\":\"" + name
                + "\",\"cryptoProperties\":{\"assetType\":\"algorithm\",\"algorithmProperties\":{\"primitive\":\"other\"}}}";
    }

    private static String name() { return "switch-" + UUID.randomUUID().toString().substring(0, 8); }

    /** Uploads, assesses and mirrors: what the workers do after a real upload. */
    private String push(String application, String... components) throws Exception {
        String bom = upload(application, components);
        inTenant(() -> assessments.assess(tenants.getDefaultTenant(), UUID.fromString(bom)));
        inTenant(() -> mirror.syncTenant(tenants.getDefaultTenant()));
        return bom;
    }

    private String upload(String application, String... components) throws Exception {
        String body = "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"version\":1,\"components\":[" + String.join(",", components) + "]}";
        return mapper.readTree(mockMvc.perform(post("/api/bom/ingest").param("bomType", "CBOM").param("assetType", "APPLICATION")
                        .param("assetName", application).param("assetIdentifier", application)
                        .header("Authorization", "Bearer " + admin).contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().is2xxSuccessful()).andReturn().getResponse().getContentAsString()).path("bomId").asText();
    }

    private void switchOff(String... rules) throws Exception {
        configure(admin, List.of(rules), "switch").andExpect(status().isOk());
        inTenant(() -> mirror.syncTenant(tenants.getDefaultTenant()));
    }

    private org.springframework.test.web.servlet.ResultActions configure(String token, List<String> off, String reason) throws Exception {
        Map<String, Object> body = new java.util.HashMap<>(Map.of("reason", reason));
        body.put("disabledRuleIds", off);
        return mockMvc.perform(put("/api/bom/cbom/governance/rules").header("Authorization", "Bearer " + token)
                .contentType(MediaType.APPLICATION_JSON).content(mapper.writeValueAsString(body)));
    }

    private List<UUID> findings(String bom, String rule) {
        return inTenant(() -> jdbc.queryForList("select f.id from findings f join cbom_risk_findings r on f.fingerprint='cbom:'||r.id"
                + " join cbom_components c on c.id=r.cbom_component_id where c.source_bom_id=?::uuid and r.rule_id=? order by c.name", UUID.class, bom, rule));
    }

    private Map<String, Object> finding(UUID id) {
        return inTenant(() -> jdbc.queryForMap("select status, severity_override, suppression_reason, suppressed_by_policy_id, closed_reason"
                + " from findings where id=?", id));
    }

    private int sources(String bom, String status) {
        return inTenant(() -> jdbc.queryForObject("select count(*) from cbom_risk_findings r join cbom_components c on c.id=r.cbom_component_id"
                + " where c.source_bom_id=?::uuid and r.status=?", Integer.class, bom, status));
    }

    private String readiness(String bom) throws Exception {
        UUID asset = inTenant(() -> jdbc.queryForObject("select asset_id from bom_ingestion_records where id=?::uuid", UUID.class, bom));
        return json(get("/api/bom/cbom/applications/" + asset)).path("application").path("state").asText();
    }

    private String gate(String bom) throws Exception {
        UUID run = inTenant(() -> jdbc.queryForObject("select id from cbom_assessment_runs where bom_id=?::uuid order by created_at desc limit 1", UUID.class, bom));
        return json(post("/api/bom/cbom/governance/gates/evaluate").contentType(MediaType.APPLICATION_JSON)
                .content("{\"assessmentRunId\":\"" + run + "\",\"failOnSeverities\":[\"CRITICAL\"],\"minimumCompleteness\":0}")).path("outcome").asText();
    }

    private JsonNode json(MockHttpServletRequestBuilder request) throws Exception {
        return mapper.readTree(mockMvc.perform(request.header("Authorization", "Bearer " + admin)).andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString());
    }

    private String tokenFor(String role) throws Exception {
        Tenant tenant = tenants.getDefaultTenant();
        AppUser user = new AppUser();
        user.setExternalSubject(role.toLowerCase() + "-" + UUID.randomUUID() + "@example.test");
        user.setEmail(user.getExternalSubject());
        user.setDisplayName(role);
        user.setPasswordHash(PASSWORD_HASH);
        user.setPasswordSetAt(java.time.Instant.now());
        user.setStatus("ACTIVE");
        user = users.save(user);
        TenantMembership membership = new TenantMembership();
        membership.setUser(user);
        membership.setTenant(tenant);
        membership.setRole(role);
        membership.setStatus("ACTIVE");
        memberships.save(membership);
        var result = mockMvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content(mapper.writeValueAsString(Map.of("email", user.getEmail(), "password", PASSWORD))))
                .andExpect(status().isOk()).andReturn();
        return com.jayway.jsonpath.JsonPath.read(result.getResponse().getContentAsString(), "$.token");
    }

    private <T> T inTenant(Supplier<T> work) {
        Tenant tenant = tenants.getDefaultTenant();
        TenantContext.setCurrentTenantId(tenant.getId());
        TenantContext.setCurrentSchemaName(tenant.getSchemaName());
        try {
            return work.get();
        } finally {
            TenantContext.clear();
        }
    }
}
