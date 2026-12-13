package com.prototype.vulnwatch.controller;

import static com.prototype.vulnwatch.support.AuthRequest.authedGet;
import static com.prototype.vulnwatch.support.AuthRequest.authedPost;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.AppUser;
import com.prototype.vulnwatch.domain.Asset;
import com.prototype.vulnwatch.domain.AssetType;
import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.domain.FindingStatus;
import com.prototype.vulnwatch.domain.InventoryComponent;
import com.prototype.vulnwatch.domain.InventoryComponentStatus;
import com.prototype.vulnwatch.domain.SbomFormat;
import com.prototype.vulnwatch.domain.SbomUpload;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.domain.TenantMembership;
import com.prototype.vulnwatch.domain.Vulnerability;
import com.prototype.vulnwatch.domain.VulnerabilitySource;
import com.prototype.vulnwatch.repo.AppUserRepository;
import com.prototype.vulnwatch.repo.AssetRepository;
import com.prototype.vulnwatch.repo.FindingRepository;
import com.prototype.vulnwatch.repo.InventoryComponentRepository;
import com.prototype.vulnwatch.repo.SbomUploadRepository;
import com.prototype.vulnwatch.repo.TenantMembershipRepository;
import com.prototype.vulnwatch.repo.VulnerabilityRepository;
import com.prototype.vulnwatch.service.FindingListProjectionService;
import com.prototype.vulnwatch.service.MaliciousAdvisories;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresControllerIntegrationTest;
import com.prototype.vulnwatch.support.PostgresITSupport;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.bcrypt.BCrypt;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

/** Malicious-package findings over HTTP: list filters, the removal attestation and its authorization. */
@PostgresControllerIntegrationTest
class MaliciousFindingControllerPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE =
            LocalPostgresTestDatabase.provision("malicious_finding_controller");
    private static final AtomicLong SEQUENCE = new AtomicLong();
    private static final String PASSWORD = "password-123";
    private static final String PASSWORD_HASH = BCrypt.hashpw(PASSWORD, BCrypt.gensalt(10));
    private static final String ATTESTATION = "{\"credentialsRotated\":true,\"persistenceChecked\":true,\"note\":\"Rotated\"}";

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
        registry.add("APP_JWT_HMAC_SECRET", () -> "malicious-finding-authz-secret-32-bytes");
        registry.add("app.security.jwt.keycloak-client-id", () -> "scout-ui");
    }

    @Autowired private MockMvc mvc;
    @Autowired private ObjectMapper json;
    @Autowired private TenantService tenantService;
    @Autowired private AssetRepository assets;
    @Autowired private SbomUploadRepository uploads;
    @Autowired private InventoryComponentRepository components;
    @Autowired private VulnerabilityRepository vulnerabilities;
    @Autowired private FindingRepository findings;
    @Autowired private FindingListProjectionService projections;
    @Autowired private AppUserRepository users;
    @Autowired private TenantMembershipRepository memberships;

    @Test
    void listFiltersMarkMaliciousAiSoftware() throws Exception {
        Tenant tenant = tenantService.getDefaultTenant();
        String suffix = "list-" + SEQUENCE.incrementAndGet();
        Finding malicious = seed(tenant, suffix, "MAL-2099-" + (2000 + SEQUENCE.get()), "litellm", null);
        Finding ordinary = seed(tenant, suffix + "-cve", "CVE-2099-" + (60000 + SEQUENCE.get()), "requests", null);
        projections.refreshTenant(tenant);
        String assetName = malicious.getAsset().getName();

        mvc.perform(authedGet("/api/findings").param("assetName", assetName).param("malicious", "true").param("size", "50"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalItems").value(1))
                .andExpect(jsonPath("$.items[0].id").value(malicious.getId().toString()))
                .andExpect(jsonPath("$.items[0].malicious").value(true))
                .andExpect(jsonPath("$.items[0].severity").value("CRITICAL"))
                .andExpect(jsonPath("$.items[0].aiSoftwareClass").value("AI_GATEWAY"));
        mvc.perform(authedGet("/api/findings").param("assetName", ordinary.getAsset().getName()).param("aiSoftware", "true")
                        .param("limit", "50"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.items.length()").value(0));
        mvc.perform(authedGet("/api/findings").param("assetName", assetName).param("aiSoftware", "true").param("limit", "50"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.items[0].id").value(malicious.getId().toString()));
        // Offset paging refuses the AI-software scope instead of answering differently.
        mvc.perform(authedGet("/api/findings").param("aiSoftware", "true").param("size", "50"))
                .andExpect(status().isBadRequest());
    }

    @Test
    void ownerNotificationStatusIsReadableAndUnknownFindingsAre404() throws Exception {
        Tenant tenant = tenantService.getDefaultTenant();
        Finding queued = seed(tenant, "notify-" + SEQUENCE.incrementAndGet(), "MAL-2099-" + (5000 + SEQUENCE.get()), "litellm", null);

        mvc.perform(authedGet("/api/findings/{id}/owner-notifications", queued.getId()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].kind").value("MALICIOUS_PACKAGE"))
                .andExpect(jsonPath("$[0].status").value("PENDING"));
        mvc.perform(authedGet("/api/findings/{id}/owner-notifications", UUID.randomUUID()))
                .andExpect(status().isNotFound());
    }

    @Test
    void ownerClosesARemovedMaliciousPackageByAttestation() throws Exception {
        Tenant tenant = tenantService.getDefaultTenant();
        Finding held = seed(tenant, "held-" + SEQUENCE.incrementAndGet(), "MAL-2099-" + (3000 + SEQUENCE.get()), "litellm",
                MaliciousAdvisories.REMOVED_PENDING_ROTATION);

        mvc.perform(authedPost("/api/findings/{id}/malicious-removal-attestation", held.getId())
                        .contentType(MediaType.APPLICATION_JSON).content(ATTESTATION))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("RESOLVED"))
                .andExpect(jsonPath("$.closedReason").value("MANUAL_FIXED"));
        assertThat(findings.findById(held.getId()).orElseThrow().getWorkflowSubstate()).isNull();
    }

    @Test
    void attestationIsRefusedWhileThePackageIsStillPresent() throws Exception {
        Tenant tenant = tenantService.getDefaultTenant();
        Finding present = seed(tenant, "present-" + SEQUENCE.incrementAndGet(), "MAL-2099-" + (4000 + SEQUENCE.get()), "litellm", null);

        mvc.perform(authedPost("/api/findings/{id}/malicious-removal-attestation", present.getId())
                        .contentType(MediaType.APPLICATION_JSON).content(ATTESTATION))
                .andExpect(status().isConflict());
        assertThat(findings.findById(present.getId()).orElseThrow().getStatus()).isEqualTo(FindingStatus.OPEN);
    }

    @Test
    void readOnlyAuditorsCannotAttest() throws Exception {
        Tenant tenant = tenantService.getDefaultTenant();
        String token = login(member("READ_ONLY_AUDITOR", tenant));

        int status = mvc.perform(post("/api/findings/{id}/malicious-removal-attestation", UUID.randomUUID())
                        .header("Authorization", "Bearer " + token)
                        .contentType(MediaType.APPLICATION_JSON).content(ATTESTATION))
                .andReturn().getResponse().getStatus();

        assertThat(status).isEqualTo(403);
    }

    private Finding seed(Tenant tenant, String suffix, String externalId, String packageName, String substate) {
        Asset asset = new Asset();
        asset.setTenant(tenant);
        asset.setType(AssetType.APPLICATION);
        asset.setName("malicious-" + suffix);
        asset.setIdentifier("malicious-" + suffix);
        asset = assets.save(asset);
        SbomUpload upload = new SbomUpload();
        upload.setTenant(tenant);
        upload.setAsset(asset);
        upload.setFormat(SbomFormat.CYCLONEDX);
        upload.setOriginalFilename("malicious-" + suffix + ".json");
        upload = uploads.save(upload);
        InventoryComponent component = new InventoryComponent();
        component.setTenant(tenant);
        component.setAsset(asset);
        component.setSbomUpload(upload);
        component.setPackageName(packageName);
        component.setVersion("1.82.7");
        component.setEcosystem("pypi");
        component.setPurl("pkg:pypi/" + packageName + "@1.82.7");
        component.setComponentStatus(InventoryComponentStatus.ACTIVE);
        component = components.save(component);
        Vulnerability vulnerability = new Vulnerability();
        vulnerability.setExternalId(externalId);
        vulnerability.setSource(VulnerabilitySource.ADVISORY);
        vulnerability.setTitle(externalId);
        vulnerability.setSeverity("LOW");
        vulnerability.setLastModifiedAt(Instant.now());
        vulnerability = vulnerabilities.save(vulnerability);
        Finding finding = new Finding();
        finding.setTenant(tenant);
        finding.setAsset(asset);
        finding.setComponent(component);
        finding.setVulnerability(vulnerability);
        finding.setStatus(FindingStatus.OPEN);
        finding.setRiskScore(9.0);
        finding.setMatchedBy("advisory-pkg-indexed-exact+version");
        finding.setWorkflowSubstate(substate);
        return findings.save(finding);
    }

    private AppUser member(String role, Tenant tenant) {
        AppUser user = new AppUser();
        user.setExternalSubject(role.toLowerCase() + "-" + UUID.randomUUID() + "@example.test");
        user.setEmail(user.getExternalSubject());
        user.setDisplayName(role);
        user.setPasswordHash(PASSWORD_HASH);
        user.setPasswordSetAt(Instant.now());
        user.setStatus("ACTIVE");
        user.setPlatformOwner(false);
        AppUser saved = users.save(user);
        TenantMembership membership = new TenantMembership();
        membership.setUser(saved);
        membership.setTenant(tenant);
        membership.setRole(role);
        membership.setStatus("ACTIVE");
        memberships.save(membership);
        return saved;
    }

    private String login(AppUser user) throws Exception {
        MvcResult result = mvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                .content(json.writeValueAsString(Map.of("email", user.getEmail(), "password", PASSWORD))))
                .andExpect(status().isOk()).andReturn();
        return com.jayway.jsonpath.JsonPath.read(result.getResponse().getContentAsString(), "$.token");
    }
}
