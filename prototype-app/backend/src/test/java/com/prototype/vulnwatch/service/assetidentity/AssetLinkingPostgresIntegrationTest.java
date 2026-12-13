package com.prototype.vulnwatch.service.assetidentity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.prototype.vulnwatch.domain.Asset;
import com.prototype.vulnwatch.domain.AssetState;
import com.prototype.vulnwatch.domain.AssetType;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.repo.AssetRepository;
import com.prototype.vulnwatch.service.FindingDeltaQueueService;
import com.prototype.vulnwatch.service.TenantSchemaMigrationService;
import com.prototype.vulnwatch.service.TenantService;
import com.prototype.vulnwatch.service.TenantWorkRunner;
import com.prototype.vulnwatch.service.assetidentity.AssetIdentityObservationService.HostSignals;
import com.prototype.vulnwatch.service.assetidentity.AssetLinkingService.Action;
import com.prototype.vulnwatch.service.assetidentity.AssetLinkingService.Summary;
import com.prototype.vulnwatch.service.sbomingestion.SbomUploadSupportService;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import com.prototype.vulnwatch.support.PostgresITSupport;
import com.prototype.vulnwatch.support.PostgresIntegrationTest;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

/**
 * End-to-end host linking on PostgreSQL (asset dedup requirements §15): the "walrus-server" host seen by AWS,
 * ServiceNow, SCCM and Intune becomes one canonical asset; negative cases stay apart; manual decisions survive
 * re-evaluation; events are append-only; another tenant sees none of it.
 */
@PostgresIntegrationTest
@TestPropertySource(properties = {"spring.main.allow-circular-references=true", "app.asset-linking.enabled=false"})
class AssetLinkingPostgresIntegrationTest {

    private static final LocalPostgresTestDatabase.DatabaseConfig DATABASE = LocalPostgresTestDatabase.provision("asset_linking");
    private static final String INSTANCE = "i-0abc123def4567890";
    private static final String SERIAL = "C02XK1ABJG5H";

    @DynamicPropertySource
    static void registerDatabaseProperties(DynamicPropertyRegistry registry) {
        PostgresITSupport.registerDatabaseProperties(registry, DATABASE);
    }

    @Autowired private TenantService tenantService;
    @Autowired private TenantSchemaMigrationService tenantSchemaMigrationService;
    @Autowired private TenantWorkRunner runner;
    @Autowired private AssetRepository assetRepository;
    @Autowired private AssetIdentityObservationService observations;
    @Autowired private AssetLinkingService linking;
    @Autowired private SbomUploadSupportService sbomUploadSupportService;
    @Autowired private JdbcTemplate jdbc;
    @Autowired @Qualifier("platformJdbcTemplate") private JdbcTemplate platformJdbc;

    @MockitoBean private FindingDeltaQueueService findingDeltaQueueService;

    private Tenant tenant;

    @BeforeEach
    void freshTenant() {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        tenant = tenantService.createTenant("Linking " + suffix, "linking-" + suffix, "pilot", null);
        tenantSchemaMigrationService.provisionNewTenant(tenant);
    }

    private UUID host(String identifier, String name, String cloudProvider) {
        return runner.runScoped(tenant, () -> {
            Asset asset = new Asset();
            asset.setTenant(tenant);
            asset.setType(AssetType.HOST);
            asset.setIdentifier(identifier);
            asset.setName(name);
            asset.setState(AssetState.ACTIVE);
            asset.setCloudProvider(cloudProvider);
            return assetRepository.saveAndFlush(asset).getId();
        });
    }

    private void observe(UUID assetId, String source, String hostname, String serial, String objectId) {
        runner.runScoped(tenant, () -> observations.observeHost(assetId,
                new HostSignals(source, null, hostname, serial, null, objectId, null, null, List.of(), List.of())));
    }

    private Summary reconcile() {
        return runner.runScoped(tenant, () -> linking.reconcile("system"));
    }

    private UUID canonicalOf(UUID assetId) {
        return runner.runScoped(tenant, () -> jdbc.queryForObject(
                "SELECT canonical_asset_id FROM canonical_asset_member WHERE asset_id = ?", UUID.class, assetId));
    }

    private Walrus walrus() {
        UUID ec2 = host("arn:aws:ec2:us-east-1:123456789012:instance/" + INSTANCE, "walrus-server", "aws");
        UUID servicenow = host("ci:5f1e7c2a", "walrus-server.corp.example.com", null);
        UUID sccm = host("ci:16777220", "WALRUS-SERVER", null);
        UUID intune = host("patch-device:intune:3c9f", "walrus-server", null);
        observe(servicenow, "servicenow", "walrus-server.corp.example.com", SERIAL, INSTANCE);
        observe(sccm, "sccm", "CORP\\WALRUS-SERVER", SERIAL, null);
        observe(intune, "patch-intune", "walrus-server", SERIAL.toLowerCase(), null);
        return new Walrus(ec2, servicenow, sccm, intune);
    }

    private record Walrus(UUID ec2, UUID servicenow, UUID sccm, UUID intune) {
    }

    @Test
    void walrusServerFromFourSourcesIsOneCanonicalHost() {
        Walrus w = walrus();
        Summary summary = reconcile();

        UUID canonical = canonicalOf(w.ec2());
        assertThat(List.of(canonicalOf(w.servicenow()), canonicalOf(w.sccm()), canonicalOf(w.intune()))).containsOnly(canonical);
        assertThat(summary.sourceAssets()).isEqualTo(4);
        assertThat(summary.canonicalAssets()).isEqualTo(1);
        assertThat(summary.duplicateRatio()).isEqualTo(0.75);
        List<String> rules = runner.runScoped(tenant, () -> jdbc.queryForList("SELECT DISTINCT rule FROM asset_link_edge ORDER BY rule", String.class));
        assertThat(rules).containsExactly("H2", "H3");
        String name = runner.runScoped(tenant, () -> jdbc.queryForObject("SELECT display_name FROM canonical_asset WHERE id = ?", String.class, canonical));
        assertThat(name).isEqualTo("walrus-server");
        // The EC2 instance ID was derived from the asset's ARN.
        String instance = runner.runScoped(tenant, () -> jdbc.queryForObject(
                "SELECT cloud_instance_id FROM asset_identity_observation WHERE asset_id = ?", String.class, w.ec2()));
        assertThat(instance).isEqualTo(INSTANCE);

        // Re-evaluation is stable: same canonical ID, no new events.
        Integer events = runner.runScoped(tenant, () -> jdbc.queryForObject("SELECT count(*) FROM asset_link_event", Integer.class));
        reconcile();
        assertThat(canonicalOf(w.ec2())).isEqualTo(canonical);
        assertThat(runner.runScoped(tenant, () -> jdbc.queryForObject("SELECT count(*) FROM asset_link_event", Integer.class))).isEqualTo(events);
    }

    @Test
    void sameShortNameInTwoDomainsAndExcludedSerialsStaySeparate() {
        UUID a = host("ci:a", "web-01.corp-a.com", null);
        UUID b = host("ci:b", "web-01.corp-b.com", null);
        UUID c = host("patch-device:intune:c", "laptop", null);
        UUID d = host("patch-device:bigfix:d", "laptop", null);
        observe(a, "servicenow", "web-01.corp-a.com", null, null);
        observe(b, "sccm", "web-01.corp-b.com", null, null);
        observe(c, "patch-intune", "laptop", "To be filled by O.E.M.", null);
        observe(d, "patch-bigfix", "laptop", "To be filled by O.E.M.", null);
        reconcile();
        assertThat(List.of(canonicalOf(a), canonicalOf(b), canonicalOf(c), canonicalOf(d))).doesNotHaveDuplicates();
    }

    @Test
    void conflictingInstanceIdsOpenAReviewInsteadOfLinking() {
        UUID first = host("arn:aws:ec2:us-east-1:1:instance/i-0000000000000000a", "clone-a", "aws");
        UUID second = host("arn:aws:ec2:us-east-1:2:instance/i-0000000000000000b", "clone-b", "aws");
        reconcile();
        observe(first, "aws", null, "cloned-serial-1", null);
        observe(second, "aws-2", null, "cloned-serial-1", null);
        Summary summary = reconcile();
        assertThat(canonicalOf(first)).isNotEqualTo(canonicalOf(second));
        assertThat(summary.reviewsOpen()).isEqualTo(1);
        String kind = runner.runScoped(tenant, () -> jdbc.queryForObject(
                "SELECT kind FROM asset_link_review_item WHERE status = 'OPEN'", String.class));
        assertThat(kind).isEqualTo("CONFLICT");
    }

    @Test
    void manualUnlinkAndLinkSurviveReEvaluation() {
        Walrus w = walrus();
        reconcile();
        UUID canonical = canonicalOf(w.ec2());

        // Unlink the Intune device: it gets its own canonical asset and stays apart after the next evaluation.
        String unlinkToken = runner.runScoped(tenant, () -> linking.preview(Action.UNLINK, canonical, w.intune(), null, null).previewToken());
        runner.runScoped(tenant, () -> linking.manualUnlink(canonical, w.intune(), "Different laptop", unlinkToken, "admin"));
        reconcile();
        UUID separated = canonicalOf(w.intune());
        assertThat(separated).isNotEqualTo(canonical);
        assertThat(canonicalOf(w.ec2())).isEqualTo(canonical);

        // A stale token is refused once the groups changed.
        assertThatThrownBy(() -> runner.runScoped(tenant, () -> linking.manualUnlink(canonical, w.sccm(), null, unlinkToken, "admin")))
                .hasMessageContaining("preview again");

        // Link it back: the human decision wins over the block and survives re-evaluation.
        String linkToken = runner.runScoped(tenant, () -> linking.preview(Action.LINK, canonical, w.intune(), null, null).previewToken());
        runner.runScoped(tenant, () -> linking.manualLink(canonical, w.intune(), linkToken, "admin"));
        reconcile();
        assertThat(canonicalOf(w.intune())).isEqualTo(canonical);
        String linkedBy = runner.runScoped(tenant, () -> jdbc.queryForObject(
                "SELECT linked_by FROM canonical_asset_member WHERE asset_id = ?", String.class, w.intune()));
        assertThat(linkedBy).isEqualTo("MANUAL");
        List<String> types = runner.runScoped(tenant, () -> jdbc.queryForList(
                "SELECT event_type FROM asset_link_event WHERE event_type LIKE 'MANUAL_%' ORDER BY occurred_at", String.class));
        assertThat(types).containsExactly("MANUAL_UNLINK", "MANUAL_LINK");
    }

    @Test
    void mergeKeepsTheOlderCanonicalId() {
        UUID ec2 = host("arn:aws:ec2:us-east-1:123456789012:instance/" + INSTANCE, "walrus-server", "aws");
        reconcile();
        UUID older = canonicalOf(ec2);
        UUID cmdb = host("ci:late", "walrus-server", null);
        reconcile();
        UUID newer = canonicalOf(cmdb);
        assertThat(newer).isNotEqualTo(older);

        observe(cmdb, "servicenow", "walrus-server", null, INSTANCE);
        reconcile();
        assertThat(canonicalOf(cmdb)).isEqualTo(older);
        String status = runner.runScoped(tenant, () -> jdbc.queryForObject(
                "SELECT status || ':' || merged_into_id FROM canonical_asset WHERE id = ?", String.class, newer));
        assertThat(status).isEqualTo("MERGED_INTO:" + older);
    }

    @Test
    void pausedTenantKeepsItsLinksAndMakesNoNewOnes() {
        Walrus w = walrus();
        reconcile();
        runner.runScoped(tenant, () -> linking.setPaused(true, "admin"));
        UUID extra = host("patch-device:tanium:9", "walrus-server", null);
        observe(extra, "patch-tanium", "walrus-server", SERIAL, null);
        Summary summary = reconcile();
        assertThat(summary.paused()).isTrue();
        assertThat(canonicalOf(w.sccm())).isEqualTo(canonicalOf(w.ec2()));
        assertThat(canonicalOf(extra)).isNotEqualTo(canonicalOf(w.ec2()));
    }

    @Test
    void eventsAreAppendOnly() {
        walrus();
        reconcile();
        assertThatThrownBy(() -> runner.runScoped(tenant, () -> jdbc.update("UPDATE asset_link_event SET actor = 'x'")))
                .rootCause().hasMessageContaining("append-only");
        assertThatThrownBy(() -> runner.runScoped(tenant, () -> jdbc.update("DELETE FROM asset_link_event")))
                .rootCause().hasMessageContaining("append-only");
    }

    @Test
    void rowLevelSecurityHidesTheLinksFromAnotherTenant() throws Exception {
        walrus();
        reconcile();
        String schema = tenant.getSchemaName();
        platformJdbc.execute("""
                DO $$ BEGIN
                    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'asset_link_rls_role') THEN
                        CREATE ROLE asset_link_rls_role;
                    END IF;
                END $$
                """);
        platformJdbc.execute("GRANT USAGE ON SCHEMA " + schema + ", platform TO asset_link_rls_role");
        platformJdbc.execute("GRANT SELECT ON ALL TABLES IN SCHEMA " + schema + " TO asset_link_rls_role");
        try (java.sql.Connection connection = java.sql.DriverManager.getConnection(DATABASE.url(), DATABASE.username(), DATABASE.password());
             java.sql.Statement statement = connection.createStatement()) {
            statement.execute("SET ROLE asset_link_rls_role");
            for (String table : List.of("canonical_asset", "canonical_asset_member", "asset_link_edge", "asset_link_event",
                    "asset_identity_observation")) {
                statement.execute("SELECT set_config('app.current_tenant_id', '" + UUID.randomUUID() + "', false)");
                assertThat(count(statement, schema + "." + table)).as(table + " from another tenant").isZero();
                statement.execute("SELECT set_config('app.current_tenant_id', '" + tenant.getId() + "', false)");
                assertThat(count(statement, schema + "." + table)).as(table + " from its own tenant").isPositive();
            }
        }
    }

    private static int count(java.sql.Statement statement, String table) throws java.sql.SQLException {
        try (java.sql.ResultSet rs = statement.executeQuery("SELECT count(*) FROM " + table)) {
            rs.next();
            return rs.getInt(1);
        }
    }

    @Test
    void d6HostnameWildcardsAreMatchedLiterally() {
        host("ci:wild-1", "webx01.corp.example.com", null);
        host("ci:wild-2", "web_01.corp.example.com", null);
        List<String> matched = runner.runScoped(tenant, () -> assetRepository.findHostsByShortName("web_01").stream().map(Asset::getName).toList());
        assertThat(matched).containsExactly("web_01.corp.example.com");
        assertThat(runner.runScoped(tenant, () -> assetRepository.findHostsByShortName("%"))).isEmpty();
    }

    @Test
    void d7SameRepositoryFromConnectorAndBomApiIsOneAsset() {
        Asset fromConnector = sbomUploadSupportService.resolveAsset(tenant, AssetType.APPLICATION, "AxC-SG/Scout", "github:axc-sg/scout");
        Asset fromApi = sbomUploadSupportService.resolveAsset(tenant, AssetType.APPLICATION, "scout", "https://github.com/AxC-SG/Scout.git");
        assertThat(fromApi.getId()).isEqualTo(fromConnector.getId());
    }
}
