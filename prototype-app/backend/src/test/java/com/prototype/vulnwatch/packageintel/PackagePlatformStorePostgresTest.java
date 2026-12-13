package com.prototype.vulnwatch.packageintel;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.support.LocalPostgresTestDatabase;
import java.util.*;
import org.junit.jupiter.api.*;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;
import org.springframework.core.io.ClassPathResource;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DriverManagerDataSource;
import org.springframework.jdbc.datasource.init.ScriptUtils;
import static org.junit.jupiter.api.Assertions.*;

@EnabledIfSystemProperty(named="run.postgres.it",matches="true")
class PackagePlatformStorePostgresTest {
    static final LocalPostgresTestDatabase.DatabaseConfig DB=LocalPostgresTestDatabase.provision("package_intelligence");
    final ObjectMapper mapper=new ObjectMapper();
    JdbcTemplate jdbc;PackagePlatformStore store;
    @BeforeEach void prepare() throws Exception {
        var ds=new DriverManagerDataSource(DB.url(),DB.username(),DB.password());jdbc=new JdbcTemplate(ds);
        jdbc.execute("drop schema if exists platform cascade");jdbc.execute("create schema platform");
        try(var c=ds.getConnection()){ScriptUtils.executeSqlScript(c,new ClassPathResource("db/package-intelligence/platform.sql"));}
        store=new PackagePlatformStore(jdbc,mapper);org.springframework.test.util.ReflectionTestUtils.setField(store,"fetchGapMs",0L);store.settings(true,false,"test");
    }
    @Test void deduplicatesDemandsAndPinsImmutableEvidence() throws Exception {
        var coordinate=new PackageCoordinate("NPM","example","1");UUID id=store.demand(coordinate);
        assertEquals(id,store.demand(coordinate));assertEquals(1,jdbc.queryForObject("select count(*) from platform.package_fetch_jobs",Integer.class));
        var work=store.claim();assertNotNull(work);assertNull(store.claim());
        store.publish(work,mapper.readTree("{\"licenses\":[\"MIT\"]}"));var first=store.read(id);assertNotNull(first.snapshotId());
        assertEquals("COMPLETED",first.fetchState());
        jdbc.update("update platform.package_fetch_jobs set updated_at=now()-interval '7 hours'");store.demand(coordinate);
        store.publish(store.claim(),mapper.readTree("{\"licenses\":[\"MIT\"]}"));
        assertEquals(first.snapshotId(),store.read(id).snapshotId());
        assertEquals(1,jdbc.queryForObject("select count(*) from platform.package_publication_outbox",Integer.class));
    }
    @Test void rejectsExpiredOrSupersededWorkerWritesAndHandlesWithdrawal() throws Exception {
        UUID id=store.demand(new PackageCoordinate("MAVEN","example:library","1"));var old=store.claim();
        jdbc.update("update platform.package_fetch_jobs set lease_until=now()-interval '1 second'");var current=store.claim();assertNotEquals(old.lease(),current.lease());
        store.publish(old,mapper.readTree("{\"bad\":true}"));assertNull(store.read(id).snapshotId());
        store.publish(current,mapper.readTree("{\"good\":true}"));assertTrue(store.read(id).evidence().path("good").asBoolean());
        store.withdraw(id,"test");assertTrue(store.read(id).withdrawn());
        store.publish(current,mapper.readTree("{\"resurrected\":true}"));assertTrue(store.read(id).withdrawn());
    }
    @Test void failuresRetainPublishedEvidenceAndRetryIsBounded() throws Exception {
        var c=new PackageCoordinate("NPM","example","1");UUID id=store.demand(c);store.publish(store.claim(),mapper.readTree("{\"prior\":true}"));
        jdbc.update("update platform.package_fetch_jobs set updated_at=now()-interval '7 hours'");store.demand(c);
        var work=store.claim();store.fail(work,503);assertTrue(store.read(id).evidence().path("prior").asBoolean());
        assertEquals("PENDING",store.read(id).fetchState());assertNull(store.claim());
        jdbc.update("update platform.package_fetch_jobs set available_at=now(),attempts=3");store.fail(store.claim(),503);
        assertEquals("FAILED",store.read(id).fetchState());
    }
    @Test void aSmallTenantIsAdmittedBeforeTheLargeTenantsRemainingBacklog() throws Exception {
        UUID large=UUID.randomUUID(),small=UUID.randomUUID();
        for(int i=0;i<5;i++){UUID id=store.demand(new PackageCoordinate("NPM","large-"+i,"1"));store.subscribe(id,large);}
        UUID smallPackage=store.demand(new PackageCoordinate("NPM","small","1"));store.subscribe(smallPackage,small);
        var first=store.claim();assertTrue(first.coordinate().name().startsWith("large-"));store.publish(first,mapper.readTree("{}"));
        assertEquals(smallPackage,store.claim().packageId());
    }
    @Test void expiredWorkerFailuresCannotThrottleOrOverwriteTheNewOwner() {
        store.demand(new PackageCoordinate("NPM","expired","1"));var stale=store.claim();
        jdbc.update("update platform.package_fetch_jobs set lease_until=now()-interval '1 second'");var current=store.claim();
        store.fail(stale,new DepsDevClient.ProviderFailure(429,120));
        assertEquals("FETCHING",store.read(current.packageId()).fetchState());
        assertTrue(Boolean.TRUE.equals(jdbc.queryForObject("select next_fetch_at<=now() from platform.package_intelligence_settings",Boolean.class)));
    }
    @Test void providerThrottlePausesOtherPackageWorkGlobally() {
        store.demand(new PackageCoordinate("NPM","throttled","1"));var work=store.claim();
        store.demand(new PackageCoordinate("NPM","waiting","1"));
        store.fail(work,new DepsDevClient.ProviderFailure(429,120));
        assertNull(store.claim());
        assertTrue(Boolean.TRUE.equals(jdbc.queryForObject("select next_fetch_at>now()+interval '110 seconds' from platform.package_intelligence_settings",Boolean.class)));
    }
    @Test void projectEvidenceIsSharedAcrossPackageLookups() throws Exception {
        var client=org.mockito.Mockito.mock(DepsDevClient.class);
        org.mockito.Mockito.when(client.project("github.com/example/repo")).thenReturn(mapper.readTree("{\"projectKey\":{\"id\":\"github.com/example/repo\"}}"));
        var projects=new PackageProjectEvidenceService(jdbc,client,mapper);
        assertEquals(projects.get("github.com/example/repo"),projects.get("github.com/example/repo"));
        org.mockito.Mockito.verify(client,org.mockito.Mockito.times(1)).project("github.com/example/repo");
    }
    @Test void simultaneousDemandCreatesOnePackageAndOneJob() throws Exception {
        var coordinate=new PackageCoordinate("NPM","concurrent","1");
        var executor=java.util.concurrent.Executors.newFixedThreadPool(4);
        try {
            var tasks=new ArrayList<java.util.concurrent.Callable<UUID>>();for(int i=0;i<12;i++) tasks.add(()->store.demand(coordinate));
            var ids=new HashSet<UUID>();for(var future:executor.invokeAll(tasks)) ids.add(future.get());assertEquals(1,ids.size());
        } finally {executor.shutdownNow();}
        assertEquals(1,jdbc.queryForObject("select count(*) from platform.package_fetch_jobs",Integer.class));
    }
    @Test void graphSettingChangeBypassesCacheCooldown() throws Exception {
        var coordinate=new PackageCoordinate("NPM","mode-change","1");UUID id=store.demand(coordinate);
        store.publish(store.claim(),mapper.readTree("{\"graphRequested\":false}"));
        store.settings(true,true,"test");store.demand(coordinate);
        var work=store.claim();assertNotNull(work);assertTrue(work.graphRequested());
        store.publish(work,mapper.readTree("{\"graphRequested\":true}"));
        assertTrue(store.read(id).evidence().path("graphRequested").asBoolean());
    }
    @Test void changingGraphSettingWhileFetchingDefersObsoleteResult() throws Exception {
        UUID id=store.demand(new PackageCoordinate("NPM","mode-in-flight","1"));var work=store.claim();
        store.settings(true,true,"test");store.publish(work,mapper.readTree("{\"graphRequested\":false}"));
        assertNull(store.read(id).snapshotId());assertEquals("PENDING",store.read(id).fetchState());
    }
    @Test void publicationDeliveryResumesAndFencesObsoleteConsumers() throws Exception {
        UUID tenant=UUID.randomUUID(),other=UUID.randomUUID();UUID id=store.demand(new PackageCoordinate("NPM","event","1"));
        store.subscribe(id,tenant);store.publish(store.claim(),mapper.readTree("{}"));
        var first=store.claimTenantPublication(tenant);assertNotNull(first);assertNull(store.claimTenantPublication(tenant));assertNull(store.claimTenantPublication(other));
        UUID after=UUID.randomUUID();store.checkpointTenantPublication(first,after,false);
        var resumed=store.claimTenantPublication(tenant);assertEquals(after,resumed.afterComponent());
        jdbc.update("update platform.package_tenant_publication_cursors set lease_until=now()-interval '1 second' where tenant_id=?",tenant);
        var recovered=store.claimTenantPublication(tenant);assertNotEquals(resumed.lease(),recovered.lease());
        store.checkpointTenantPublication(resumed,null,true);assertNull(store.claimTenantPublication(tenant));
        store.checkpointTenantPublication(recovered,null,true);assertNull(store.claimTenantPublication(tenant));
        store.withdraw(id,"test");assertTrue(store.claimTenantPublication(tenant).eventId()>first.eventId());
    }
    @Test void disabledProviderCannotClaimQueuedWork() {
        store.demand(new PackageCoordinate("NPM","example","1"));store.settings(false,false,"test");assertNull(store.claim());
    }
}
