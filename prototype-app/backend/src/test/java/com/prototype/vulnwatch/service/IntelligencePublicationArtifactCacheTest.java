package com.prototype.vulnwatch.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.persistence.EntityManager;
import java.util.*;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.transaction.PlatformTransactionManager;

class IntelligencePublicationArtifactCacheTest {
    private static final String PAGE="select * from platform.intelligence_candidate_evidence where candidate_id=? and id>? and validation='VALID' order by id limit 100";
    private static final String REDIRECT="select canonical_id from platform.intelligence_canonical_redirects where id=?";
    private final UUID candidate=UUID.randomUUID(), original=UUID.randomUUID(), canonical=UUID.randomUUID();
    private final JdbcTemplate jdbc=mock(JdbcTemplate.class);
    private final EntityManager entities=mock(EntityManager.class);
    private final IntelligencePublicationService service=new IntelligencePublicationService(jdbc,new ObjectMapper(),
            mock(ObservationIngestionService.class),mock(VexAssertionService.class),entities,
            BackgroundTaskExecutionPolicy.allowAll(),mock(PlatformTransactionManager.class));

    @Test void legacyOsvNullsAdaptToStorageWithoutChangingReviewedEvidence() {
        String original="{\"osv_id\":\"ALEA-2021:4152\",\"summary\":null,\"affected_ranges\":null,\"osv_data\":{\"affected\":null}}";
        Map<String,Object> row=new HashMap<>();row.put("kind","OSV");row.put("payload",original);
        com.fasterxml.jackson.databind.JsonNode payload=ReflectionTestUtils.invokeMethod(service,"preparedPayload",row,null);
        assertTrue(payload.path("affected_ranges").isArray());assertEquals(0,payload.path("affected_ranges").size());
        assertEquals("ALEA-2021:4152",payload.path("summary").asText());
        assertTrue(payload.path("osv_data").path("affected").isNull());assertEquals(original,row.get("payload"));
    }
    @Test void consecutiveArtifactKindsShareResolutionAndKeepEveryOrderedWriteAndFlush() {
        when(jdbc.queryForList(REDIRECT,UUID.class,original)).thenReturn(List.of(canonical));
        var kinds=List.of("TARGET","RULE","CONFIG","OSV","EQUIVALENCE");
        var rows=new ArrayList<Map<String,Object>>();
        for(int i=0;i<kinds.size();i++) rows.add(row(i+1,kinds.get(i),original));
        page(0,rows);apply();
        verify(jdbc).queryForList(REDIRECT,UUID.class,original);
        verify(jdbc).queryForList(REDIRECT,UUID.class,canonical);
        var order=inOrder(jdbc,entities);
        for(String table:List.of("vulnerability_targets","vulnerability_rules","vulnerability_config_expr","osv_advisories","advisory_equivalences")) {
            order.verify(jdbc).update(startsWith("insert into platform."+table+" "),contains(canonical.toString()));
            order.verify(entities).flush();order.verify(entities).clear();
        }
    }
    @Test void aliasBoundaryInvalidatesEarlierResolution() {
        UUID later=UUID.randomUUID();
        when(jdbc.queryForList(REDIRECT,UUID.class,original)).thenReturn(List.of(canonical),List.of(canonical),List.of(later));
        page(0,List.of(row(1,"TARGET",original),row(2,"ALIAS",original),row(3,"RULE",original)));apply();
        verify(jdbc,times(3)).queryForList(REDIRECT,UUID.class,original);
        verify(jdbc).update(startsWith("insert into platform.vulnerability_targets "),contains(canonical.toString()));
        verify(jdbc).update(startsWith("insert into platform.vulnerability_rules "),contains(later.toString()));
    }
    @Test void cacheDoesNotSurvivePagesOrPublications() {
        page(0,List.of(row(1,"TARGET",original)));page(1,List.of(row(2,"RULE",original)));
        apply();apply();
        verify(jdbc,times(4)).queryForList(REDIRECT,UUID.class,original);
    }
    @Test void cyclesStillFailBeforeWriting() {
        when(jdbc.queryForList(REDIRECT,UUID.class,original)).thenReturn(List.of(canonical));
        when(jdbc.queryForList(REDIRECT,UUID.class,canonical)).thenReturn(List.of(original));
        page(0,List.of(row(1,"TARGET",original)));
        assertThrows(IllegalStateException.class,this::apply);
        verify(jdbc,never()).update(anyString(),any(Object.class));verify(entities,never()).flush();
    }
    @Test void nullCanonicalStillWritesUnchangedPayloadWithoutLookup() {
        page(0,List.of(row(1,"OSV",null)));apply();
        verify(jdbc,never()).queryForList(eq(REDIRECT),eq(UUID.class),any());
        verify(jdbc).update(startsWith("insert into platform.osv_advisories "),contains("\"vulnerability_id\":\"unchanged\""));
    }
    @Test void realOsvCvssColumnWithDigitIsPublishable() {
        var row=row(1,"OSV",null);row.put("payload","{\"id\":\""+UUID.randomUUID()+"\",\"cvss_v3_score\":7.5}");page(0,List.of(row));apply();
        verify(jdbc).update(contains("\"cvss_v3_score\"=excluded.\"cvss_v3_score\""),contains("7.5"));
    }
    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings={"bad-column","3bad","bad\"column","bad;delete"})
    void invalidColumnsStillFailBeforeWriting(String column) {
        var row=row(1,"TARGET",original);row.put("payload",new ObjectMapper().createObjectNode().put(column,1).toString());page(0,List.of(row));
        assertThrows(IllegalStateException.class,this::apply);
        verify(jdbc,never()).update(anyString(),any(Object.class));
    }
    @Test void consecutiveTargetsUseOneOrderedStatementWithResolvedCanonicalIds() {
        when(jdbc.queryForList(REDIRECT,UUID.class,original)).thenReturn(List.of(canonical));
        page(0,List.of(row(1,"TARGET",original),row(2,"TARGET",original),row(3,"TARGET",original)));
        apply();
        var payload=org.mockito.ArgumentCaptor.forClass(String.class);
        verify(jdbc).update(contains("with ordinality"),payload.capture());
        try {
            var records=new ObjectMapper().readTree(payload.getValue());assertEquals(3,records.size());
            records.forEach(record->assertEquals(canonical.toString(),record.path("vulnerability_id").asText()));
        } catch(java.io.IOException e) {throw new AssertionError(e);}
        verify(entities).flush();verify(entities).clear();
    }
    @Test void repeatedTargetIdsRetainSequentialUpsertSemantics() {
        var first=row(1,"TARGET",original);var second=row(2,"TARGET",original);
        second.put("payload",first.get("payload"));page(0,List.of(first,second));apply();
        verify(jdbc,never()).update(contains("with ordinality"),anyString());
        verify(jdbc,times(2)).update(startsWith("insert into platform.vulnerability_targets "),anyString());
    }
    @Test void oversizedTargetPayloadsDoNotAccumulateInABulkStatement() {
        var first=row(1,"TARGET",original);var second=row(2,"TARGET",original);
        for(var row:List.of(first,second)) {
            try {
                var payload=(com.fasterxml.jackson.databind.node.ObjectNode)new ObjectMapper().readTree((String)row.get("payload"));
                payload.put("metadata_json","x".repeat(600_000));row.put("payload",payload.toString());
            } catch(java.io.IOException e) {throw new AssertionError(e);}
        }
        page(0,List.of(first,second));apply();
        verify(jdbc,never()).update(contains("with ordinality"),anyString());
        verify(jdbc,times(2)).update(startsWith("insert into platform.vulnerability_targets "),anyString());
    }
    private Map<String,Object> row(long id,String kind,UUID canonicalId) {
        Map<String,Object> row=new HashMap<>();row.put("id",id);row.put("kind",kind);row.put("canonical_id",canonicalId);
        row.put("payload","{\"id\":\""+UUID.randomUUID()+"\",\"vulnerability_id\":\"unchanged\",\"identifier\":\"alias\"}");return row;
    }
    private void page(long after,List<Map<String,Object>> rows) { when(jdbc.queryForList(PAGE,candidate,after)).thenReturn(rows); }
    private void apply() { ReflectionTestUtils.invokeMethod(service,"applyRecords",candidate); }
}
