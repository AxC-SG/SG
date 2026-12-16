package com.prototype.vulnwatch.service;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.persistence.EntityManager;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.*;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.transaction.PlatformTransactionManager;

class IntelligencePublicationDigestTest {
    @Test void pagedDigestPreservesReviewedBytesAcrossGapsNullsAndPageBoundaries() throws Exception {
        JdbcTemplate jdbc=mock(JdbcTemplate.class);
        var service=new IntelligencePublicationService(jdbc,new ObjectMapper(),mock(ObservationIngestionService.class),
                mock(VexAssertionService.class),mock(EntityManager.class),BackgroundTaskExecutionPolicy.allowAll(),mock(PlatformTransactionManager.class));
        UUID candidate=UUID.randomUUID(),base=UUID.randomUUID(),run=UUID.randomUUID();
        var sqlArray=mock(java.sql.Array.class);when(sqlArray.getArray()).thenReturn(new UUID[]{run});
        when(jdbc.queryForMap(anyString(),eq(candidate))).thenReturn(Map.of("base_release_id",base,"expanded_run_ids",sqlArray));
        var hash=MessageDigest.getInstance("SHA-256");
        hash.update(IntelligenceStagingService.POLICY_VERSION.getBytes(StandardCharsets.UTF_8));
        hash.update(base.toString().getBytes(StandardCharsets.UTF_8));hash.update(run.toString().getBytes(StandardCharsets.UTF_8));
        var rows=new ArrayList<Object[]>();
        for(int i=0;i<1002;i++) {
            Object[] row={run,"OBSERVATION","CVE-2099-12345",i%2==0?null:candidate,"osv","{\"details\":\"λ"+i+"\"}","VALID",3L*(i+1)};
            rows.add(row);
            for(int j=0;j<7;j++) {byte[] bytes=String.valueOf(row[j]).getBytes(StandardCharsets.UTF_8);hash.update(ByteBuffer.allocate(4).putInt(bytes.length).array());hash.update(bytes);}
        }
        AtomicInteger page=new AtomicInteger();
        doAnswer(invocation->{
            int n=page.getAndIncrement();assertTrue(n<3,"keyset pagination must terminate");
            var connection=mock(Connection.class);var statement=mock(PreparedStatement.class);
            when(connection.prepareStatement(anyString())).thenAnswer(call->{
                String sql=call.getArgument(0);assertTrue(sql.contains("page as materialized"));assertTrue(sql.contains("limit 1000"));return statement;
            });
            invocation.<PreparedStatementCreator>getArgument(0).createPreparedStatement(connection);
            verify(statement).setObject(1,candidate);verify(statement).setLong(2,n==0?0L:n==1?3000L:3006L);
            for(Object[] values:rows.subList(n==0?0:n==1?1000:1002,n==0?1000:1002)) {
                var result=mock(ResultSet.class);
                when(result.getObject(anyInt())).thenAnswer(call->values[call.<Integer>getArgument(0)-1]);
                when(result.getLong(8)).thenReturn((Long)values[7]);
                invocation.<RowCallbackHandler>getArgument(1).processRow(result);
            }
            return null;
        }).when(jdbc).query(any(PreparedStatementCreator.class),any(RowCallbackHandler.class));
        assertEquals(HexFormat.of().formatHex(hash.digest()),ReflectionTestUtils.invokeMethod(service,"digest",candidate));
        assertEquals(3,page.get());
    }
}
