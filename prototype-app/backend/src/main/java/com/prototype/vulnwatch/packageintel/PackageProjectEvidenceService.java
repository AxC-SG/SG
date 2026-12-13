package com.prototype.vulnwatch.packageintel;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.util.UUID;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/** Shared project cache: tenant relationships are never stored here. HTTP is outside transactions. */
@Service
public class PackageProjectEvidenceService {
    private final JdbcTemplate jdbc;
    private final DepsDevClient client;
    private final ObjectMapper mapper;
    public PackageProjectEvidenceService(@Qualifier("platformJdbcTemplate") JdbcTemplate jdbc,DepsDevClient client,ObjectMapper mapper){this.jdbc=jdbc;this.client=client;this.mapper=mapper;}
    public JsonNode get(String project) {
        DepsDevClient.validateProject(project);
        var cached=jdbc.queryForList("select payload::text from platform.package_project_evidence where project_key=? and checked_at>now()-interval '24 hours'",String.class,project);
        if(!cached.isEmpty()) return parse(cached.get(0));
        UUID lease=UUID.randomUUID();
        int acquired=jdbc.update("""
            insert into platform.package_project_evidence(project_key,lease_id,lease_until) values(?,?,now()+interval '30 seconds')
            on conflict(project_key) do update set lease_id=excluded.lease_id,lease_until=excluded.lease_until
            where package_project_evidence.lease_until is null or package_project_evidence.lease_until<now()
            """,project,lease);
        if(acquired==0) throw new DepsDevClient.ProviderFailure(503);
        try {
            JsonNode value=client.project(project);
            jdbc.update("update platform.package_project_evidence set payload=?::jsonb,checked_at=now(),lease_id=null,lease_until=null where project_key=? and lease_id=? and lease_until>now()",value.toString(),project,lease);
            return value;
        }catch(RuntimeException e){jdbc.update("update platform.package_project_evidence set lease_until=now()+interval '1 minute' where project_key=? and lease_id=?",project,lease);throw e;}
    }
    private JsonNode parse(String json){try{return mapper.readTree(json);}catch(Exception e){throw new IllegalStateException(e);}}
}
