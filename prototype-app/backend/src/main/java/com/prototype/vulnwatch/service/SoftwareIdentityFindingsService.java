package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.domain.Finding;
import com.prototype.vulnwatch.dto.FindingPageResponse;
import com.prototype.vulnwatch.repo.FindingRepository;
import java.util.*;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.server.ResponseStatusException;

/** Uses the same active-component / open-finding scope as software identity counts. */
@Service
public class SoftwareIdentityFindingsService {
    private static final String SCOPE="""
        from findings f join inventory_components c on c.id=f.component_id and c.tenant_id=f.tenant_id
        where f.tenant_id=? and c.software_identity_id=? and c.component_status='ACTIVE' and f.status='OPEN'
        """;
    private final JdbcTemplate jdbc;
    private final FindingRepository findings;
    private final FindingQueryService mapper;
    private final TenantSchemaExecutionService schemas;
    private final TransactionTemplate read;
    public SoftwareIdentityFindingsService(JdbcTemplate jdbc,FindingRepository findings,
            FindingQueryService mapper,TenantSchemaExecutionService schemas,PlatformTransactionManager manager) {
        this.jdbc=jdbc;this.findings=findings;this.mapper=mapper;this.schemas=schemas;
        read=new TransactionTemplate(manager);read.setReadOnly(true);
        read.setIsolationLevel(org.springframework.transaction.TransactionDefinition.ISOLATION_REPEATABLE_READ);
    }
    public FindingPageResponse list(Tenant tenant,UUID identity,int page,int size) {
        int boundedPage=Math.max(0,page), boundedSize=Math.max(1,Math.min(200,size));
        return schemas.run(tenant,() -> read.execute(status -> {
            boolean associated=Boolean.TRUE.equals(jdbc.queryForObject("select exists(select 1 from inventory_components where tenant_id=? and software_identity_id=?)",Boolean.class,tenant.getId(),identity));
            if(!associated) throw new ResponseStatusException(HttpStatus.NOT_FOUND,"Software identity not found in this tenant");
            long total=Objects.requireNonNull(jdbc.queryForObject("select count(*) "+SCOPE,Long.class,tenant.getId(),identity));
            var ids=jdbc.queryForList("select f.id "+SCOPE+" order by f.updated_at desc,f.id limit ? offset ?",UUID.class,tenant.getId(),identity,boundedSize,(long)boundedPage*boundedSize);
            Map<UUID,Finding> byId=ids.isEmpty()?Map.of():findings.findAllById(ids).stream()
                    .filter(f->tenant.getId().equals(f.getTenant().getId())).collect(Collectors.toMap(Finding::getId,Function.identity()));
            var items=ids.stream().map(byId::get).filter(Objects::nonNull).map(mapper::toResponse).toList();
            return new FindingPageResponse(items,boundedPage,boundedSize,total,(int)((total+boundedSize-1)/boundedSize),null);
        }));
    }
}
