package com.prototype.vulnwatch.service;

import com.prototype.vulnwatch.domain.*;
import com.prototype.vulnwatch.repo.AssetRepository;
import java.util.*;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

/** Explicit application association; package versions remain document evidence. */
@Service
public class BomApplicationService {
    private final AssetRepository assets;
    private final BomSourceService sources;
    private final TenantWorkRunner work;
    private final JdbcTemplate jdbc;
    public BomApplicationService(AssetRepository assets,BomSourceService sources,TenantWorkRunner work,JdbcTemplate jdbc) {
        this.assets=assets;this.sources=sources;this.work=work;this.jdbc=jdbc;
    }
    public record Application(UUID id,String name,String identifier) { }
    public record Selection(UUID applicationId,UUID creationKey,String name,BomType bomType,String scope,String source) { }
    public record Binding(UUID applicationId,String assetName,String assetIdentifier,UUID sourceId,String scope) { }
    public List<Application> list(Tenant tenant) {
        return work.runScoped(tenant,() -> assets.findByTenant(tenant).stream()
                .filter(a -> a.getType()==AssetType.APPLICATION && a.getState()==AssetState.ACTIVE)
                .sorted(Comparator.comparing(Asset::getName)).map(a -> new Application(a.getId(),a.getName(),a.getIdentifier())).toList());
    }
    public Binding bind(Tenant tenant,Selection request) {
        if(request.bomType()==null || request.scope()==null || !request.scope().matches("[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}")
                || request.source()==null || !request.source().matches("[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}"))
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"Choose a BOM type, scope and source name (letters, numbers, dot, dash or underscore).");
        if(request.applicationId()==null && (request.creationKey()==null || request.name()==null || request.name().isBlank() || request.name().length()>255))
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,"A new application requires a name and creation key.");
        return work.runScoped(tenant,() -> {
            String lock=tenant.getId()+":application:"+(request.applicationId()!=null?request.applicationId():request.creationKey());
            jdbc.queryForObject("select pg_advisory_xact_lock(hashtextextended(?,0))",Object.class,lock);
            Asset app;
            if(request.applicationId()!=null) app=assets.findById(request.applicationId())
                    .filter(a -> a.getTenant().getId().equals(tenant.getId()) && a.getType()==AssetType.APPLICATION && a.getState()==AssetState.ACTIVE)
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND,"Application not found"));
            else {
                String identifier="urn:scoutgrid:application:"+request.creationKey();
                app=assets.findByIdentifier(identifier).orElseGet(() -> {
                    Asset created=new Asset();created.setTenant(tenant);created.setType(AssetType.APPLICATION);
                    created.setState(AssetState.ACTIVE);created.setName(request.name().trim());created.setIdentifier(identifier);
                    return assets.saveAndFlush(created);
                });
                if(!app.getTenant().getId().equals(tenant.getId())) throw new ResponseStatusException(HttpStatus.NOT_FOUND,"Application not found");
            }
            String scope=request.scope().toLowerCase(Locale.ROOT), source=request.source().toLowerCase(Locale.ROOT);
            String key="application:"+app.getId()+":"+request.bomType()+":"+scope+":"+source;
            try {
                var bound=sources.resolve(tenant,new BomSourceService.SourceRequest(request.bomType(),null,key,app.getId(),null,scope+" / "+source,BomSourceCompleteness.PARTIAL),Set.of());
                return new Binding(app.getId(),app.getName(),app.getIdentifier(),bound.getId(),scope);
            } catch(java.io.IOException e) { throw new ResponseStatusException(HttpStatus.BAD_REQUEST,e.getMessage()); }
        });
    }
}
