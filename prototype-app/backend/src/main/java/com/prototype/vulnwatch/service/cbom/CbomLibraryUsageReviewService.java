package com.prototype.vulnwatch.service.cbom;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.Tenant;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.server.ResponseStatusException;

/** Analyst source reviews are append-only assurance claims, bound to one active tenant/app/BOM/library version.
 * They never assert runtime execution or change the platform library catalog. */
@Service
public class CbomLibraryUsageReviewService {
    public enum Usage { DEVELOPMENT_ONLY, CLASSICAL_PUBLIC_KEY, NON_SECURITY_HASH }
    public record Source(String repository, String revision, String path, int line, String sha256) { }
    public record Review(UUID bomId, String checksum, Usage usage, String reason,
                         List<Source> sources, List<UUID> algorithmIds) { }
    public record Stored(Review review, String reviewedBy) { }
    private final JdbcTemplate jdbc;
    private final ObjectMapper mapper;
    private final CryptoLibraryCatalogService libraries;
    public CbomLibraryUsageReviewService(JdbcTemplate jdbc, ObjectMapper mapper, CryptoLibraryCatalogService libraries) { this.jdbc=jdbc; this.mapper=mapper; this.libraries=libraries; }

    static void validate(Review review) {
        if (review==null || review.bomId()==null || !hex(review.checksum(),64) || review.usage()==null
                || review.reason()==null || review.reason().isBlank() || review.reason().length()>4000
                || review.sources()==null || review.sources().isEmpty() || review.sources().size()>30
                || review.algorithmIds()==null || review.algorithmIds().size()>30) invalid("A revision-bound review with source evidence is required");
        for (Source s:review.sources()) {
            if (s==null || !https(s.repository()) || !pinned(s.revision()) || s.path()==null || s.path().isBlank()
                    || s.path().length()>1000 || s.path().startsWith("/") || s.path().contains("\\")
                    || Arrays.asList(s.path().split("/")).contains("..") || s.line()<1 || !hex(s.sha256(),64))
                invalid("Source evidence needs an HTTPS repository, pinned source revision, relative file, line and SHA-256");
        }
        if ((review.usage()==Usage.DEVELOPMENT_ONLY) != review.algorithmIds().isEmpty())
            invalid("Development-only reviews have no runtime algorithms; other reviews must identify their algorithms");
    }
    private static boolean pinned(String revision) { return hex(revision,40) || (revision!=null && revision.matches("npm:[@a-zA-Z0-9._/-]+@[0-9]+\\.[0-9]+\\.[0-9]+(?:[-+][a-zA-Z0-9.-]+)?")); }
    private static boolean hex(String text,int length) {return text!=null && text.matches("[a-fA-F0-9]{"+length+"}");}
    private static boolean https(String text) { try {var u=URI.create(text);return "https".equals(u.getScheme()) && u.getHost()!=null && u.getUserInfo()==null;} catch(Exception e){return false;} }
    private static void invalid(String reason) {throw new ResponseStatusException(HttpStatus.BAD_REQUEST,reason);}

    @Transactional
    public void record(Tenant tenant,UUID assetId,UUID componentId,Review review,String actor) {
        validate(review);
        // Source row lock fences replacement during validation and append. No existing claim is overwritten.
        var rows=jdbc.queryForList("""
            select c.source_bom_id, b.checksum_sha256, c.library_purl from cbom_components c
            join bom_ingestion_records b on b.id=c.source_bom_id and b.tenant_id=c.tenant_id
            where c.tenant_id=? and c.asset_id=? and c.id=? and c.asset_type='LIBRARY' and c.active
              and b.status='ACTIVE' and b.id=? for share of b,c
            """,tenant.getId(),assetId,componentId,review.bomId());
        if(rows.isEmpty()) throw new ResponseStatusException(HttpStatus.NOT_FOUND,"Active application library revision not found");
        var purl = CryptoLibraryCatalogService.Purl.parse((String)rows.get(0).get("library_purl")).orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST,"A versioned catalog library is required"));
        if(libraries.catalog().stream().noneMatch(entry->purl.type().equals(entry.purlType())&&purl.name().equals(entry.purlName())
                &&entry.assessmentScope()==CryptoLibraryCatalogService.AssessmentScope.CONTEXT_REQUIRED)) invalid("Source usage reviews apply only to context-required libraries");
        if(!Objects.equals(rows.get(0).get("checksum_sha256"),review.checksum()))
            throw new ResponseStatusException(HttpStatus.CONFLICT,"CBOM checksum changed; review its current evidence");
        for(UUID algorithm:review.algorithmIds()) {
            if(algorithm==null) invalid("Algorithm reference is required");
            var types=jdbc.queryForList("""
                select quantum_class,crypto_function_class from cbom_components
                 where tenant_id=? and asset_id=? and source_bom_id=? and id=? and active and asset_type='ALGORITHM'
                """,tenant.getId(),assetId,review.bomId(),algorithm);
            if(types.size()!=1 || !matches(review.usage(),String.valueOf(types.get(0).get("quantum_class")),
                    String.valueOf(types.get(0).get("crypto_function_class")))) invalid("Usage does not match a classified algorithm in this active CBOM");
        }
        var runs=jdbc.queryForList("""
            select id from cbom_assessment_runs where tenant_id=? and bom_id=? and artifact_checksum=? and status='SUCCEEDED'
             order by completed_at desc nulls last,created_at desc limit 1
            """,UUID.class,tenant.getId(),review.bomId(),review.checksum());
        if(runs.isEmpty()) throw new ResponseStatusException(HttpStatus.CONFLICT,"Complete the CBOM assessment before recording a source review");
        try {
            String payload=mapper.writeValueAsString(new Stored(review,actor));
            String digest=HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(payload.getBytes(StandardCharsets.UTF_8)));
            String claim="library.usage.review."+digest;
            if(Boolean.TRUE.equals(jdbc.queryForObject("select exists(select 1 from cbom_claim_assurances where tenant_id=? and cbom_component_id=? and claim_path=?)",Boolean.class,tenant.getId(),componentId,claim))) return;
            jdbc.update("""
                insert into cbom_claim_assurances(id,tenant_id,assessment_run_id,cbom_component_id,claim_path,assurance_level,evidence_state,explanation)
                values(?,?,?,?,?,'CORROBORATED','SUPPORTED',?) on conflict do nothing
                """,UUID.randomUUID(),tenant.getId(),runs.get(0),componentId,claim,payload);
        } catch(ResponseStatusException e){throw e;} catch(Exception e){throw new IllegalStateException("Could not record source usage review",e);}
    }
    static boolean matches(Usage usage,String quantum,String function) {
        return switch(usage) {
            case CLASSICAL_PUBLIC_KEY -> "QUANTUM_VULNERABLE".equals(quantum) && Set.of("SIGNATURE","KEY_ESTABLISHMENT","ENCRYPTION").contains(function);
            case NON_SECURITY_HASH -> "HASH_MAC".equals(function) && Set.of("CLASSICALLY_WEAK","QUANTUM_SAFE_SYMMETRIC").contains(quantum);
            case DEVELOPMENT_ONLY -> false;
        };
    }
    public Map<UUID,Stored> current(Tenant tenant,UUID assetId) { return standing(tenant,assetId).current(); }

    /** The latest review per library: those that still describe the active CBOM, and why each other one needs renewal. */
    record Standing(Map<UUID,Stored> current,Map<UUID,String> renew) { }

    Standing standing(Tenant tenant,UUID assetId) {
        Map<UUID,Stored> result=new LinkedHashMap<>();
        Map<UUID,String> renew=new LinkedHashMap<>();
        Set<UUID> seen=new HashSet<>();
        jdbc.query("""
            select c.id,a.explanation,b.id,b.checksum_sha256,a.assurance_level,a.evidence_state from cbom_claim_assurances a
             join cbom_assessment_runs r on r.id=a.assessment_run_id and r.tenant_id=a.tenant_id
             join cbom_components c on c.id=a.cbom_component_id and c.tenant_id=a.tenant_id and c.source_bom_id=r.bom_id
             join bom_ingestion_records b on b.id=c.source_bom_id and b.tenant_id=c.tenant_id
             where a.tenant_id=? and c.asset_id=? and c.active and c.asset_type='LIBRARY' and b.status='ACTIVE'
               and r.status='SUCCEEDED' and a.claim_path like 'library.usage.review.%'
             order by a.created_at desc,a.id desc
            """,rs->{
                UUID id=rs.getObject(1,UUID.class);if(!seen.add(id))return;
                if(!"CORROBORATED".equals(rs.getString(5)) || !"SUPPORTED".equals(rs.getString(6)))return;
                try {Stored stored=mapper.readValue(rs.getString(2),Stored.class);validate(stored.review());
                    if(!Objects.equals(stored.review().bomId(),rs.getObject(3,UUID.class)) || !Objects.equals(stored.review().checksum(),rs.getString(4)))
                        renew.put(id,"the CBOM changed since");
                    else if(!algorithmsCurrent(tenant,assetId,stored.review()))renew.put(id,"an algorithm it names is classified differently now or is gone");
                    else result.put(id,stored);
                }catch(Exception malformed){/* It cannot clear an assessment gap. */ renew.put(id,"it can no longer be read");}
            },tenant.getId(),assetId);
        return new Standing(result,renew);
    }
    static CryptoLibraryCatalogService.Assessment markForRenewal(CryptoLibraryCatalogService.Assessment base,String cause) {
        return cause==null ? base : base.with(base.status(),base.reason()+" An earlier usage review no longer applies because "+cause+"; review the use again.");
    }
    private boolean algorithmsCurrent(Tenant tenant,UUID assetId,Review review) {
        for(UUID algorithm:review.algorithmIds()) {
            var rows=jdbc.queryForList("select quantum_class,crypto_function_class from cbom_components where tenant_id=? and asset_id=? and source_bom_id=? and id=? and active and asset_type='ALGORITHM'",tenant.getId(),assetId,review.bomId(),algorithm);
            if(rows.size()!=1 || !matches(review.usage(),String.valueOf(rows.get(0).get("quantum_class")),String.valueOf(rows.get(0).get("crypto_function_class"))))return false;
        }
        return true;
    }
    static CryptoLibraryCatalogService.Assessment combineSources(CryptoLibraryCatalogService.Assessment first,
                                                                  CryptoLibraryCatalogService.Assessment next) {
        // Every active source for the same library/version must be reviewed. One reviewed copy cannot clear another gap.
        if (first.status()==CryptoLibraryCatalogService.LibraryStatus.UNKNOWN) return first;
        if (next.status()==CryptoLibraryCatalogService.LibraryStatus.UNKNOWN) return next;
        if (first.status()==CryptoLibraryCatalogService.LibraryStatus.UPGRADE_NEEDED) return first;
        if (next.status()==CryptoLibraryCatalogService.LibraryStatus.UPGRADE_NEEDED) return next;
        return first;
    }
    static CryptoLibraryCatalogService.Assessment apply(CryptoLibraryCatalogService.Assessment base,Stored stored) {
        if(base.status()!=CryptoLibraryCatalogService.LibraryStatus.UNKNOWN || stored==null)return base;
        return new CryptoLibraryCatalogService.Assessment(base.library(),base.version(),CryptoLibraryCatalogService.LibraryStatus.USAGE_ASSESSED,
                describe(stored),null,base.libraryKey());
    }
    static String describe(Stored stored) {
        String scope=switch(stored.review().usage()) {
            case DEVELOPMENT_ONLY -> "Development-only source dependency; production execution is not asserted.";
            case CLASSICAL_PUBLIC_KEY -> "Classical public-key usage assessed; post-quantum migration is still required.";
            case NON_SECURITY_HASH -> "Non-security hash usage assessed; this does not declare PQC capability.";
        };
        String sources=stored.review().sources().stream().map(s->s.path()+":"+s.line()+" @ "+(s.revision().startsWith("npm:") ? s.revision() : s.revision().substring(0,12))).distinct().reduce((a,b)->a+"; "+b).orElse("");
        return scope+" "+stored.review().reason()+" Sources: "+sources;
    }
    public static String displayExplanation(String claim,String text,ObjectMapper mapper) {
        if(!claim.startsWith("library.usage.review."))return text;
        try{return describe(mapper.readValue(text,Stored.class));}catch(Exception e){return "Source usage review could not be read; it does not establish PQC capability.";}
    }
}
