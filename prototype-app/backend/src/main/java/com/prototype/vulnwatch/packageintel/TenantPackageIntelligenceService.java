package com.prototype.vulnwatch.packageintel;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.Tenant;
import com.prototype.vulnwatch.dto.PackageLifecycle;
import com.prototype.vulnwatch.service.TenantSchemaExecutionService;
import java.time.Duration;
import java.time.Instant;
import java.util.*;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

@Service
public class TenantPackageIntelligenceService {
    private final JdbcTemplate jdbc;
    private final TenantSchemaExecutionService schemas;
    private final PackagePlatformStore platform;
    private final ObjectMapper mapper;
    private final org.springframework.transaction.support.TransactionTemplate transactions;
    public TenantPackageIntelligenceService(JdbcTemplate jdbc,TenantSchemaExecutionService schemas,PackagePlatformStore platform,ObjectMapper mapper) {
        this.jdbc=jdbc;this.schemas=schemas;this.platform=platform;this.mapper=mapper;
        this.transactions=new org.springframework.transaction.support.TransactionTemplate(new org.springframework.jdbc.datasource.DataSourceTransactionManager(java.util.Objects.requireNonNull(jdbc.getDataSource())));
        this.transactions.setTimeout(10);
    }
    public record Policy(boolean enabled,List<String> publicPurlPrefixes,long revision,boolean automaticPublic,List<String> excludedPurlPrefixes) {
        public Policy(boolean enabled,List<String> prefixes,long revision) { this(enabled,prefixes,revision,false,List.of()); }
        public Policy { publicPurlPrefixes=publicPurlPrefixes==null?List.of():List.copyOf(publicPurlPrefixes); excludedPurlPrefixes=excludedPurlPrefixes==null?List.of():List.copyOf(excludedPurlPrefixes); }
    }
    public record Evidence(UUID componentId,String purl,String state,String reason,UUID snapshotId,Instant checkedAt,JsonNode evidence,UUID assessedSnapshotId,Instant assessedAt) { }
    public record Subject(UUID id,String purl,String license) { }
    private boolean ready() {return Boolean.TRUE.equals(jdbc.queryForObject("select to_regclass('package_lookup_policies') is not null",Boolean.class));}
    public Policy policy(Tenant tenant) {return schemas.run(tenant,() -> {
        if(!ready()) return new Policy(false,List.of(),0);
        var rows=jdbc.queryForList("select enabled,public_purl_prefixes::text,revision,automatic_public,excluded_purl_prefixes::text from package_lookup_policies where tenant_id=?",tenant.getId());
        if(rows.isEmpty()) return new Policy(false,List.of(),0);
        var row=rows.get(0);return new Policy(Boolean.TRUE.equals(row.get("enabled")),strings(parse((String)row.get("public_purl_prefixes"))),((Number)row.get("revision")).longValue(),Boolean.TRUE.equals(row.get("automatic_public")),strings(parse((String)row.get("excluded_purl_prefixes"))));
    });}
    public Policy policy(Tenant tenant,Policy policy,String actor) {return schemas.run(tenant,() -> transactions.execute(status -> {
        if(!ready()) throw unavailable();
        if(policy.publicPurlPrefixes().size()>2000 || policy.excludedPurlPrefixes().size()>2000) throw bad("Choose at most 2000 public approvals and 2000 exclusions");
        for(String prefix:policy.publicPurlPrefixes()) {
            if(prefix==null || !prefix.endsWith("@")) throw bad("Each public package prefix must end with @");
            try {PackageCoordinate.fromPurl(prefix+"0");}catch(IllegalArgumentException e){throw bad(e.getMessage());}
        }
        for(String prefix:policy.excludedPurlPrefixes()) {
            if(prefix==null || (!prefix.endsWith("@") && !prefix.endsWith("/"))) throw bad("Exclusions must end in @ for a package or / for a namespace");
            try {PackageCoordinate.fromPurl(prefix+(prefix.endsWith("/")?"policy-check@0":"0"));}catch(IllegalArgumentException e){throw bad(e.getMessage());}
        }
        int changed=jdbc.update("""
            insert into package_lookup_policies(tenant_id,enabled,public_purl_prefixes,actor) select ?,?,?::jsonb,? where ?=0
            on conflict(tenant_id) do update set enabled=excluded.enabled,public_purl_prefixes=excluded.public_purl_prefixes,
            revision=package_lookup_policies.revision+1,updated_at=now(),actor=excluded.actor where package_lookup_policies.revision=?
            """,tenant.getId(),policy.enabled(),json(policy.publicPurlPrefixes()),actor,policy.revision(),policy.revision());
        // Existing policies need an UPDATE (the INSERT's initial-version guard intentionally produces no row).
        if(changed==0 && policy.revision()>0) changed=jdbc.update("update package_lookup_policies set enabled=?,public_purl_prefixes=?::jsonb,revision=revision+1,updated_at=now(),actor=? where tenant_id=? and revision=?",policy.enabled(),json(policy.publicPurlPrefixes()),actor,tenant.getId(),policy.revision());
        if(changed==0) throw new ResponseStatusException(HttpStatus.CONFLICT,"Package lookup policy changed; reload before saving");
        jdbc.update("update package_lookup_policies set automatic_public=?,excluded_purl_prefixes=?::jsonb,scan_after=null,next_scan_at=now() where tenant_id=?",policy.automaticPublic(),json(policy.excludedPurlPrefixes()),tenant.getId());
        Policy saved=policy(tenant);
        jdbc.update("insert into package_lookup_policy_history(tenant_id,revision,enabled,public_purl_prefixes,actor) values(?,?,?,?::jsonb,?)",tenant.getId(),saved.revision(),saved.enabled(),json(saved.publicPurlPrefixes()),actor);
        jdbc.update("update package_lookup_policy_history set automatic_public=?,excluded_purl_prefixes=?::jsonb where tenant_id=? and revision=?",saved.automaticPublic(),json(saved.excludedPurlPrefixes()),tenant.getId(),saved.revision());
        return saved;
    }));}
    private Subject subject(Tenant tenant,UUID component) {
        var rows=jdbc.query("select id,purl,license from inventory_components where tenant_id=? and id=? and component_status='ACTIVE'",(rs,n)->new Subject(rs.getObject(1,UUID.class),rs.getString(2),rs.getString(3)),tenant.getId(),component);
        if(rows.isEmpty()) throw new ResponseStatusException(HttpStatus.NOT_FOUND,"Active software component not found");
        return rows.get(0);
    }
    public Evidence component(Tenant tenant,UUID id,boolean request) {return schemas.run(tenant,() -> {
        Subject subject=subject(tenant,id);
        if(!ready() || !platform.ready()) return empty(subject,"UNSUPPORTED","Package intelligence is not installed");
        Policy policy=policy(tenant);
        PackageCoordinate coordinate;
        try {coordinate=PackageCoordinate.fromPurl(subject.purl());}catch(IllegalArgumentException e){return empty(subject,"UNSUPPORTED",e.getMessage());}
        if(!allowed(tenant,subject.id(),subject.purl(),policy))
            return empty(subject,"UNSUPPORTED","External lookup is not permitted for this package");
        var mappings=jdbc.queryForList("select package_id,original_purl,policy_revision from component_package_mappings where tenant_id=? and component_id=?",tenant.getId(),id);
        UUID packageId=null;
        if(!mappings.isEmpty() && subject.purl().equals(mappings.get(0).get("original_purl")) && ((Number)mappings.get(0).get("policy_revision")).longValue()==policy.revision()) packageId=(UUID)mappings.get(0).get("package_id");
        if(request) {
            if(!platform.enabled()) return empty(subject,"UNSUPPORTED","Platform package fetching is disabled");
            packageId=platform.demand(coordinate);
            jdbc.update("""
                insert into component_package_mappings(tenant_id,component_id,package_id,original_purl,policy_revision) values(?,?,?,?,?)
                on conflict(tenant_id,component_id) do update set package_id=excluded.package_id,original_purl=excluded.original_purl,policy_revision=excluded.policy_revision
                """,tenant.getId(),id,packageId,subject.purl(),policy.revision());
            platform.subscribe(packageId,tenant.getId());
        }
        if(packageId==null) return empty(subject,"PENDING","Package evidence has not been requested");
        var published=platform.read(packageId);
        if(published==null || published.snapshotId()==null) return empty(subject,published!=null && Set.of("FAILED","NOT_FOUND").contains(published.fetchState())?"FAILED":"PENDING","No published evidence; this is not a clean security result");
        if(published.withdrawn()) return empty(subject,"UNSUPPORTED","Published evidence was withdrawn");
        boolean stale=published.checkedAt()==null || Duration.between(published.checkedAt(),Instant.now()).toHours()>=24;
        boolean failedRefresh=Set.of("FAILED","NOT_FOUND").contains(Objects.toString(published.fetchState(),""));
        String state=stale?"STALE":failedRefresh?"PARTIAL":published.evidence().path("warnings").isEmpty()?"ENRICHED":"PARTIAL";
        var tenantEvidence=published.evidence().deepCopy();
        if(tenantEvidence instanceof com.fasterxml.jackson.databind.node.ObjectNode object && tenantEvidence.has("upstreamGraph")) {
            try {object.set("dependencyComparison",compareDirectDependencies(tenant,id,tenantEvidence.path("upstreamGraph")));}
            catch(org.springframework.dao.DataAccessException unavailable) {
                object.withArray("warnings").add("IMPORTED_GRAPH_COMPARISON_UNAVAILABLE");
                if(!state.equals("STALE")) state="PARTIAL";
            }
        }
        var assessed=jdbc.queryForList("select snapshot_id,assessed_at from package_assessments where tenant_id=? and component_id=? and policy_revision=?",tenant.getId(),id,policy.revision());
        UUID assessedId=assessed.isEmpty()?null:(UUID)assessed.get(0).get("snapshot_id");
        Instant assessedAt=assessed.isEmpty()?null:((java.sql.Timestamp)assessed.get(0).get("assessed_at")).toInstant();
        return new Evidence(id,subject.purl(),state,failedRefresh?"Latest provider refresh failed; prior evidence is retained":"Package metadata is separate from published vulnerability assessments",published.snapshotId(),published.checkedAt(),tenantEvidence,assessedId,assessedAt);
    });}
    public List<Evidence> software(Tenant tenant,UUID identity,boolean refresh) {return schemas.run(tenant,() -> {
        if(!Boolean.TRUE.equals(jdbc.queryForObject("select exists(select 1 from inventory_components where software_identity_id=? and tenant_id=? and component_status='ACTIVE')",Boolean.class,identity,tenant.getId())))
            throw new ResponseStatusException(HttpStatus.NOT_FOUND,"Software identity not found");
        var ids=jdbc.queryForList("select distinct on (coalesce(purl,id::text)) id from inventory_components where tenant_id=? and software_identity_id=? and component_status='ACTIVE' order by coalesce(purl,id::text),id limit 50",UUID.class,tenant.getId(),identity);
        return ids.stream().map(id->component(tenant,id,refresh)).toList();
    });}
    private JsonNode compareDirectDependencies(Tenant tenant,UUID component,JsonNode graph) {
        String comparisonSql="""
            select distinct target.purl from bom_component_contributions claim
            join bom_ingestion_records document on document.id=claim.bom_id and document.status='ACTIVE'
            join bom_component_relationships edge on edge.tenant_id=claim.tenant_id and edge.bom_id=claim.bom_id
              and edge.source_component_id=claim.bom_component_id and edge.relationship_type='DEPENDS_ON'
            left join bom_components target on target.id=edge.target_component_id and target.tenant_id=edge.tenant_id
            where claim.tenant_id=? and claim.inventory_component_id=? and claim.contribution_state<>'WITHDRAWN'
            order by target.purl nulls last limit 2001
            """;
        var imported=jdbc.query(connection->{
            var statement=connection.prepareStatement(comparisonSql);statement.setQueryTimeout(3);
            statement.setObject(1,tenant.getId());statement.setObject(2,component);return statement;
        },(rs,n)->rs.getString(1));
        var declared=new TreeSet<String>();boolean complete=imported.size()<=2000 && graph.path("error").asText().isBlank();
        for(JsonNode node:graph.path("nodes")) if(!node.path("errors").isEmpty()) complete=false;
        for(String purl:imported) try {declared.add(PackageCoordinate.fromPurl(purl).key());}catch(IllegalArgumentException e){complete=false;}
        var upstream=new TreeSet<String>();var nodes=graph.path("nodes");
        for(JsonNode edge:graph.path("edges")) {
            if(edge.path("fromNode").asInt(-1)!=0) continue;
            int target=edge.path("toNode").asInt(-1);
            if(target<0 || target>=nodes.size()){complete=false;continue;}
            if(nodes.get(target).path("bundled").asBoolean()){complete=false;continue;}
            var key=nodes.get(target).path("versionKey");
            upstream.add(key.path("system").asText()+":"+key.path("name").asText()+"@"+key.path("version").asText());
        }
        var suggested=new TreeSet<>(upstream);suggested.removeAll(declared);
        var result=mapper.createObjectNode();result.set("importedDirect",mapper.valueToTree(declared));
        result.set("upstreamDirect",mapper.valueToTree(upstream));result.set("upstreamOnly",mapper.valueToTree(suggested));
        result.put("identityComparisonComplete",complete);result.put("scope","Direct dependency coordinate comparison only; BOM declarations may be incomplete and resolution contexts differ");
        result.put("inventoryChanged",false);return result;
    }
    public record Status(UUID componentId,String state,Instant checkedAt,boolean deprecated,boolean provenanceAvailable,boolean licenseDifference) { }
    public List<Status> statuses(Tenant tenant,List<UUID> ids) {return schemas.run(tenant,() -> {
        if(ids==null || ids.size()>200 || ids.stream().anyMatch(Objects::isNull)) throw bad("Select at most 200 components");
        if(ids.isEmpty() || !ready() || !platform.ready()) return List.of();
        Policy lookupPolicy=policy(tenant);
        String placeholders=String.join(",",Collections.nCopies(ids.size(),"?"));
        var arguments=new ArrayList<Object>();arguments.add(tenant.getId());arguments.addAll(ids);
        return jdbc.query("""
            select ic.id,ic.purl,ic.license,m.original_purl,m.policy_revision,policy.enabled,policy.revision,
            p.snapshot_id,p.checked_at,p.withdrawn,j.state as fetch_state,
            jsonb_build_object('warnings',coalesce(s.payload->'warnings','[]'::jsonb),
              'version',jsonb_build_object('licenses',coalesce(s.payload->'version'->'licenses','[]'::jsonb),
                'isDeprecated',s.payload->'version'->'isDeprecated',
                'attestations',case when jsonb_array_length(coalesce(s.payload->'version'->'attestations','[]'::jsonb))>0 then '[{}]'::jsonb else '[]'::jsonb end))::text as payload
            from inventory_components ic
            left join component_package_mappings m on m.tenant_id=ic.tenant_id and m.component_id=ic.id
            left join package_lookup_policies policy on policy.tenant_id=ic.tenant_id
            left join platform.package_publications p on p.package_id=m.package_id
            left join platform.package_evidence_snapshots s on s.id=p.snapshot_id
            left join platform.package_fetch_jobs j on j.package_id=m.package_id
            where ic.tenant_id=? and ic.component_status='ACTIVE' and ic.id in (
            """+placeholders+")",(rs,n) -> {
                String purl=rs.getString("purl"),state="PENDING";
                JsonNode evidence=rs.getString("payload")==null?mapper.createObjectNode():parse(rs.getString("payload"));
                Instant checked=rs.getTimestamp("checked_at")==null?null:rs.getTimestamp("checked_at").toInstant();
                boolean allowed=lookupPolicy.enabled() && rs.getBoolean("enabled") && lookupPolicy.revision()==rs.getLong("revision") && allowed(tenant,rs.getObject("id",UUID.class),purl,lookupPolicy);
                try {PackageCoordinate.fromPurl(purl);}catch(IllegalArgumentException e){allowed=false;}
                boolean current=purl!=null && purl.equals(rs.getString("original_purl")) && rs.getLong("policy_revision")==rs.getLong("revision");
                if(!allowed || rs.getBoolean("withdrawn")) {state="UNSUPPORTED";evidence=mapper.createObjectNode();checked=null;}
                else if(!current) {evidence=mapper.createObjectNode();checked=null;}
                else if(rs.getObject("snapshot_id")!=null) state=checked==null || Duration.between(checked,Instant.now()).toHours()>=24?"STALE":evidence.path("warnings").isEmpty()?"ENRICHED":"PARTIAL";
                else if(Set.of("FAILED","NOT_FOUND").contains(Objects.toString(rs.getString("fetch_state"),""))) state="FAILED";
                String license=rs.getString("license");var licenses=strings(evidence.path("version").path("licenses"));
                return new Status(rs.getObject("id",UUID.class),state,checked,evidence.path("version").path("isDeprecated").asBoolean(),
                        !evidence.path("version").path("attestations").isEmpty(),license!=null && !license.isBlank() && !licenses.isEmpty() && !licenses.contains(license.trim()));
            },arguments.toArray());
    });}
    /**
     * Maintenance signals from stored public package data, for display only: never use them for findings, scores or remediation.
     * A component without permitted data of its own shows those of a permitted component of this tenant with the same package URL.
     * Reads only, in the caller's tenant schema: it never maps a component or requests a lookup.
     */
    public Map<UUID,PackageLifecycle> lifecycles(Tenant tenant) {
        if(!ready() || !platform.ready()) return Map.of();
        Policy policy=policy(tenant);
        if(!policy.enabled()) return Map.of();
        var sources=componentSources(tenant,policy.revision());
        Set<UUID> permitted=permittedMappings(policy,sources);
        var today=java.time.LocalDate.now(java.time.ZoneOffset.UTC);
        var result=new HashMap<UUID,PackageLifecycle>();
        // jsonb_to_record reads each stored document once; the documents can be large.
        // A version can name a repository the package has since left, so an archived one counts only while the latest release names it too.
        jdbc.query("""
            with demand as materialized (
              select m.package_id,array_agg(m.component_id) as component_ids from component_package_mappings m
              join package_lookup_policies policy on policy.tenant_id=m.tenant_id and policy.enabled and policy.revision=m.policy_revision
              join inventory_components ic on ic.id=m.component_id and ic.tenant_id=m.tenant_id and ic.component_status='ACTIVE' and ic.purl=m.original_purl
              where m.tenant_id=? group by m.package_id
            )
            select demand.component_ids,identity.version as installed_version,p.checked_at,
              e.version->>'publishedAt' as installed_published_at,e.version->>'isDeprecated' as deprecated,e.version->>'deprecatedReason' as deprecated_reason,
              e."upgradeCandidates"#>>'{0,versionKey,version}' as latest_version,e."upgradeCandidates"#>>'{0,publishedAt}' as latest_published_at,
              project.project_key,project.payload#>>'{scorecard,date}' as repository_checked_at,
              jsonb_path_exists(project.payload,'$.scorecard.checks[*] ? (@.name=="Maintained" && @.reason=="project is archived")')
              and (e."candidateEvidence" is null or jsonb_path_exists(e."candidateEvidence",
                '$.relatedProjects[*] ? (@.relationType=="SOURCE_REPO" && @.projectKey.id==$repository)',
                jsonb_build_object('repository',project.project_key))) as repository_archived
            from demand
            join platform.package_identities identity on identity.id=demand.package_id
            join platform.package_publications p on p.package_id=demand.package_id and not p.withdrawn
            join platform.package_evidence_snapshots s on s.id=p.snapshot_id
            cross join lateral jsonb_to_record(s.payload) e(version jsonb,"projectMapping" jsonb,"upgradeCandidates" jsonb,"candidateEvidence" jsonb)
            left join platform.package_project_evidence project on project.project_key=e."projectMapping"#>>'{projectKey,id}'
            """,rs -> {
                var checked=rs.getTimestamp("checked_at");
                var lifecycle=PackageLifecycle.of(new PackageLifecycle.Evidence(rs.getString("installed_version"),rs.getString("installed_published_at"),
                        "true".equals(rs.getString("deprecated")),rs.getString("deprecated_reason"),rs.getString("project_key"),rs.getBoolean("repository_archived"),
                        rs.getString("repository_checked_at"),rs.getString("latest_version"),rs.getString("latest_published_at"),checked==null?null:checked.toInstant()),today);
                for(Object id:(Object[])rs.getArray("component_ids").getArray()) if(permitted.contains((UUID)id)) result.put((UUID)id,lifecycle);
            },tenant.getId());
        addVersionMatches(policy,sources,result);
        return result;
    }
    /** One active or historical component with what its SBOMs say about where it came from. */
    private static final class ComponentSource {
        String purl;boolean active,mapped;
        final List<Map<String,Object>> current=new ArrayList<>(),all=new ArrayList<>();
    }
    private Map<UUID,ComponentSource> componentSources(Tenant tenant,long policyRevision) {
        var result=new HashMap<UUID,ComponentSource>();
        jdbc.query("""
            select ic.id,ic.purl,ic.component_status='ACTIVE' as active,m.component_id is not null as mapped,
              bc.id as claim_id,bc.properties::text,bc.external_references::text,
              coalesce(doc.status='ACTIVE' and claim.contribution_state<>'WITHDRAWN',false) as current_claim
            from inventory_components ic
            left join component_package_mappings m on m.tenant_id=ic.tenant_id and m.component_id=ic.id and m.original_purl=ic.purl and m.policy_revision=?
            left join bom_component_contributions claim on claim.tenant_id=ic.tenant_id and claim.inventory_component_id=ic.id
            left join bom_components bc on bc.id=claim.bom_component_id and bc.tenant_id=claim.tenant_id
            left join bom_ingestion_records doc on doc.id=claim.bom_id and doc.tenant_id=claim.tenant_id
            where ic.tenant_id=? and ic.purl like 'pkg:%'
            """,rs -> {
                var source=result.computeIfAbsent(rs.getObject("id",UUID.class),key -> new ComponentSource());
                source.purl=rs.getString("purl");source.active=rs.getBoolean("active");source.mapped=rs.getBoolean("mapped");
                if(rs.getObject("claim_id")==null) return;
                var row=new HashMap<String,Object>();row.put("properties",rs.getString("properties"));row.put("external_references",rs.getString("external_references"));
                source.all.add(row);if(rs.getBoolean("current_claim")) source.current.add(row);
            },policyRevision,tenant.getId());
        return result;
    }
    /** The components with package data that still pass {@link #allowed}, decided together. */
    private Set<UUID> permittedMappings(Policy policy,Map<UUID,ComponentSource> sources) {
        var approved=new PrefixMatcher(policy.publicPurlPrefixes());var excluded=new PrefixMatcher(policy.excludedPurlPrefixes());
        var result=new HashSet<UUID>();
        sources.forEach((id,source) -> {
            if(source.mapped && source.active && !excluded.matches(source.purl) && permitted(source.purl,policy.automaticPublic(),approved,source.current)) result.add(id);
        });
        return result;
    }
    /** Only identical package URLs match, and never for a package that an exclusion or any SBOM of this tenant, past or present, marks as not public. */
    private void addVersionMatches(Policy policy,Map<UUID,ComponentSource> sources,Map<UUID,PackageLifecycle> result) {
        var stored=new HashMap<String,PackageLifecycle>();
        result.forEach((id,lifecycle) -> stored.put(sources.get(id).purl,lifecycle));
        var excluded=new PrefixMatcher(policy.excludedPurlPrefixes());
        var matches=new HashMap<UUID,ComponentSource>();var names=new HashSet<String>();
        sources.forEach((id,source) -> {
            if(!source.active || result.containsKey(id) || !stored.containsKey(source.purl) || excluded.matches(source.purl)) return;
            matches.put(id,source);names.add(packageName(source.purl));
        });
        if(matches.isEmpty()) return;
        var notPublic=new HashSet<String>();
        for(var source:sources.values()) {
            String name=packageName(source.purl);
            if(!names.contains(name) || notPublic.contains(name)) continue;
            if(namesOtherSource(source.purl) || source.all.stream().anyMatch(this::blocked)) notPublic.add(name);
        }
        matches.forEach((id,source) -> {if(!notPublic.contains(packageName(source.purl))) result.put(id,stored.get(source.purl).asVersionMatch());});
    }
    /** The package URL without version, qualifiers and subpath. */
    private static String packageName(String purl) {
        String value=purl.split("[?#]",2)[0];int version=value.lastIndexOf('@');
        String name=version>value.indexOf('/')+1?value.substring(0,version):value,decoded=PrefixMatcher.decode(name);
        return (decoded==null?name:decoded).toLowerCase(Locale.ROOT);
    }
    private static boolean namesOtherSource(String purl) {
        String value=purl.toLowerCase(Locale.ROOT);
        return value.contains("repository_url=") || value.contains("download_url=") || value.contains("vcs_url=");
    }
    private boolean blocked(Map<String,Object> row) {
        return PublicPackageEligibility.blocked(parse((String)row.get("properties")),parse((String)row.get("external_references")));
    }
    public boolean hasDemand(Tenant tenant,UUID packageId) {return schemas.run(tenant,() -> {
        if(!ready()) return false;
        Policy policy=policy(tenant);
        if(!policy.enabled()) return false;
        var rows=jdbc.queryForList("""
            select ic.id,ic.purl from component_package_mappings m
            join inventory_components ic on ic.id=m.component_id and ic.tenant_id=m.tenant_id
            where m.tenant_id=? and m.package_id=? and m.policy_revision=? and ic.component_status='ACTIVE' and ic.purl=m.original_purl
            """,tenant.getId(),packageId,policy.revision());
        return rows.stream().anyMatch(row -> allowed(tenant,(UUID)row.get("id"),(String)row.get("purl"),policy));
    });}
    private static boolean matchesPrefix(String purl,String prefix) {
        try {return java.net.URLDecoder.decode(purl.replace("+","%2B"),java.nio.charset.StandardCharsets.UTF_8).startsWith(java.net.URLDecoder.decode(prefix.replace("+","%2B"),java.nio.charset.StandardCharsets.UTF_8));}
        catch(IllegalArgumentException e) {return false;}
    }
    /** {@link #matchesPrefix} against a whole list, decoding each prefix once. */
    private static final class PrefixMatcher {
        private final List<String> prefixes=new ArrayList<>();
        PrefixMatcher(List<String> values) {for(String value:values) {String decoded=decode(value);if(decoded!=null) prefixes.add(decoded);}}
        boolean matches(String purl) {String decoded=decode(purl);return decoded!=null && prefixes.stream().anyMatch(decoded::startsWith);}
        private static String decode(String value) {
            try {return java.net.URLDecoder.decode(value.replace("+","%2B"),java.nio.charset.StandardCharsets.UTF_8);}catch(IllegalArgumentException e) {return null;}
        }
    }
    private boolean allowed(Tenant tenant,UUID component,String purl,Policy policy) {
        if(!policy.enabled() || purl==null || policy.excludedPurlPrefixes().stream().anyMatch(prefix -> matchesPrefix(purl,prefix))) return false;
        try {PackageCoordinate.fromPurl(purl);}catch(IllegalArgumentException e){return false;}
        var evidence=jdbc.queryForList("""
            select bc.properties::text,bc.external_references::text from bom_component_contributions claim
            join bom_components bc on bc.id=claim.bom_component_id and bc.tenant_id=claim.tenant_id
            join bom_ingestion_records doc on doc.id=claim.bom_id and doc.tenant_id=claim.tenant_id and doc.status='ACTIVE'
            where claim.tenant_id=? and claim.inventory_component_id=? and claim.contribution_state<>'WITHDRAWN'
            """,tenant.getId(),component);
        return permitted(purl,policy.automaticPublic(),new PrefixMatcher(policy.publicPurlPrefixes()),evidence);
    }
    /** An explicit private, internal or fork marker always refuses; otherwise an approval or public-registry evidence in every SBOM admits. */
    private boolean permitted(String purl,boolean automaticPublic,PrefixMatcher approved,List<Map<String,Object>> evidence) {
        if(evidence.stream().anyMatch(this::blocked)) return false;
        if(approved.matches(purl)) return true;
        return automaticPublic && !evidence.isEmpty() && evidence.stream().allMatch(row -> PublicPackageEligibility.eligible(purl,parse((String)row.get("properties")),parse((String)row.get("external_references"))));
    }
    public void scan(Tenant tenant) {schemas.run(tenant,() -> {
        if(!ready() || !policy(tenant).enabled()) return;
        var batch=jdbc.queryForList("""
            select ic.id from inventory_components ic join package_lookup_policies p on p.tenant_id=ic.tenant_id
            where ic.tenant_id=? and ic.component_status='ACTIVE' and p.enabled and p.next_scan_at<=now()
            and (p.scan_after is null or ic.id>p.scan_after) order by ic.id limit 25
            """,UUID.class,tenant.getId());
        for(UUID id:batch) assess(tenant,id);
        if(batch.size()<25) jdbc.update("update package_lookup_policies set scan_after=null,next_scan_at=now()+interval '10 minutes' where tenant_id=?",tenant.getId());
        else jdbc.update("update package_lookup_policies set scan_after=? where tenant_id=?",batch.get(batch.size()-1),tenant.getId());
    });}
    /** Publication delivery is bounded and resumable independently of the full inventory scan. */
    public void consumePublication(Tenant tenant) {schemas.run(tenant,() -> {
        if(!ready()) return;
        var event=platform.claimTenantPublication(tenant.getId());if(event==null) return;
        var batch=jdbc.queryForList("""
            select ic.id from component_package_mappings m join inventory_components ic
            on ic.id=m.component_id and ic.tenant_id=m.tenant_id
            where m.tenant_id=? and m.package_id=? and ic.component_status='ACTIVE'
            and (?::uuid is null or ic.id>?::uuid) order by ic.id limit 25
            """,UUID.class,tenant.getId(),event.packageId(),event.afterComponent(),event.afterComponent());
        for(UUID id:batch) assess(tenant,id);
        platform.checkpointTenantPublication(event,batch.isEmpty()?null:batch.get(batch.size()-1),batch.size()<25);
    });}
    private void assess(Tenant tenant,UUID id) {
            Evidence evidence=component(tenant,id,true);
            if(evidence.snapshotId()==null) {
                jdbc.update("delete from package_assessments where tenant_id=? and component_id=?",tenant.getId(),id);
                return;
            }
            Policy current=policy(tenant);Subject subject=subject(tenant,id);
            // Evidence is informational until the versioned risk policy is qualified.
            var assessment=mapper.createObjectNode();assessment.put("state",evidence.state());
            assessment.put("scoringEnabled",false);assessment.put("importedLicense",subject.license());
            assessment.set("externalLicenses",evidence.evidence().path("version").path("licenses"));
            assessment.put("licenseComparison","Declarations retained separately; compatibility requires policy evaluation");
            long generation=Objects.requireNonNullElse(jdbc.queryForObject("select generation from platform.intelligence_active_state where singleton",Long.class),0L);
            String inputDigest=PackagePlatformStore.sha256(subject.id()+"|"+subject.purl()+"|"+subject.license()+"|"+evidence.snapshotId()+"|"+current.revision()+"|"+generation+"|package-evidence-v1");
            assessment.put("vulnerabilityGeneration",generation);assessment.put("inputDigest",inputDigest);
            jdbc.update("""
                insert into package_assessment_history(id,tenant_id,component_id,snapshot_id,input_digest,policy_revision,vulnerability_generation,evaluator_version,evidence)
                select ?,?,?,?,?,?,?,'package-evidence-v1',?::jsonb where exists(select 1 from package_lookup_policies where tenant_id=? and enabled and revision=?)
                and exists(select 1 from inventory_components where tenant_id=? and id=? and component_status='ACTIVE' and purl=? and license is not distinct from ?)
                and exists(select 1 from platform.package_publications where snapshot_id=? and not withdrawn)
                and exists(select 1 from platform.intelligence_active_state where singleton and generation=?)
                on conflict(tenant_id,component_id,input_digest) do nothing
                """,UUID.randomUUID(),tenant.getId(),id,evidence.snapshotId(),inputDigest,current.revision(),generation,assessment.toString(),tenant.getId(),current.revision(),tenant.getId(),id,subject.purl(),subject.license(),evidence.snapshotId(),generation);
            jdbc.update("""
                insert into package_assessments(tenant_id,component_id,snapshot_id,policy_revision,evaluator_version,evidence)
                select ?,?,?,?,'package-evidence-v1',?::jsonb where exists(select 1 from package_lookup_policies where tenant_id=? and enabled and revision=?)
                and exists(select 1 from inventory_components where tenant_id=? and id=? and component_status='ACTIVE' and purl=? and license is not distinct from ?)
                and exists(select 1 from platform.package_publications where snapshot_id=? and not withdrawn)
                and exists(select 1 from platform.intelligence_active_state where singleton and generation=?)
                on conflict(tenant_id,component_id) do update set snapshot_id=excluded.snapshot_id,policy_revision=excluded.policy_revision,
                evaluator_version=excluded.evaluator_version,evidence=excluded.evidence,assessed_at=now()
                """,tenant.getId(),id,evidence.snapshotId(),current.revision(),assessment.toString(),tenant.getId(),current.revision(),tenant.getId(),id,subject.purl(),subject.license(),evidence.snapshotId(),generation);
    }
    private Evidence empty(Subject subject,String state,String reason) {return new Evidence(subject.id(),subject.purl(),state,reason,null,null,mapper.createObjectNode(),null,null);}
    private JsonNode parse(String value) {try{return value==null || value.isBlank()?mapper.createArrayNode():mapper.readTree(value);}catch(Exception e){throw new IllegalStateException(e);}}
    private String json(Object value) {try{return mapper.writeValueAsString(value);}catch(Exception e){throw new IllegalStateException(e);}}
    private List<String> strings(JsonNode value) {var result=new ArrayList<String>();value.forEach(v->result.add(v.asText()));return List.copyOf(result);}
    private static ResponseStatusException bad(String message){return new ResponseStatusException(HttpStatus.BAD_REQUEST,message);}
    private static ResponseStatusException unavailable(){return new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,"Package intelligence schema is not installed");}
}
