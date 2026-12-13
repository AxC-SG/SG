package com.prototype.vulnwatch.packageintel;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.util.Set;
import org.springframework.stereotype.Service;

@Service
public class PackageEvidenceCollector {
    // Keep advisory fan-out and total time below the platform's three-minute work lease.
    static final int MAX_ADVISORY_DETAILS=32;
    private static final long ADVISORY_BUDGET_NANOS=java.time.Duration.ofSeconds(45).toNanos();
    private final DepsDevClient client;
    private final ObjectMapper mapper;
    private final PackageProjectEvidenceService projects;
    @org.springframework.beans.factory.annotation.Autowired
    public PackageEvidenceCollector(DepsDevClient client,ObjectMapper mapper,PackageProjectEvidenceService projects) {this.client=client;this.mapper=mapper;this.projects=projects;}
    PackageEvidenceCollector(DepsDevClient client,ObjectMapper mapper) {this(client,mapper,null);}
    public ObjectNode collect(PackageCoordinate c,boolean graph) {
        var result=mapper.createObjectNode();var version=client.version(c);
        var key=version.path("versionKey");
        if(!c.system().equalsIgnoreCase(key.path("system").asText()) || !c.name().equals(key.path("name").asText()) || !c.version().equals(key.path("version").asText()))
            throw new DepsDevClient.ProviderFailure(422);
        result.put("provider","deps.dev");result.put("graphRequested",graph);result.put("evaluatorVersion","package-evidence-v2");result.set("version",version);
        result.putArray("warnings");
        var project=version.path("relatedProjects");
        if(project.isArray()) for(JsonNode link:project) {
            if(!"SOURCE_REPO".equals(link.path("relationType").asText())) continue;
            try {result.set("project",projects==null?client.project(link.path("projectKey").path("id").asText()):projects.get(link.path("projectKey").path("id").asText()));result.set("projectMapping",link);}
            catch(RuntimeException e) {result.withArray("warnings").add("PROJECT_UNAVAILABLE");}
            break;
        }
        try {
            var available=client.versions(c).path("versions");var candidates=result.putArray("upgradeCandidates");
            if(available.isArray()) for(JsonNode candidate:available) {
                if(candidates.size()>=25) break;
                if(candidate.path("isDefault").asBoolean()) {
                    var candidateKey=candidate.path("versionKey");
                    if(!c.system().equalsIgnoreCase(candidateKey.path("system").asText()) || !c.name().equals(candidateKey.path("name").asText())) continue;
                    candidates.add(candidate);
                    if(!candidateKey.path("version").asText().equals(c.version())) {
                        try {
                            var target=new PackageCoordinate(c.system(),c.name(),candidateKey.path("version").asText());
                            var comparison=client.version(target);
                            if(matches(target,comparison.path("versionKey"))) result.set("candidateEvidence",comparison);
                            else result.withArray("warnings").add("CANDIDATE_IDENTITY_MISMATCH");
                        } catch(RuntimeException e){result.withArray("warnings").add("CANDIDATE_EVIDENCE_UNAVAILABLE");}
                    }
                    break;
                }
            }
        } catch(DepsDevClient.ProviderFailure e) {result.withArray("warnings").add("VERSIONS_UNAVAILABLE");}
        if(graph) {
            try {var requirements=client.requirements(c);result.set("requirements",requirements);result.set("requirementRows",requirementRows(requirements,result));}
            catch(RuntimeException e){result.withArray("warnings").add("REQUIREMENTS_UNAVAILABLE");}
        }
        if(graph && Set.of("NPM","MAVEN","PYPI","CARGO").contains(c.system())) {
            try {
                JsonNode value=client.dependencies(c);
                if(!value.path("nodes").isArray() || value.path("nodes").isEmpty() || !matches(c,value.path("nodes").get(0).path("versionKey"))) result.withArray("warnings").add("GRAPH_IDENTITY_MISMATCH");
                else if(value.path("nodes").size()>2000 || value.path("edges").size()>5000) result.withArray("warnings").add("GRAPH_LIMIT_EXCEEDED");
                else if(!value.path("edges").isArray()) result.withArray("warnings").add("GRAPH_FORMAT_UNAVAILABLE");
                else {
                    boolean gaps=!value.path("error").asText().isBlank();
                    for(JsonNode node:value.path("nodes")) if(!node.path("errors").isEmpty()) gaps=true;
                    for(JsonNode edge:value.path("edges")) if(!edge.path("fromNode").canConvertToInt() || !edge.path("toNode").canConvertToInt()
                        || edge.path("fromNode").asInt()<0 || edge.path("toNode").asInt()<0 || edge.path("fromNode").asInt()>=value.path("nodes").size() || edge.path("toNode").asInt()>=value.path("nodes").size()) gaps=true;
                    if(gaps) result.withArray("warnings").add("GRAPH_RESOLUTION_GAPS");
                    result.set("upstreamGraph",value);result.put("graphContext","Upstream generic resolution; not imported or observed inventory");
                }
            } catch(DepsDevClient.ProviderFailure e) {result.withArray("warnings").add("GRAPH_UNAVAILABLE");}
        }
        var advisories=result.putArray("advisories");
        var references=version.path("advisoryKeys");int attempted=0;
        var seen=new java.util.HashSet<String>();
        long advisoryDeadline=System.nanoTime()+ADVISORY_BUDGET_NANOS;
        if(references.isArray()) for(JsonNode reference:references) {
            String advisoryId=reference.path("id").asText();
            if(!seen.add(advisoryId)) continue;
            if(attempted>=MAX_ADVISORY_DETAILS) {result.withArray("warnings").add("ADVISORY_DETAILS_LIMIT");break;}
            if(System.nanoTime()>=advisoryDeadline) {result.withArray("warnings").add("ADVISORY_DETAILS_TIME_LIMIT");break;}
            attempted++;
            try {advisories.add(client.advisory(advisoryId));}
            catch(DepsDevClient.ProviderFailure e) {
                // Rate limits and transient outages must reach the queue's Retry-After/backoff handling.
                if(e.status==429 || e.status>=500) throw e;
                result.withArray("warnings").add("ADVISORY_DETAILS_UNAVAILABLE");
            }
            catch(RuntimeException e) {result.withArray("warnings").add("ADVISORY_DETAILS_UNAVAILABLE");}
        }
        result.put("scoringEnabled",false);
        if(result.toString().length()>4_000_000) {result.remove("upstreamGraph");result.remove("project");result.remove("candidateEvidence");result.remove("requirements");result.withArray("warnings").add("OPTIONAL_EVIDENCE_SIZE_LIMIT");}
        if(result.toString().length()>4_000_000) {result.remove("advisories");result.withArray("warnings").add("ADVISORY_DETAILS_SIZE_LIMIT");}
        return result;
    }
    private com.fasterxml.jackson.databind.node.ArrayNode requirementRows(JsonNode requirements,ObjectNode result) {
        record Frame(JsonNode node,String scope) { }
        var rows=mapper.createArrayNode();var pending=new java.util.ArrayDeque<Frame>();
        var seen=new java.util.HashSet<String>();pending.add(new Frame(requirements,"declared"));int visited=0;
        while(!pending.isEmpty() && rows.size()<200 && visited++<10000) {
            var frame=pending.removeFirst();JsonNode node=frame.node();
            if(node.isObject()) {
                String name=node.path("name").asText("");
                String constraint=node.path("requirement").asText(node.path("versionRequirement").asText(node.path("version").asText("")));
                String scope=node.path("scope").asText(node.path("targetFramework").asText(frame.scope()));
                if(!name.isBlank() && !constraint.isBlank() && seen.add(name+"|"+constraint+"|"+scope)) {
                    var row=rows.addObject();row.put("name",name.length()>600?name.substring(0,600)+"…":name);
                    row.put("requirement",constraint.length()>2048?constraint.substring(0,2048)+"…":constraint);row.put("scope",scope);
                    if(name.length()>600 || constraint.length()>2048) result.withArray("warnings").add("REQUIREMENT_TEXT_TRUNCATED");
                }
                var fields=node.fields();while(fields.hasNext()) {
                    var field=fields.next();if(field.getValue().isContainerNode()) {
                        String nextScope=node.path("targetFramework").asText("").isBlank()?field.getKey().replaceAll("([a-z])([A-Z])","$1 $2").toLowerCase(java.util.Locale.ROOT):node.path("targetFramework").asText();
                        if(pending.size()<10000) pending.addLast(new Frame(field.getValue(),nextScope));
                        else if(!result.withArray("warnings").toString().contains("REQUIREMENTS_PREVIEW_LIMIT")) result.withArray("warnings").add("REQUIREMENTS_PREVIEW_LIMIT");
                    }
                }
            } else if(node.isArray()) for(JsonNode child:node) {if(pending.size()>=10000){result.withArray("warnings").add("REQUIREMENTS_PREVIEW_LIMIT");break;}pending.addLast(new Frame(child,frame.scope()));}
        }
        if(!pending.isEmpty()) result.withArray("warnings").add("REQUIREMENTS_PREVIEW_LIMIT");return rows;
    }
    private static boolean matches(PackageCoordinate coordinate,JsonNode key){
        return coordinate.system().equalsIgnoreCase(key.path("system").asText()) && coordinate.name().equals(key.path("name").asText()) && coordinate.version().equals(key.path("version").asText());
    }
}
