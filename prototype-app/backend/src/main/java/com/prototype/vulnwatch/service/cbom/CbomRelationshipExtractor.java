package com.prototype.vulnwatch.service.cbom;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.prototype.vulnwatch.domain.CbomComponent;
import java.io.ByteArrayInputStream;
import java.util.*;
import javax.xml.parsers.DocumentBuilderFactory;
import org.springframework.stereotype.Service;
import org.w3c.dom.Element;
import org.w3c.dom.Node;

/**
 * Extracts declared relationships between cryptographic assets from a CycloneDX CBOM.
 *
 * <ul>
 *   <li>{@code DEPENDS_ON}: the CycloneDX dependency graph (JSON and XML).</li>
 *   <li>{@code USES_ALGORITHM}: key/secret {@code algorithmRef}, certificate {@code signatureAlgorithmRef},
 *       protocol {@code cryptoRefArray}, cipher-suite and IKEv2 transform algorithms (usage relationships).</li>
 *   <li>{@code SECURED_BY}: key material protected by another algorithm ({@code securedBy.algorithmRef}, custody).</li>
 *   <li>{@code CERTIFIES_KEY}: a certificate's {@code subjectPublicKeyRef} (certificate-to-key).</li>
 * </ul>
 * Application ownership edges are added by ingestion, which knows the owning asset. Typed crypto
 * references are read from JSON documents; XML documents contribute dependency edges only.
 */
@Service
public class CbomRelationshipExtractor {
    public static final String DEPENDS_ON = "DEPENDS_ON";
    public static final String USES_ALGORITHM = "USES_ALGORITHM";
    public static final String SECURED_BY = "SECURED_BY";
    public static final String CERTIFIES_KEY = "CERTIFIES_KEY";
    public static final String APPLICATION_USES = "APPLICATION_USES";
    public static final String PROVIDES = "PROVIDES";
    /** Asset to component: the CBOM shows only that a library provides the component, not that the application uses it. */
    public static final String LIBRARY_CAPABILITY = "LIBRARY_CAPABILITY";
    /** Hybrid algorithm to component: the CBOM shows the component only as one half of that hybrid. */
    public static final String HYBRID_PART = "HYBRID_PART";

    private final ObjectMapper mapper;
    public CbomRelationshipExtractor(ObjectMapper mapper){this.mapper=mapper;}

    public List<DeclaredRelationship> extract(byte[] content){
        try{return first(content)=='<'?xml(content):json(content);}catch(Exception ignored){return List.of();}
    }

    private List<DeclaredRelationship> json(byte[] content)throws Exception{
        JsonNode root=mapper.readTree(content);
        Set<DeclaredRelationship> result=new LinkedHashSet<>();
        for(JsonNode dependency:root.path("dependencies")){String source=text(dependency,"ref");
            for(JsonNode target:dependency.path("dependsOn"))if(source!=null&&target.isTextual())
                result.add(new DeclaredRelationship(source,target.asText(),DEPENDS_ON,"Declared by CycloneDX dependency graph"));
            // A crypto library that provides an asset: library -> asset.
            for(JsonNode target:dependency.path("provides"))if(source!=null&&target.isTextual())
                add(result,source,target.asText(),PROVIDES,"Crypto library provides this asset (CycloneDX provides)");}
        for(JsonNode component:root.path("components")){
            String ref=text(component,"bom-ref");if(ref==null)continue;
            JsonNode crypto=component.path("cryptoProperties");
            JsonNode material=crypto.path("relatedCryptoMaterialProperties");
            add(result,ref,text(material,"algorithmRef"),USES_ALGORITHM,"Key material declares its algorithm (algorithmRef)");
            add(result,ref,text(material.path("securedBy"),"algorithmRef"),SECURED_BY,
                    "Key material is secured by this algorithm" + mechanism(material.path("securedBy")));
            JsonNode certificate=crypto.path("certificateProperties");
            add(result,ref,text(certificate,"signatureAlgorithmRef"),USES_ALGORITHM,"Certificate signature algorithm (signatureAlgorithmRef)");
            add(result,ref,text(certificate,"subjectPublicKeyRef"),CERTIFIES_KEY,"Certificate binds this public key (subjectPublicKeyRef)");
            JsonNode protocol=crypto.path("protocolProperties");
            for(JsonNode target:protocol.path("cryptoRefArray"))if(target.isTextual())
                add(result,ref,target.asText(),USES_ALGORITHM,"Protocol references this algorithm (cryptoRefArray)");
            for(JsonNode suite:protocol.path("cipherSuites"))for(JsonNode target:suite.path("algorithms"))if(target.isTextual())
                add(result,ref,target.asText(),USES_ALGORITHM,"Cipher suite "+Objects.requireNonNullElse(text(suite,"name"),"")+" uses this algorithm");
            // 1.7 deprecates cryptoRefArray in favour of typed references.
            for(JsonNode related:protocol.path("relatedCryptographicAssets"))if("algorithm".equalsIgnoreCase(text(related,"type")))
                add(result,ref,text(related,"ref"),USES_ALGORITHM,"Protocol references this algorithm (relatedCryptographicAssets)");
            for(JsonNode transform:protocol.path("ikev2TransformTypes"))for(JsonNode method:transform)
                add(result,ref,method.isTextual()?method.asText():text(method,"algorithm"),USES_ALGORITHM,"IKEv2 transform uses this algorithm");
        }
        return List.copyOf(result);
    }

    private List<DeclaredRelationship> xml(byte[] content)throws Exception{
        DocumentBuilderFactory f=DocumentBuilderFactory.newInstance();f.setNamespaceAware(true);f.setFeature("http://apache.org/xml/features/disallow-doctype-decl",true);
        var doc=f.newDocumentBuilder().parse(new ByteArrayInputStream(content));List<DeclaredRelationship> result=new ArrayList<>();
        var values=doc.getElementsByTagNameNS("*","dependency");
        for(int i=0;i<values.getLength();i++){Element source=(Element)values.item(i);if(source.getParentNode() instanceof Element parent&&"dependency".equals(parent.getLocalName()))continue;
            String sourceRef=source.getAttribute("ref");for(Node child=source.getFirstChild();child!=null;child=child.getNextSibling())if(child instanceof Element target&&"dependency".equals(target.getLocalName())){
                String targetRef=target.getAttribute("ref");if(!sourceRef.isBlank()&&!targetRef.isBlank())result.add(new DeclaredRelationship(sourceRef,targetRef,DEPENDS_ON,"Declared by CycloneDX dependency graph"));}}
        return result;
    }

    /**
     * The cryptographic assets a document shows only as library capability: a library {@code provides} them and nothing
     * that is itself used refers to them. An asset counts as used when anything other than another cryptographic asset
     * depends on it, when a used asset refers to it, when nothing in the document refers to it at all, or when it is
     * one of {@code located}, the assets found in code that calls their library.
     */
    static Set<String> capabilityOnly(Set<String> assetRefs, Set<String> located, List<DeclaredRelationship> relationships) {
        Set<String> provided = new HashSet<>(), referenced = new HashSet<>(), used = new HashSet<>(located);
        used.retainAll(assetRefs);
        Map<String, List<String>> targets = new HashMap<>();
        for (DeclaredRelationship edge : relationships) {
            if (!assetRefs.contains(edge.targetRef()) || edge.targetRef().equals(edge.sourceRef())) continue;
            if (PROVIDES.equals(edge.relationshipType())) provided.add(edge.targetRef());
            else if (!assetRefs.contains(edge.sourceRef())) used.add(edge.targetRef());
            else {
                referenced.add(edge.targetRef());
                targets.computeIfAbsent(edge.sourceRef(), key -> new ArrayList<>()).add(edge.targetRef());
            }
        }
        if (provided.isEmpty()) return Set.of();
        for (String ref : assetRefs) if (!provided.contains(ref) && !referenced.contains(ref)) used.add(ref);
        Deque<String> open = new ArrayDeque<>(used);
        while (!open.isEmpty()) for (String target : targets.getOrDefault(open.pop(), List.of())) if (used.add(target)) open.push(target);
        Set<String> result = new HashSet<>(assetRefs);
        result.removeAll(used);
        return result;
    }

    /**
     * Assets found in a file where the library that provides them was found too, outside that library's own package:
     * that file calls the library for them. A location alone proves nothing, because an inventory of a library lists
     * the lines that implement each algorithm.
     */
    static Set<String> usedWhereProviderIs(Map<String, CbomComponent> byRef, List<DeclaredRelationship> relationships) {
        Set<String> result = new HashSet<>();
        Map<String, Set<String>> callers = new HashMap<>();
        for (DeclaredRelationship edge : relationships) {
            CbomComponent library = byRef.get(edge.sourceRef()), asset = byRef.get(edge.targetRef());
            if (!PROVIDES.equals(edge.relationshipType()) || library == null || asset == null) continue;
            Set<String> files = callers.computeIfAbsent(edge.sourceRef(), ref -> {
                Set<String> found = CbomSourceLocations.files(library.getSourceLocations());
                found.removeIf(file -> inPackage(file, library.getName(), library.getLibraryVersion()));
                return found;
            });
            if (!Collections.disjoint(files, CbomSourceLocations.files(asset.getSourceLocations()))) result.add(edge.targetRef());
        }
        return result;
    }

    private static final Set<String> PACKAGE_FOLDERS = Set.of("node_modules", "vendor", "site-packages", "dependencies", "third_party");

    /** A folder named after the package counts only below a folder of installed packages: an application may have its own. */
    private static boolean inPackage(String file, String name, String version) {
        if (name == null || name.isBlank()) return false;
        String own = name.substring(name.lastIndexOf('/') + 1);
        boolean installed = false;
        for (String folder : file.replace('\\', '/').split("/")) {
            if (version != null && (folder.equalsIgnoreCase(own + "@" + version) || folder.equalsIgnoreCase(own + "-" + version))) return true;
            if (installed && folder.equalsIgnoreCase(own)) return true;
            installed |= PACKAGE_FOLDERS.contains(folder.toLowerCase(Locale.ROOT));
        }
        return false;
    }

    /**
     * Assets that a document refers to only from hybrid algorithms, each with one of those hybrids. An asset that
     * anything else depends on (the application, a protocol, a key) is used in its own right and is not listed.
     */
    static Map<String, String> hybridParts(Set<String> assetRefs, Set<String> hybridRefs, List<DeclaredRelationship> relationships) {
        Map<String, String> parts = new HashMap<>();
        Set<String> elsewhere = new HashSet<>();
        for (DeclaredRelationship edge : relationships) {
            String target = edge.targetRef();
            if (!assetRefs.contains(target) || target.equals(edge.sourceRef()) || PROVIDES.equals(edge.relationshipType())) continue;
            if (hybridRefs.contains(edge.sourceRef())) parts.putIfAbsent(target, edge.sourceRef());
            else elsewhere.add(target);
        }
        parts.keySet().removeAll(elsewhere);
        parts.keySet().removeAll(hybridRefs);
        return parts;
    }

    private static void add(Set<DeclaredRelationship> out,String source,String target,String type,String summary){
        if(target!=null&&!target.equals(source))out.add(new DeclaredRelationship(source,target,type,summary));
    }
    private static String mechanism(JsonNode securedBy){String value=securedBy.path("mechanism").asText(null);return value==null||value.isBlank()?"":" ("+value+")";}
    private char first(byte[] content){for(byte b:content){char c=(char)b;if(!Character.isWhitespace(c))return c;}return 0;}
    private static String text(JsonNode node,String field){String v=node.path(field).asText(null);return v==null||v.isBlank()?null:v;}

    public record DeclaredRelationship(String sourceRef,String targetRef,String relationshipType,String evidenceSummary){
        /** Dependency-graph edge, kept for callers that only know the CycloneDX dependency pair. */
        public DeclaredRelationship(String sourceRef,String targetRef){this(sourceRef,targetRef,DEPENDS_ON,"Declared by CycloneDX dependency graph");}
    }
}
