package com.prototype.vulnwatch.packageintel;

import com.fasterxml.jackson.databind.JsonNode;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.net.URLDecoder;
import java.util.Locale;

/** Local-only provenance classification. Never probes a provider using an unclassified tenant name. */
public final class PublicPackageEligibility {
    private PublicPackageEligibility() {}
    /** Preserve explicit CycloneDX pedigree before the generic BOM projection drops unknown fields. */
    public static JsonNode retainProvenance(com.fasterxml.jackson.databind.ObjectMapper mapper,JsonNode component) {
        var properties=mapper.createArrayNode();
        if(component.path("properties").isArray()) component.path("properties").forEach(value -> properties.add(value.deepCopy()));
        var pedigree=component.path("pedigree");
        boolean derivative=component.path("modified").asBoolean(false);
        for(String field:java.util.List.of("ancestors","descendants","variants","commits","patches")) derivative |= !pedigree.path(field).isEmpty();
        if(derivative) properties.addObject().put("name","scoutgrid:internal-fork-or-modification").put("value","true");
        return properties;
    }
    static boolean blocked(JsonNode properties, JsonNode references) {
        for (JsonNode property : properties) {
            String name=property.path("name").asText().toLowerCase(Locale.ROOT), value=property.path("value").asText().toLowerCase(Locale.ROOT);
            if ((name.contains("private") || name.contains("internal") || name.contains("fork")) && !value.isBlank() && !java.util.Set.of("false","no","0","public").contains(value)) return true;
            if ((name.contains("registry") || name.contains("repository")) && (value.contains("localhost") || value.contains(".internal") || value.contains(".local"))) return true;
        }
        for (JsonNode reference : references) {
            String url=reference.path("url").asText().toLowerCase(Locale.ROOT);
            if (java.util.Set.of("distribution","distribution-intake").contains(reference.path("type").asText().toLowerCase(Locale.ROOT))) {
                try { URI source=URI.create(url); if(!"https".equals(source.getScheme()) || !java.util.Set.of("registry.npmjs.org","repo.maven.apache.org","static.crates.io").contains(java.util.Objects.toString(source.getHost(),"")) || source.getUserInfo()!=null) return true; }
                catch(IllegalArgumentException e) { return true; }
            }
            if(url.contains("localhost") || url.contains(".internal") || url.contains(".local") || url.startsWith("file:")) return true;
        }
        return false;
    }
    static boolean eligible(String purl, JsonNode properties, JsonNode references) {
        if(blocked(properties,references)) return false;
        PackageCoordinate c;
        try { c=PackageCoordinate.fromPurl(purl); } catch(IllegalArgumentException e) { return false; }
        if(c.system().equals("MAVEN") && (c.name().lastIndexOf(':')<=0 || c.name().endsWith(":"))) return false;
        boolean publicDistribution=false;
        for(JsonNode ref:references) {
            String type=ref.path("type").asText();
            if(!type.equalsIgnoreCase("distribution") && !type.equalsIgnoreCase("distribution-intake")) continue;
            try {
                URI uri=URI.create(ref.path("url").asText());
                if(!"https".equalsIgnoreCase(uri.getScheme()) || uri.getUserInfo()!=null || uri.getQuery()!=null || uri.getFragment()!=null || (uri.getPort()!=-1 && uri.getPort()!=443)) return false;
                String host=uri.getHost();
                if(host==null || uri.getRawPath()==null) return false;
                String path=URLDecoder.decode(uri.getRawPath(),StandardCharsets.UTF_8);
                if(path.contains("..") || host==null) return false;
                boolean trusted=switch(c.system()) {
                    case "NPM" -> host.equalsIgnoreCase("registry.npmjs.org") && path.equals("/"+c.name()+"/-/"+c.name().substring(c.name().lastIndexOf('/')+1)+"-"+c.version()+".tgz");
                    case "MAVEN" -> host.equalsIgnoreCase("repo.maven.apache.org") && path.startsWith("/maven2/"+c.name().substring(0,c.name().lastIndexOf(':')).replace('.', '/')+"/"+c.name().substring(c.name().lastIndexOf(':')+1)+"/"+c.version()+"/");
                    case "CARGO" -> host.equalsIgnoreCase("static.crates.io") && path.equals("/crates/"+c.name()+"/"+c.name()+"-"+c.version()+".crate");
                    default -> false;
                };
                if(!trusted) return false;
                publicDistribution=true;
            } catch(IllegalArgumentException e) { return false; }
        }
        return publicDistribution;
    }
}
