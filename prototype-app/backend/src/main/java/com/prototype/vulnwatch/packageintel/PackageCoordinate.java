package com.prototype.vulnwatch.packageintel;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Map;

/** Provider identity only. Original PURL/qualifiers remain tenant-owned evidence. */
public record PackageCoordinate(String system, String name, String version) {
    private static final Map<String,String> SYSTEMS = Map.of("npm","NPM","maven","MAVEN","pypi","PYPI",
            "nuget","NUGET","golang","GO","cargo","CARGO","gem","RUBYGEMS");
    public PackageCoordinate {
        if (system == null || !SYSTEMS.containsValue(system) || name == null || name.isBlank() || version == null || version.isBlank()
                || name.length() > 600 || version.length() > 255 || (name + version).getBytes(StandardCharsets.UTF_8).length>2000 || (name + version).chars().anyMatch(c -> Character.isISOControl(c) || Character.isWhitespace(c)))
            throw new IllegalArgumentException("Exact supported public package identity required");
    }
    public static PackageCoordinate fromPurl(String purl) {
        if (purl == null || !purl.startsWith("pkg:")) throw new IllegalArgumentException("Missing package URL");
        // Registry/subpath qualifiers require evidence that is not represented by the provider key.
        if (purl.contains("#")) throw new IllegalArgumentException("Qualified package requires verified public mapping");
        int query=purl.indexOf('?');
        if(query>=0) {
            if(!purl.startsWith("pkg:maven/") || !purl.substring(query+1).equals("type=jar"))
                throw new IllegalArgumentException("Qualified package requires verified public mapping");
            purl=purl.substring(0,query);
        }
        int slash=purl.indexOf('/',4), at=purl.lastIndexOf('@');
        if(slash<0 || at<=slash || at==purl.length()-1) throw new IllegalArgumentException("Exact package version required");
        String system=SYSTEMS.get(purl.substring(4,slash).toLowerCase(Locale.ROOT));
        if(system==null) throw new IllegalArgumentException("Unsupported package ecosystem");
        String name=decode(purl.substring(slash+1,at));
        String version=decode(purl.substring(at+1));
        if(system.equals("MAVEN")) name=name.replace('/',':');
        if(system.equals("PYPI")) name=name.toLowerCase(Locale.ROOT).replaceAll("[-_.]+","-");
        if(system.equals("NUGET")) name=name.toLowerCase(Locale.ROOT);
        return new PackageCoordinate(system,name,version);
    }
    private static String decode(String value) { return URLDecoder.decode(value.replace("+","%2B"),StandardCharsets.UTF_8); }
    public String key() { return system + ":" + name + "@" + version; }
}
