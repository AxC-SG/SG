package com.prototype.vulnwatch.service.cbom;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.prototype.vulnwatch.domain.CbomCryptoFunctionClass;
import java.io.IOException;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.DefaultResourceLoader;
import org.springframework.core.io.Resource;
import org.springframework.stereotype.Component;

/**
 * The PQC policy profiles and the crypto library catalog shipped with this release ({@code cbom-policy/index.json}).
 * Every listed file is checked against its digest at startup; the highest released version is used for every tenant.
 * Older versions stay listed, so past results can still be explained.
 */
@Component
public class CbomPolicyCatalog {

    private static final ObjectMapper MAPPER = new ObjectMapper().registerModule(new JavaTimeModule());

    private record Listed(int version, String status, byte[] content) { }

    private final List<PqcPolicyProfileService.Profile> profiles = new ArrayList<>();
    private final List<CryptoLibraryCatalogService.Entry> libraries;
    private final int libraryVersion;
    private final CbomFrameworkResults frameworks;

    public CbomPolicyCatalog(@Value("${app.cbom.policy.index:classpath:cbom-policy/index.json}") String indexLocation) {
        Resource index = new DefaultResourceLoader().getResource(indexLocation);
        JsonNode root = json(read(index, "index"), "index");

        Listed live = live("library catalog", files(index, root.path("libraryCatalog"), "library catalog"));
        JsonNode catalog = json(live.content(), "library catalog " + live.version());
        requireVersion(catalog, live, "library catalog");
        libraries = List.copyOf(MAPPER.convertValue(catalog.path("libraries"), new TypeReference<List<CryptoLibraryCatalogService.Entry>>() { }));
        if (libraries.isEmpty()) throw invalid("library catalog", "no libraries");
        CryptoLibraryCatalogService.validate(libraries);
        libraryVersion = live.version();

        // Optional, so an index without frameworks still starts; the framework reports are then empty.
        if (root.path("frameworkResults").isEmpty()) {
            frameworks = CbomFrameworkResults.NONE;
        } else {
            Listed results = live("framework results", files(index, root.path("frameworkResults"), "framework results"));
            JsonNode node = json(results.content(), "framework results " + results.version());
            requireVersion(node, results, "framework results");
            frameworks = CbomFrameworkResults.parse(node);
        }

        Map<String, List<JsonNode>> byProfile = new LinkedHashMap<>();
        for (JsonNode entry : root.path("profiles")) byProfile.computeIfAbsent(entry.path("profileId").asText(), id -> new ArrayList<>()).add(entry);
        byProfile.forEach((id, entries) -> {
            List<Listed> files = files(index, entries, id);
            if (files.stream().noneMatch(file -> "RELEASED".equals(file.status()))) return;
            Listed current = live(id, files);
            JsonNode node = json(current.content(), id);
            requireVersion(node, current, id);
            if (!id.equals(node.path("profileId").asText())) throw invalid(id, "the file is for another profile");
            profiles.add(profile(node));
        });
        if (profile(PqcPolicyProfileService.DEFAULT_PROFILE) == null) {
            throw invalid(PqcPolicyProfileService.DEFAULT_PROFILE, "the default profile has no released version");
        }
        for (CbomFrameworkResults.Framework framework : frameworks.frameworks()) {
            if (profile(framework.id()) == null) throw invalid("framework results", "no released profile " + framework.id());
        }
    }

    public List<PqcPolicyProfileService.Profile> profiles() { return List.copyOf(profiles); }

    public PqcPolicyProfileService.Profile profile(String id) {
        return profiles.stream().filter(profile -> profile.id().equals(id)).findFirst().orElse(null);
    }

    /** Every live profile version, for example {@code CNSA-2.0@1,CUSTOM@1}. */
    public String profileVersions() {
        return profiles.stream().map(profile -> profile.id() + "@" + profile.version()).sorted().collect(Collectors.joining(","));
    }

    public List<CryptoLibraryCatalogService.Entry> libraries() { return libraries; }

    public int libraryVersion() { return libraryVersion; }

    public CbomFrameworkResults frameworks() { return frameworks; }

    private static List<Listed> files(Resource index, Iterable<JsonNode> entries, String what) {
        List<Listed> files = new ArrayList<>();
        for (JsonNode entry : entries) {
            int version = entry.path("version").asInt();
            String where = what + " " + version;
            if (version < 1 || files.stream().anyMatch(file -> file.version() == version)) throw invalid(where, "versions start at 1 and are listed once");
            String status = entry.path("status").asText().toUpperCase(Locale.ROOT);
            if (!List.of("DRAFT", "RELEASED", "RETIRED").contains(status)) throw invalid(where, "status must be draft, released or retired");
            if (!"DRAFT".equals(status)) {
                if (entry.path("releaseNotes").asText().isBlank()) throw invalid(where, "a released version needs releaseNotes");
                Instant.parse(entry.path("releasedAt").asText());
            }
            byte[] content;
            try { content = read(index.createRelative(entry.path("resource").asText()), where); }
            catch (IOException e) { throw new IllegalStateException("Invalid CBOM policy file " + where, e); }
            if (!digest(content).equals(entry.path("digest").asText())) throw invalid(where, "digest mismatch; a listed file never changes, add a version");
            files.add(new Listed(version, status, content));
        }
        return files;
    }

    private static Listed live(String what, List<Listed> files) {
        return files.stream().filter(file -> "RELEASED".equals(file.status())).max(Comparator.comparingInt(Listed::version))
                .orElseThrow(() -> invalid(what, "no released version"));
    }

    private static PqcPolicyProfileService.Profile profile(JsonNode node) {
        Map<CbomCryptoFunctionClass, PqcPolicyProfileService.Deadline> deadlines =
                MAPPER.convertValue(node.path("deadlines"), new TypeReference<>() { });
        return new PqcPolicyProfileService.Profile(node.path("profileId").asText(), node.path("name").asText(), node.path("version").asInt(),
                node.path("citationUrl").textValue(), node.path("description").textValue(), Map.copyOf(deadlines),
                node.path("minimumClassicalBits").asInt(), node.path("hndlSecrecyYears").asInt(), node.path("custom").asBoolean());
    }

    private static void requireVersion(JsonNode node, Listed file, String what) {
        if (node.path("version").asInt() != file.version()) throw invalid(what, "the file does not hold version " + file.version());
    }

    private static byte[] read(Resource resource, String where) {
        try (var input = resource.getInputStream()) { return input.readAllBytes(); }
        catch (IOException e) { throw new IllegalStateException("Cannot read CBOM policy file " + where, e); }
    }

    private static JsonNode json(byte[] content, String where) {
        try { return MAPPER.readTree(content); }
        catch (IOException e) { throw new IllegalStateException("Invalid CBOM policy file " + where, e); }
    }

    private static String digest(byte[] content) {
        try { return "sha256:" + HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(content)); }
        catch (java.security.NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }

    private static IllegalStateException invalid(String where, String reason) {
        return new IllegalStateException("Invalid CBOM policy file " + where + ": " + reason);
    }
}
