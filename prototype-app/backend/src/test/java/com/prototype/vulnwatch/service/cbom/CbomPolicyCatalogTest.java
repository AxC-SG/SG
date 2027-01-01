package com.prototype.vulnwatch.service.cbom;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.HexFormat;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class CbomPolicyCatalogTest {

    @TempDir Path directory;

    @Test
    void theShippedProfilesAndLibrariesLoad() {
        var catalog = new CbomPolicyCatalog("classpath:cbom-policy/index.json");
        assertThat(catalog.profiles()).extracting(PqcPolicyProfileService.Profile::id).containsExactly("CNSA-2.0", "NIST-IR-8547", "CUSTOM");
        assertThat(catalog.profileVersions()).isEqualTo("CNSA-2.0@2,CUSTOM@1,NIST-IR-8547@1");
        var cnsa = catalog.profile("CNSA-2.0").deadlines();
        assertThat(cnsa.get(com.prototype.vulnwatch.domain.CbomCryptoFunctionClass.KEY_ESTABLISHMENT).disallowAfter()).hasToString("2031-12-31");
        assertThat(cnsa.get(com.prototype.vulnwatch.domain.CbomCryptoFunctionClass.SIGNATURE).disallowAfter()).hasToString("2030-12-31");
        assertThat(catalog.libraryVersion()).isEqualTo(2);
        assertThat(catalog.libraries()).hasSize(86).extracting(CryptoLibraryCatalogService.Entry::libraryKey).contains("openssl").doesNotHaveDuplicates();
    }

    @Test
    void libraryCatalogVersion2OnlyAddsToVersion1() throws Exception {
        var mapper = new com.fasterxml.jackson.databind.ObjectMapper();
        java.util.List<java.util.List<com.fasterxml.jackson.databind.JsonNode>> versions = new java.util.ArrayList<>();
        for (int version : new int[] {1, 2}) {
            var entries = new java.util.ArrayList<com.fasterxml.jackson.databind.JsonNode>();
            try (var file = getClass().getResourceAsStream("/cbom-policy/library-catalog/" + version + ".json")) {
                mapper.readTree(file).path("libraries").forEach(entries::add);
            }
            versions.add(entries);
        }
        assertThat(versions.get(1)).containsAll(versions.get(0)).hasSize(versions.get(0).size() + 20);
    }

    @Test
    void theHighestReleasedVersionIsUsedAndADraftIsNot() throws Exception {
        var catalog = load(library(1, "released", "Notes"), library(2, "released", "Notes"), library(3, "draft", ""));
        assertThat(catalog.libraryVersion()).isEqualTo(2);
        assertThat(catalog.libraries()).extracting(CryptoLibraryCatalogService.Entry::displayName).containsExactly("Library 2");
        assertThat(load(library(1, "released", "Notes"), library(2, "retired", "Notes")).libraryVersion()).isEqualTo(1);
    }

    @Test
    void aChangedFileOrAReleaseWithoutNotesStopsTheStart() throws Exception {
        assertThatThrownBy(() -> load(library(1, "released", ""))).hasMessageContaining("releaseNotes");
        assertThatThrownBy(() -> load(library(1, "draft", ""))).hasMessageContaining("no released version");
        assertThatThrownBy(() -> load(library(1, "released", "Notes"), library(1, "released", "Notes"))).hasMessageContaining("listed once");
        String listed = library(1, "released", "Notes");
        Files.writeString(directory.resolve("library-1.json"), "{}");
        assertThatThrownBy(() -> load(listed)).hasMessageContaining("digest mismatch");
    }

    private CbomPolicyCatalog load(String... libraries) throws Exception {
        String profile = "{\"profileId\":\"NIST-IR-8547\",\"version\":1,\"name\":\"NIST\",\"deadlines\":{},\"minimumClassicalBits\":2048,\"hndlSecrecyYears\":10,\"custom\":false}";
        Path index = directory.resolve("index.json");
        Files.writeString(index, "{\"libraryCatalog\":[" + String.join(",", libraries) + "],\"profiles\":["
                + entry("nist.json", profile, 1, "released", "Notes").replace("{\"version\"", "{\"profileId\":\"NIST-IR-8547\",\"version\"") + "]}");
        return new CbomPolicyCatalog(index.toUri().toString());
    }

    private String library(int version, String status, String notes) throws Exception {
        return entry("library-" + version + ".json", "{\"version\":" + version + ",\"libraries\":[{\"libraryKey\":\"library\",\"displayName\":\"Library "
                + version + "\",\"purlType\":\"npm\",\"purlName\":\"library\",\"versionScheme\":\"SEMVER\",\"pqcSupported\":false,"
                + "\"sourceUrl\":\"https://example.test\",\"reviewedAt\":\"2026-12-01\",\"catalogVersion\":1}]}", version, status, notes);
    }

    private String entry(String file, String content, int version, String status, String notes) throws Exception {
        Files.writeString(directory.resolve(file), content);
        String digest = HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(content.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        return "{\"version\":" + version + ",\"resource\":\"" + file + "\",\"digest\":\"sha256:" + digest + "\",\"status\":\"" + status
                + "\",\"releasedAt\":\"2026-12-01T00:00:00Z\",\"releaseNotes\":\"" + notes + "\"}";
    }
}
