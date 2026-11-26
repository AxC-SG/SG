package com.prototype.vulnwatch.architecture;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

/**
 * Source-level tripwire for the ownership cleanup (MVP plan §15.5, §18 "Legacy removal"): the legacy free-text and
 * transition ownership model must not come back in shipped code. Applied migrations are history and are not scanned.
 * Tests are not scanned either, because they legitimately assert that legacy keys are rejected or absent.
 *
 * <p>CMDB {@code support_group} and the asset {@code owner_team}/{@code owner_email} columns are deliberately kept as
 * read-only evidence, so they are not listed here.
 */
class LegacyOwnershipRemovalTest {

    private static final Pattern LEGACY = Pattern.compile(String.join("|",
            // Free-text finding owner group and the ownership rule engine (tenant V91, V92).
            "ownerGroup", "owner_group", "owner-group",
            "ownership_rules", "ownership-rules", "\\bOwnershipRules?\\b", "\\bOwnershipRule(Service|Controller|Repository)",
            // Per-domain authority, cutover and per-consumer read waves (platform V33, tenant V93).
            "PENDING_MIGRATION", "ownership_domain_authority", "OwnershipAuthorityService", "OwnershipCutover",
            "read-waves", "readWaves",
            // AI Grid's own owner authority and storage (tenant V94).
            "AiGridOwnerAuthority", "ai_grid_owner_history", "owner_confidence", "ownerConfidence", "\\bowner_state\\b", "owner_updated_at",
            "confirmAiGridArtifactOwner",
            // Owner fields the envelope never carries, and the per-asset ticket owner choices (canonical routing).
            "\\bOwnershipAuthority\\b", "authorityState", "ownershipSyncedAt", "ownershipAssignedTo",
            "Assign by asset owner", "Assign by support group",
            // Free-text finding assignee and investigation lead (tenant V96): both are workspace members.
            "Legacy lead", "legacyLead", "investigation_assigned_to"));

    private static final Path BACKEND_MAIN = Path.of("src/main");
    private static final Path MIGRATIONS = Path.of("src/main/resources/db/migration");
    private static final Path FRONTEND_SRC = Path.of("../frontend/src");

    @Test
    void noShippedCodeUsesTheLegacyOwnershipModel() throws IOException {
        assertTrue(Files.isDirectory(BACKEND_MAIN), "run from the backend directory");
        assertTrue(Files.isDirectory(FRONTEND_SRC), "the frontend sources must sit beside the backend");
        List<String> violations = new ArrayList<>();
        scan(BACKEND_MAIN, path -> !path.startsWith(MIGRATIONS), violations);
        scan(FRONTEND_SRC, LegacyOwnershipRemovalTest::isShippedFrontendFile, violations);
        assertEquals(List.of(), violations,
                "Legacy ownership terms are back in shipped code; ownership must read the canonical effective assignment");
    }

    private static boolean isShippedFrontendFile(Path path) {
        String name = path.getFileName().toString();
        return !name.contains(".test.") && !path.startsWith(FRONTEND_SRC.resolve("test"));
    }

    private static void scan(Path root, java.util.function.Predicate<Path> include, List<String> violations)
            throws IOException {
        try (Stream<Path> files = Files.walk(root)) {
            for (Path file : files.filter(Files::isRegularFile).filter(LegacyOwnershipRemovalTest::isText)
                    .filter(include).sorted().toList()) {
                List<String> lines = Files.readAllLines(file);
                for (int i = 0; i < lines.size(); i++) {
                    if (LEGACY.matcher(lines.get(i)).find()) violations.add(file + ":" + (i + 1) + " " + lines.get(i).trim());
                }
            }
        }
    }

    private static boolean isText(Path path) {
        String name = path.getFileName().toString();
        return Stream.of(".java", ".yml", ".yaml", ".properties", ".sql", ".json", ".ts", ".tsx", ".css")
                .anyMatch(name::endsWith);
    }
}
