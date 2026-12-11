package com.prototype.vulnwatch.service.assetidentity;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;

/** Asset dedup requirements §10.2: each linking table has exactly one writer. */
class AssetLinkingWriterControlTest {

    private static final Path MAIN = Path.of("src/main/java");
    private static final Path PKG = MAIN.resolve("com/prototype/vulnwatch/service/assetidentity");
    private static final Path OBSERVATIONS = PKG.resolve("AssetIdentityObservationService.java");
    private static final Path LINKING = PKG.resolve("AssetLinkingService.java");
    private static final Path AI_GROUPS = MAIN.resolve("com/prototype/vulnwatch/aisecurity/service/AiArtifactGroupService.java");
    private static final Map<String, Path> WRITERS = Map.ofEntries(
            Map.entry("asset_identity_observation", OBSERVATIONS),
            Map.entry("canonical_asset", LINKING),
            Map.entry("canonical_asset_member", LINKING),
            Map.entry("asset_link_edge", LINKING),
            Map.entry("asset_link_block", LINKING),
            Map.entry("asset_link_review_item", LINKING),
            Map.entry("asset_link_event", LINKING),
            Map.entry("asset_linking_setting", LINKING),
            Map.entry("asset_identity_exclusion", LINKING),
            Map.entry("canonical_reader_setting", LINKING),
            Map.entry("asset_linking_stats", LINKING),
            Map.entry("ai_artifact_group", AI_GROUPS),
            Map.entry("ai_artifact_group_member", AI_GROUPS));

    static Pattern writePattern(String table) {
        return Pattern.compile("(?is)\\b(insert\\s+into|update|delete\\s+from)\\s+(\\$\\{tenantSchema}\\.|\\w+\\.)?" + table + "\\b(?!_)");
    }

    @Test
    void everyLinkingTableHasExactlyOneWriter() throws IOException {
        List<Path> sources;
        try (Stream<Path> files = Files.walk(MAIN)) {
            sources = files.filter(p -> p.toString().endsWith(".java")).toList();
        }
        List<String> offenders = new ArrayList<>();
        for (Path source : sources) {
            String text = Files.readString(source);
            WRITERS.forEach((table, writer) -> {
                if (!source.equals(writer) && writePattern(table).matcher(text).find()) offenders.add(table + " <- " + source);
            });
        }
        assertThat(offenders).isEmpty();
    }

    @Test
    void theWritersAreDetected() throws IOException {
        for (Map.Entry<String, Path> entry : WRITERS.entrySet()) {
            assertThat(writePattern(entry.getKey()).matcher(Files.readString(entry.getValue())).find())
                    .as(entry.getKey() + " writer must be detected").isTrue();
        }
    }
}
